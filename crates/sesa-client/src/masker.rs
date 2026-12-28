//! Streaming output masker: replaces secret values in child output with [`MARKER`].
//!
//! Matches that are split across read chunks are found by holding back a rolling tail. Each
//! secret is matched exactly and in its whitespace-trimmed variant. Overlapping or adjacent
//! matches are merged into one marker, so no part of a secret leaks through an overlap.
//! Values shorter than [`MIN_LEN`] bytes are not masked (they would cause masking noise).
//!
//! Besides the exact value, common encodings are masked (see [`encodings`]): base64 (standard and
//! URL-safe, padded or not, at all three byte alignments, matched by their stable core), hex
//! (lower/upper), percent-encoding and the JSON string form. Encodings whose stable core is
//! shorter than [`MIN_ENC_LEN`] are skipped. This is a guard against accidental leakage, not a
//! boundary: reversed, split, re-encoded or partially printed values are not caught.
//!
//! Terminal escape sequences (CSI, OSC and the other `ESC` forms) between the characters of a
//! value do not hide it: the values are also matched against the stream without its complete
//! sequences, and a match replaces the visible characters together with the sequences inside it.
//! For pseudo console output (`ConPTY` renders its screen instead of passing bytes through),
//! [`Masker::screen_output`] additionally ignores line breaks and reads "cursor forward" as
//! blanks. A redraw that reorders or omits characters cannot be matched.

use std::fmt::Write as _;

/// Replacement for every masked value.
pub const MARKER: &str = "<concealed by sesa>";
/// Shortest value that is masked.
pub const MIN_LEN: usize = 4;
/// Shortest stable core of an encoded form that is masked.
pub const MIN_ENC_LEN: usize = 8;

/// Attachments larger than this are not added to the masker.
pub const ATTACHMENT_MASK_MAX_BYTES: usize = 64 * 1024;
/// Shortest line of a text attachment that is used as a mask pattern.
pub const ATTACHMENT_MIN_LINE: usize = 8;

/// Mask patterns of an attachment (P2.11): a TEXT attachment of at most
/// [`ATTACHMENT_MASK_MAX_BYTES`] is masked line by line (every non-empty line of at least
/// [`ATTACHMENT_MIN_LINE`] characters is a pattern, so a printed excerpt of e.g. a PEM key is
/// concealed); binary content (not valid UTF-8, or with control characters other than tab,
/// CR, LF) and large files are not masked at all - a limit of the heuristic, documented.
#[must_use]
pub fn attachment_patterns(bytes: &[u8]) -> Vec<String> {
    if bytes.len() > ATTACHMENT_MASK_MAX_BYTES {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    if text.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().chars().count() >= ATTACHMENT_MIN_LINE && !out.iter().any(|l| l == line) {
            out.push(line.to_owned());
        }
    }
    out
}

/// Standard base64 alphabet.
const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// URL-safe base64 alphabet.
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Unpadded base64, so both padded and unpadded output matches.
fn b64(data: &[u8], alpha: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(alpha[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
    out
}

/// Note: for the shifted alignments (1 or 2 preceding bytes) the last char (and padding) of the
/// encoded value may remain visible; it carries at most 6 bits of the secret.
///
/// Stable cores of the base64 forms of `v` when embedded in other data: for each alignment
/// (0..3 preceding bytes) the leading chars that depend on the preceding bytes and the trailing
/// partial char that depends on the following byte are dropped. Padding is not part of a core,
/// so a core matches the padded and the unpadded form.
fn b64_cores(v: &[u8], alpha: &[u8; 64]) -> Vec<Vec<u8>> {
    (0..3usize)
        .filter_map(|k| {
            let mut data = vec![0u8; k];
            data.extend_from_slice(v);
            let enc = b64(&data, alpha);
            let skip = [0, 2, 3][k];
            let trail = usize::from(data.len() % 3 != 0);
            (enc.len() > skip + trail).then(|| enc[skip..enc.len() - trail].to_vec())
        })
        .collect()
}

/// Percent-encodes with the given hex digits, to match either case.
fn percent(v: &[u8], hex: &[u8; 16], space_plus: bool) -> Vec<u8> {
    let mut o = Vec::new();
    for &b in v {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            o.push(b);
        } else if space_plus && b == b' ' {
            o.push(b'+');
        } else {
            o.extend_from_slice(&[b'%', hex[usize::from(b >> 4)], hex[usize::from(b & 15)]]);
        }
    }
    o
}

/// JSON string escaping; `None` if not UTF-8.
fn json_escape(v: &[u8], escape_slash: bool) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(v).ok()?;
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '/' if escape_slash => o.push_str("\\/"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    Some(o.into_bytes())
}

/// Encoded forms of `v` that are masked in addition to the exact value.
#[must_use]
pub fn encodings(v: &[u8]) -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = Vec::new();
    for alpha in [STD, URL] {
        all.extend(b64_cores(v, alpha));
        // Aligned at the start: also the complete form, padded and unpadded, so the trailing
        // partial char and the padding do not remain visible.
        let full = b64(v, alpha);
        let mut padded = full.clone();
        padded.resize(full.len().div_ceil(4) * 4, b'=');
        all.push(padded);
        all.push(full);
    }
    let hex = |upper: bool| {
        let t: &[u8; 16] = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
        v.iter().flat_map(|b| [t[usize::from(b >> 4)], t[usize::from(b & 15)]]).collect::<Vec<u8>>()
    };
    all.push(hex(false));
    all.push(hex(true));
    all.push(percent(v, b"0123456789ABCDEF", false));
    all.push(percent(v, b"0123456789abcdef", false));
    all.push(percent(v, b"0123456789ABCDEF", true));
    all.extend(json_escape(v, false));
    all.extend(json_escape(v, true));
    all.retain(|e| e.len() >= MIN_ENC_LEN && e != v);
    all
}

/// Other spellings of a payment card number: digits only, groups of four (also 4-6-5 for
/// 15-digit numbers) separated by space or dash. Empty if `v` is not card-number shaped
/// (12 to 19 digits, only digits, spaces and dashes).
pub fn card_number_forms(v: &str) -> Vec<String> {
    let v = v.trim();
    if !v.chars().all(|c| c.is_ascii_digit() || c == ' ' || c == '-') {
        return Vec::new();
    }
    let digits: String = v.chars().filter(char::is_ascii_digit).collect();
    if !(12..=19).contains(&digits.len()) {
        return Vec::new();
    }
    let group = |sizes: &[usize], sep: &str| {
        let mut parts = Vec::new();
        let mut rest = digits.as_str();
        for &n in sizes {
            let (a, b) = rest.split_at(n.min(rest.len()));
            parts.push(a);
            rest = b;
        }
        while !rest.is_empty() {
            let (a, b) = rest.split_at(4.min(rest.len()));
            parts.push(a);
            rest = b;
        }
        parts.join(sep)
    };
    let mut out = vec![digits.clone()];
    for sep in [" ", "-"] {
        out.push(group(&[4, 4, 4, 4], sep));
        if digits.len() == 15 {
            out.push(group(&[4, 6, 5], sep));
        }
    }
    out.retain(|o| o != v);
    out.sort();
    out.dedup();
    out
}

/// Spellings of a value with line breaks as programs and terminals print it: LF, CRLF (Windows
/// tools, the `ONLCR` mode of a pseudo terminal) and without the breaks (the screen view of
/// pseudo console output drops them). Empty for a single line.
fn line_ending_forms(v: &str) -> Vec<String> {
    if !v.contains('\n') {
        return Vec::new();
    }
    let lf = v.replace("\r\n", "\n");
    let mut out = vec![lf.replace('\n', "\r\n"), lf.replace('\n', ""), lf];
    out.retain(|o| o != v);
    out
}

/// Longest CSI sequence, and longest string sequence (OSC, DCS, ...), that is skipped; anything
/// longer is treated as ordinary bytes.
const MAX_CSI_LEN: usize = 64;
/// Limit of a string sequence; see [`MAX_CSI_LEN`].
const MAX_STRING_LEN: usize = 4096;
/// Most bytes held back beyond the longest pattern while a value may still be completed across
/// escape sequences.
const MAX_HELD_EXTRA: usize = 16 * 1024;

/// What starts at an `ESC`.
enum Escape {
    /// A complete sequence of this length.
    Complete(usize),
    /// The buffer ends inside the sequence.
    Partial,
    /// Not an escape sequence.
    Not,
}

/// Classifies the bytes at `b` (`b[0]` is `ESC`).
fn escape_at(b: &[u8]) -> Escape {
    let Some(&kind) = b.get(1) else {
        return Escape::Partial;
    };
    match kind {
        b'[' => {
            for (i, &c) in b.iter().enumerate().take(MAX_CSI_LEN).skip(2) {
                match c {
                    0x20..=0x3f => {}
                    0x40..=0x7e => return Escape::Complete(i + 1),
                    _ => return Escape::Not,
                }
            }
            if b.len() < MAX_CSI_LEN { Escape::Partial } else { Escape::Not }
        }
        b']' | b'P' | b'X' | b'^' | b'_' => {
            for (i, &c) in b.iter().enumerate().take(MAX_STRING_LEN).skip(2) {
                match c {
                    0x07 if kind == b']' => return Escape::Complete(i + 1),
                    0x1b => {
                        return match b.get(i + 1) {
                            Some(b'\\') => Escape::Complete(i + 2),
                            Some(_) => Escape::Not,
                            None => Escape::Partial,
                        };
                    }
                    b'\r' | b'\n' => return Escape::Not,
                    _ => {}
                }
            }
            if b.len() < MAX_STRING_LEN { Escape::Partial } else { Escape::Not }
        }
        0x20..=0x2f => {
            for (i, &c) in b.iter().enumerate().take(8).skip(2) {
                match c {
                    0x20..=0x2f => {}
                    0x30..=0x7e => return Escape::Complete(i + 1),
                    _ => return Escape::Not,
                }
            }
            if b.len() < 8 { Escape::Partial } else { Escape::Not }
        }
        0x30..=0x7e => Escape::Complete(2),
        _ => Escape::Not,
    }
}

/// Number of cells a "cursor forward" sequence (`ESC [ n C`) moves.
fn cursor_forward(seq: &[u8]) -> Option<usize> {
    let n = seq.strip_prefix(b"\x1b[")?.strip_suffix(b"C")?;
    let n = if n.is_empty() { 1 } else { std::str::from_utf8(n).ok()?.parse::<usize>().ok()? };
    Some(n.clamp(1, 512))
}

/// The visible bytes of a buffer, each with the raw range it came from.
#[derive(Default)]
struct View {
    /// The visible bytes.
    text: Vec<u8>,
    /// Raw range of each byte of `text`.
    range: Vec<(usize, usize)>,
}

impl View {
    /// `buf` without complete escape sequences (and an unfinished one at its end); `screen`
    /// also drops line breaks and turns "cursor forward" into blanks.
    fn new(buf: &[u8], screen: bool) -> Self {
        let mut v = Self::default();
        let mut i = 0;
        while i < buf.len() {
            match buf[i] {
                0x1b => match escape_at(&buf[i..]) {
                    Escape::Complete(n) => {
                        if screen && let Some(cells) = cursor_forward(&buf[i..i + n]) {
                            for _ in 0..cells {
                                v.push(b' ', i, i + n);
                            }
                        }
                        i += n;
                        continue;
                    }
                    Escape::Partial => break,
                    Escape::Not => v.push(0x1b, i, i + 1),
                },
                b'\r' | b'\n' if screen => {}
                b => v.push(b, i, i + 1),
            }
            i += 1;
        }
        v
    }

    /// Appends one visible byte and its raw range.
    fn push(&mut self, b: u8, start: usize, end: usize) {
        self.text.push(b);
        self.range.push((start, end));
    }
}

/// The filtered views of `buf` that differ from the raw bytes (none for plain text).
fn views(buf: &[u8], screen: bool) -> Vec<View> {
    let esc = buf.contains(&0x1b);
    let mut v = Vec::new();
    if esc {
        v.push(View::new(buf, false));
    }
    if screen && (esc || buf.iter().any(|&b| b == b'\r' || b == b'\n')) {
        v.push(View::new(buf, true));
    }
    v
}

/// Streaming replacer of secret values and their common encodings.
pub struct Masker {
    /// Sorted, deduplicated patterns (for the prefix check).
    patterns: Vec<Vec<u8>>,
    /// One pass over all patterns; overlapping search so overlapping secrets are merged.
    ac: Option<aho_corasick::AhoCorasick>,
    /// Bytes that start at least one pattern (cheap filter for the hold-back check).
    first: [bool; 256],
    /// Longest pattern; bounds how much is held back.
    max_len: usize,
    /// Tail held back because a match may span chunks.
    carry: Vec<u8>,
    /// Reused work buffer.
    scratch: Vec<u8>,
    /// Number of values not masked because they are below [`MIN_LEN`].
    skipped_short: usize,
    /// Total bytes fed.
    fed: u64,
    /// The input is the rendered screen of a pseudo console.
    screen: bool,
}

impl std::fmt::Debug for Masker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Masker")
            .field("skipped_short", &self.skipped_short)
            .field("fed", &self.fed)
            .finish_non_exhaustive()
    }
}

impl Masker {
    /// Builds the patterns for all values and their encodings.
    ///
    /// # Panics
    ///
    /// Panics only if the pattern set exceeds the matcher's size limits.
    #[expect(clippy::expect_used, reason = "fails only beyond the matcher size limits")]
    pub fn new<'a>(values: impl IntoIterator<Item = &'a str>) -> Self {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut skipped_short = 0;
        for v in values {
            let mut short = false;
            let forms = card_number_forms(v);
            let lines: Vec<String> =
                [v, v.trim()].into_iter().flat_map(line_ending_forms).collect();
            for cand in [v, v.trim()]
                .into_iter()
                .chain(forms.iter().map(String::as_str))
                .chain(lines.iter().map(String::as_str))
            {
                if cand.is_empty() {
                    continue;
                }
                if cand.len() < MIN_LEN {
                    short = true;
                    continue;
                }
                let b = cand.as_bytes().to_vec();
                for p in std::iter::once(b.clone()).chain(encodings(&b)) {
                    if !patterns.contains(&p) {
                        patterns.push(p);
                    }
                }
            }
            if short && !patterns.iter().any(|p| p.starts_with(v.trim().as_bytes())) {
                skipped_short += 1;
            }
        }
        patterns.sort();
        let max_len = patterns.iter().map(Vec::len).max().unwrap_or(0);
        let mut first = [false; 256];
        for p in &patterns {
            first[usize::from(p[0])] = true;
        }
        let ac = (!patterns.is_empty()).then(|| {
            aho_corasick::AhoCorasick::builder()
                .match_kind(aho_corasick::MatchKind::Standard)
                .build(&patterns)
                .expect("pattern set builds")
        });
        Self {
            patterns,
            ac,
            first,
            max_len,
            carry: Vec::new(),
            scratch: Vec::new(),
            skipped_short,
            fed: 0,
            screen: false,
        }
    }

    /// For output of a pseudo console (ConPTY): values are also found across line breaks and
    /// cursor-forward blanks that the renderer inserts.
    #[must_use]
    pub const fn screen_output(mut self) -> Self {
        self.screen = true;
        self
    }

    /// Number of values that were too short to be masked.
    #[must_use]
    pub const fn skipped_short(&self) -> usize {
        self.skipped_short
    }

    /// True if there is nothing to mask.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Total number of input bytes passed to [`Masker::feed`] / [`Masker::feed_into`].
    #[must_use]
    pub const fn fed_bytes(&self) -> u64 {
        self.fed
    }

    /// Merged match intervals `[start, end)` of the raw bytes and of the `views` of them.
    fn all_intervals(&self, buf: &[u8], views: &[View]) -> Vec<(usize, usize)> {
        let mut iv = self.intervals(buf);
        if views.is_empty() {
            return iv;
        }
        for v in views {
            iv.extend(
                self.intervals(&v.text).into_iter().map(|(s, e)| (v.range[s].0, v.range[e - 1].1)),
            );
        }
        iv.sort_unstable();
        let mut out: Vec<(usize, usize)> = Vec::with_capacity(iv.len());
        for (s, e) in iv {
            match out.last_mut() {
                Some(l) if s <= l.1 => l.1 = l.1.max(e),
                _ => out.push((s, e)),
            }
        }
        out
    }

    /// Merged match intervals `[start, end)` in `buf` (overlapping or touching matches merged).
    fn intervals(&self, buf: &[u8]) -> Vec<(usize, usize)> {
        let mut out: Vec<(usize, usize)> = Vec::new();
        let Some(ac) = &self.ac else { return out };
        // Matches arrive ordered by end; a new match may reach back over earlier intervals.
        for m in ac.find_overlapping_iter(buf) {
            let (mut s, mut e) = (m.start(), m.end());
            while let Some(&(ls, le)) = out.last() {
                if s > le {
                    break;
                }
                s = s.min(ls);
                e = e.max(le);
                out.pop();
            }
            out.push((s, e));
        }
        out
    }

    /// Length of the longest suffix of `buf` (at most `max_len - 1`) that is a proper prefix of
    /// some pattern: only these bytes can still turn into a match with later input.
    fn held_suffix(&self, buf: &[u8]) -> usize {
        let top = buf.len().min(self.max_len.saturating_sub(1));
        for l in (1..=top).rev() {
            let suf = &buf[buf.len() - l..];
            if !self.first[usize::from(suf[0])] {
                continue;
            }
            let i = self.patterns.partition_point(|p| p.as_slice() < suf);
            if self.patterns[i..].iter().take(2).any(|p| p.len() > l && p.starts_with(suf)) {
                return l;
            }
        }
        0
    }

    /// Copies `buf[..upto]`, replacing the matched intervals by the marker.
    fn render(buf: &[u8], upto: usize, iv: &[(usize, usize)], out: &mut Vec<u8>) {
        let mut pos = 0;
        for &(s, e) in iv {
            if s >= upto {
                break;
            }
            out.extend_from_slice(&buf[pos..s]);
            out.extend_from_slice(MARKER.as_bytes());
            pos = e;
        }
        if pos < upto {
            out.extend_from_slice(&buf[pos..upto]);
        }
    }

    /// Feeds a chunk; returns the bytes that are safe to emit now.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.feed_into(chunk, &mut out);
        out
    }

    /// Like [`Masker::feed`], appending to `out`. Only a trailing run of bytes that is a proper
    /// prefix of a secret encoding (usually none) is held back until it is disambiguated.
    pub fn feed_into(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        self.fed += chunk.len() as u64;
        if self.ac.is_none() {
            out.extend_from_slice(chunk);
            return;
        }
        let mut owned = std::mem::take(&mut self.scratch);
        let buf: &[u8] = if self.carry.is_empty() {
            chunk
        } else {
            owned.clear();
            owned.extend_from_slice(&self.carry);
            owned.extend_from_slice(chunk);
            &owned
        };
        let views = views(buf, self.screen);
        let iv = self.all_intervals(buf, &views);
        // Bytes at or after `upto` might still be the start of a match completed by later input.
        let mut upto = buf.len() - self.held_suffix(buf);
        for v in &views {
            let l = self.held_suffix(&v.text);
            if l > 0 {
                upto = upto.min(v.range[v.text.len() - l].0);
            }
        }
        upto = upto.max(buf.len().saturating_sub(self.max_len + MAX_HELD_EXTRA));
        for &(s, e) in &iv {
            if s < upto && e > upto {
                upto = s;
            }
        }
        Self::render(buf, upto, &iv, out);
        self.carry.clear();
        self.carry.extend_from_slice(&buf[upto..]);
        self.scratch = owned;
    }

    /// Flushes the held-back tail at end of stream.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        self.finish_into(&mut out);
        out
    }

    /// Like [`Masker::finish`], appending to `out`.
    pub fn finish_into(&mut self, out: &mut Vec<u8>) {
        let buf = std::mem::take(&mut self.carry);
        let iv = self.all_intervals(&buf, &views(&buf, self.screen));
        Self::render(&buf, buf.len(), &iv, out);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn attachment_heuristic() {
        // text: every line of at least 8 characters, once
        let pem = b"-----BEGIN KEY-----\nAAAABBBBCCCCDDDD\r\nshort\n\n   \nAAAABBBBCCCCDDDD\n-----END KEY-----\n";
        let p = super::attachment_patterns(pem);
        assert_eq!(p, ["-----BEGIN KEY-----", "AAAABBBBCCCCDDDD", "-----END KEY-----"]);
        // binary (invalid UTF-8, NUL) and large attachments are not masked
        assert_eq!(
            super::attachment_patterns(&[0xff, 0xfe, 0x00, 0x01]),
            [] as [std::string::String; 0]
        );
        assert_eq!(
            super::attachment_patterns(b"AAAABBBBCCCC\0DDDD"),
            [] as [std::string::String; 0]
        );
        let big = "x".repeat(super::ATTACHMENT_MASK_MAX_BYTES + 1);
        assert_eq!(super::attachment_patterns(big.as_bytes()), [] as [std::string::String; 0]);
        let edge = "y".repeat(super::ATTACHMENT_MASK_MAX_BYTES);
        assert_eq!(super::attachment_patterns(edge.as_bytes()).len(), 1);
        // a masked excerpt really disappears from output
        let mut m = Masker::new(p.iter().map(String::as_str));
        let out = m.feed(b"oops AAAABBBBCCCCDDDD leaked\n");
        assert!(!String::from_utf8_lossy(&out).contains("AAAABBBB"));
    }

    use super::*;

    fn run(m: &mut Masker, chunks: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in chunks {
            out.extend(m.feed(c));
        }
        out.extend(m.finish());
        out
    }

    /// Output as a pseudo console renders it, fed with every possible split point.
    fn conpty(screen: bool, secret: &str, input: &str) -> Vec<String> {
        (0..=input.len())
            .map(|cut| {
                let mut m = Masker::new([secret]);
                if screen {
                    m = m.screen_output();
                }
                let (a, b) = input.as_bytes().split_at(cut);
                String::from_utf8(run(&mut m, &[a, b])).unwrap()
            })
            .collect()
    }

    #[test]
    fn multi_line_values_are_masked_with_any_line_ending() {
        let pem = "-----BEGIN KEY-----\nAAAAbbbbCCCCdddd\nEEEEffffGGGGhhhh\n-----END KEY-----\n";
        let crlf = pem.replace('\n', "\r\n");
        let lf = pem;
        for (value, output) in [(lf, crlf.as_str()), (crlf.as_str(), lf), (lf, lf)] {
            for screen in [false, true] {
                for out in conpty(screen, value, &format!("x {output}y")) {
                    assert!(!out.contains("AAAA") && !out.contains("GGGG"), "{out:?}");
                    assert!(out.starts_with("x "), "{out:?}");
                }
            }
        }
        // ConPTY wraps a long line: the breaks are not the value's own
        let wrapped =
            "-----BEGIN KEY-----\r\nAAAAbbbbCC\r\nCCdddd\r\nEEEEffffGGGGhhhh\r\n-----END KEY-----";
        for out in conpty(true, pem, wrapped) {
            assert!(!out.contains("AAAA") && !out.contains("GGGG"), "{out:?}");
        }
        // base64 of the CRLF form
        let enc = String::from_utf8(b64(crlf.as_bytes(), STD)).unwrap();
        for out in conpty(false, pem, &enc) {
            assert!(out.contains(MARKER), "{out:?}");
        }
    }

    #[test]
    fn escape_sequences_inside_a_value_do_not_hide_it() {
        for seq in [
            "\x1b[?25l",
            "\x1b[1;5H",
            "\x1b]0;title\x07",
            "\x1b]8;;http://x\x1b\\",
            "\x1b[m\x1b[?25h",
            "\x1b7",
            "\x1b(B",
        ] {
            for screen in [false, true] {
                let input = format!("a \x1b[1mhunter2{seq}-secret\x1b[0m z");
                for out in conpty(screen, "hunter2-secret", &input) {
                    assert_eq!(out, format!("a \x1b[1m{MARKER}\x1b[0m z"), "{seq:?}");
                }
            }
        }
    }

    #[test]
    fn screen_output_matches_across_line_wrap_and_cursor_forward() {
        for out in conpty(true, "hunter2-secret", "x hunter2\r\n-sec\x1b[2;1Hret y") {
            assert_eq!(out, format!("x {MARKER} y"));
        }
        for out in conpty(true, "correct horse  battery", "correct\x1b[Chorse\x1b[2Cbattery!") {
            assert_eq!(out, format!("{MARKER}!"));
        }
        // without `screen_output` a line break separates
        for out in conpty(false, "hunter2-secret", "hunter2\n-secret") {
            assert_eq!(out, "hunter2\n-secret");
        }
    }

    #[test]
    fn unrelated_and_malformed_escapes_pass_unchanged() {
        for input in [
            "plain \x1b[31mred\x1b[0m text\r\n",
            "stray \x1b]never ends",
            "lone \x1b",
            "hunt\x1b[2Jing",
        ] {
            for screen in [false, true] {
                for out in conpty(screen, "hunter2-secret", input) {
                    assert_eq!(out, input);
                }
            }
        }
        // a value after an unterminated sequence is still found
        for out in conpty(true, "hunter2-secret", "\x1b]hunter2-secret") {
            assert_eq!(out, format!("\x1b]{MARKER}"));
        }
    }

    #[test]
    fn card_number_variants() {
        for shown in ["4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111"] {
            for stored in ["4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111"] {
                let mut m = Masker::new([stored]);
                let out =
                    String::from_utf8(run(&mut m, &[format!("n={shown}!").as_bytes()])).unwrap();
                assert_eq!(out, format!("n={MARKER}!"), "{stored} / {shown}");
            }
        }
        let mut m = Masker::new(["378282246310005"]);
        let out =
            String::from_utf8(run(&mut m, &[b"3782 822463 10005 and 3782-8224-6310-005"])).unwrap();
        assert_eq!(out, format!("{MARKER} and {MARKER}"));
        // not card shaped: no extra forms
        assert_eq!(card_number_forms("12-34"), [] as [std::string::String; 0]);
        assert_eq!(card_number_forms("abcd 1111 1111 1111"), [] as [std::string::String; 0]);
    }

    #[test]
    fn simple_and_trimmed() {
        let mut m = Masker::new(["hunter2-pw", "line\n"]);
        let out = run(&mut m, &[b"a hunter2-pw b line c"]);
        assert_eq!(String::from_utf8(out).unwrap(), format!("a {MARKER} b {MARKER} c"));
    }

    #[test]
    fn split_across_every_boundary() {
        let secret = "s3cr3t-value";
        let input = format!("xx {secret} yy {secret}");
        for cut in 0..=input.len() {
            let mut m = Masker::new([secret]);
            let (a, b) = input.as_bytes().split_at(cut);
            let out = String::from_utf8(run(&mut m, &[a, b])).unwrap();
            assert_eq!(out, format!("xx {MARKER} yy {MARKER}"), "cut {cut}");
        }
    }

    #[test]
    fn byte_at_a_time() {
        let mut m = Masker::new(["abcd1234"]);
        let input = b"..abcd1234..abcd123..abcd1234";
        let chunks: Vec<&[u8]> = input.chunks(1).collect();
        let out = String::from_utf8(run(&mut m, &chunks)).unwrap();
        assert_eq!(out, format!("..{MARKER}..abcd123..{MARKER}"));
    }

    #[test]
    fn overlapping_secrets_leak_nothing() {
        for cut in 0..=6 {
            let mut m = Masker::new(["abcd", "cdef"]);
            let (a, b) = b"abcdef".split_at(cut);
            let out = String::from_utf8(run(&mut m, &[a, b])).unwrap();
            assert_eq!(out, MARKER, "cut {cut}");
        }
        // One secret containing another: the longer wins.
        let mut m = Masker::new(["pass", "password1"]);
        assert_eq!(String::from_utf8(run(&mut m, &[b"password1"])).unwrap(), MARKER);
    }

    #[test]
    fn binary_data_passes_and_matches() {
        let mut m = Masker::new(["secret-bytes"]);
        let mut input = vec![0u8, 255, 254, 0, 10];
        input.extend_from_slice(b"secret-bytes");
        input.extend_from_slice(&[0xff, 0x00]);
        let out = run(&mut m, &[&input[..9], &input[9..]]);
        let mut want = vec![0u8, 255, 254, 0, 10];
        want.extend_from_slice(MARKER.as_bytes());
        want.extend_from_slice(&[0xff, 0x00]);
        assert_eq!(out, want);
    }

    #[test]
    fn short_values_are_skipped() {
        let mut m = Masker::new(["abc", "longenough"]);
        assert_eq!(m.skipped_short(), 1);
        let out = String::from_utf8(run(&mut m, &[b"abc longenough"])).unwrap();
        assert_eq!(out, format!("abc {MARKER}"));
        let m2 = Masker::new(["ab"]);
        assert!(m2.is_empty());
        assert_eq!(m2.skipped_short(), 1);
    }

    #[test]
    fn passthrough_without_patterns_and_flush() {
        let mut m = Masker::new([]);
        assert_eq!(run(&mut m, &[b"abc", b"def"]), b"abcdef");
        let mut m = Masker::new(["longsecret"]);
        assert_eq!(run(&mut m, &[b"long"]), b"long");
    }

    const SECRET: &str = "p@ss/w0rd+key=1 \"q\"";

    fn masked(m_input: &[u8]) -> Vec<String> {
        // every single split point
        (0..=m_input.len())
            .map(|cut| {
                let mut m = Masker::new([SECRET]);
                let (a, b) = m_input.split_at(cut);
                String::from_utf8_lossy(&run(&mut m, &[a, b])).into_owned()
            })
            .collect()
    }

    fn check(enc: &str) {
        let input = format!("before {enc} after");
        for out in masked(input.as_bytes()) {
            assert_eq!(out, format!("before {MARKER} after"), "encoding {enc}");
        }
    }

    /// Shifted alignments leave at most the last char (and padding) visible.
    fn check_partial(enc: &str) {
        let input = format!("before {enc} after");
        let leak = &enc[..enc.len() - 4];
        for out in masked(input.as_bytes()) {
            assert!(out.contains(MARKER) && !out.contains(leak), "encoding {enc}: {out}");
        }
    }

    #[test]
    fn base64_all_alignments_and_alphabets() {
        // aligned (0 preceding bytes): complete forms
        check("cEBzcy93MHJkK2tleT0xICJxIg==");
        check("cEBzcy93MHJkK2tleT0xICJxIg");
        // 1 and 2 preceding bytes: stable core
        check_partial("eHBAc3MvdzByZCtrZXk9MSAicSI=");
        check_partial("eHBAc3MvdzByZCtrZXk9MSAicSI");
        check_partial("eHhwQHNzL3cwcmQra2V5PTEgInEi");
        // embedded in a longer base64 stream (neighbouring chars differ)
        check_partial("AAAAcEBzcy93MHJkK2tleT0xICJxIgBBBB");
    }

    #[test]
    fn base64_urlsafe_alphabet() {
        for enc in ["YWJjPj4+Pj4/Pz9hYg==", "YWJjPj4+Pj4/Pz9hYg", "YWJjPj4-Pj4_Pz9hYg"] {
            let mut m = Masker::new(["abc>>>>>???ab"]);
            let out = run(&mut m, &[format!("x {enc} y").as_bytes()]);
            assert_eq!(String::from_utf8(out).unwrap(), format!("x {MARKER} y"), "{enc}");
        }
    }

    #[test]
    fn hex_lower_and_upper() {
        check("704073732f773072642b6b65793d3120227122");
        check("704073732F773072642B6B65793D3120227122");
    }

    #[test]
    fn percent_encoding() {
        check("p%40ss%2Fw0rd%2Bkey%3D1%20%22q%22");
        check("p%40ss%2fw0rd%2bkey%3d1%20%22q%22");
        check("p%40ss%2Fw0rd%2Bkey%3D1+%22q%22");
    }

    #[test]
    fn json_escaped() {
        check("p@ss/w0rd+key=1 \\\"q\\\"");
        check("p@ss\\/w0rd+key=1 \\\"q\\\"");
    }

    #[test]
    fn short_cores_are_skipped() {
        // 4-byte secret: hex has 8 chars (kept), base64 cores are shorter than 8 (dropped)
        let e = encodings(b"abcd");
        assert!(e.contains(&b"61626364".to_vec()));
        assert!(e.iter().all(|p| p.len() >= MIN_ENC_LEN));
    }

    #[test]
    fn plain_text_is_untouched() {
        let mut m = Masker::new([SECRET]);
        let out = run(&mut m, &[b"nothing to see here, 70407373 and cEBz".as_slice()]);
        assert_eq!(out, b"nothing to see here, 70407373 and cEBz");
    }

    #[test]
    fn prompt_without_newline_is_emitted_immediately() {
        let mut m = Masker::new(["hunter2-secret"]);
        assert_eq!(m.feed(b"Password: "), b"Password: ");
        assert_eq!(m.feed(b"ok").as_slice(), b"ok");
        assert_eq!(m.finish(), [] as [u8; 0]);
    }

    #[test]
    fn secret_prefix_is_held_until_disambiguated() {
        let mut m = Masker::new(["hunter2-secret"]);
        // "Password: hun" ends in a prefix of the secret: only "hun" is withheld.
        assert_eq!(m.feed(b"Password: hun"), b"Password: ");
        // Not a secret after all: released with the next chunk.
        assert_eq!(m.feed(b"gry"), b"hungry");
        // A real secret split across chunks is masked.
        assert_eq!(m.feed(b"x hunter2"), b"x ");
        assert_eq!(m.feed(b"-secret!"), format!("{MARKER}!").into_bytes());
        // Held at EOF: released unchanged.
        assert!(m.feed(b"end hunt").starts_with(b"end "));
        assert_eq!(m.finish(), b"hunt");
    }

    #[test]
    fn every_encoding_at_every_chunk_boundary() {
        let secret = "p@ss/w0rd+key=1 \"q\"";
        let mut forms: Vec<Vec<u8>> = vec![secret.as_bytes().to_vec()];
        forms.extend(encodings(secret.as_bytes()));
        for f in forms {
            let mut input = b"pre ".to_vec();
            input.extend_from_slice(&f);
            input.extend_from_slice(b" post");
            let want = format!("pre {MARKER} post");
            for cut in 0..=input.len() {
                let mut m = Masker::new([secret]);
                let (a, b) = input.split_at(cut);
                let out = run(&mut m, &[a, b]);
                let out = String::from_utf8_lossy(&out).into_owned();
                // Shifted base64 cores may leave a trailing char; the marker must be present
                // and the core must not.
                assert!(out.contains(MARKER), "{out}");
                if out != want {
                    assert!(out.starts_with(&format!("pre {MARKER}")), "{out}");
                }
            }
        }
    }

    #[test]
    fn chunking_does_not_change_output() {
        // Pseudo-random text over a tiny alphabet so partial matches are frequent.
        let secrets = ["abca", "bcab", "xy12"];
        let mut seed = 12_345u32;
        let mut input = Vec::new();
        for _ in 0..4000 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            input.push(b"abcdxy12 "[((seed >> 16) % 9) as usize]);
        }
        let mut whole = Masker::new(secrets);
        let want = run(&mut whole, &[&input]);
        for size in [1usize, 3, 7, 64, 1000] {
            let mut m = Masker::new(secrets);
            let chunks: Vec<&[u8]> = input.chunks(size).collect();
            let out = run(&mut m, &chunks);
            assert_eq!(out, want, "chunk size {size}");
        }
        assert!(String::from_utf8_lossy(&want).contains(MARKER));
    }

    #[test]
    fn trailing_match_extended_by_longer_pattern_leaks_nothing() {
        // "pass" is a prefix of "password1"; a hex form is a prefix of another raw secret.
        let hexed = "6162636465666768"; // hex of "abcdefgh"
        let longer = format!("{hexed}-tail-secret");
        let cases: Vec<(Vec<&str>, String)> = vec![
            (vec!["pass", "password1"], "x password1 y".into()),
            (vec!["abcdefgh", longer.as_str()], format!("x {longer} y")),
            (vec!["abcdefgh", longer.as_str()], "x abcdefgh y".into()),
        ];
        for (secrets, input) in cases {
            for cut in 0..=input.len() {
                let mut m = Masker::new(secrets.clone());
                let (a, b) = input.as_bytes().split_at(cut);
                let out = String::from_utf8(run(&mut m, &[a, b])).unwrap();
                for sec in &secrets {
                    for w in sec.as_bytes().windows(4) {
                        let w = std::str::from_utf8(w).unwrap();
                        assert!(!out.contains(w), "leak {w:?} in {out:?} (cut {cut})");
                    }
                }
                assert!(out.contains(MARKER), "{out}");
            }
        }
    }
}
