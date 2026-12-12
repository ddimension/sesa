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
pub fn attachment_patterns(bytes: &[u8]) -> Vec<String> {
    if bytes.len() > ATTACHMENT_MASK_MAX_BYTES {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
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

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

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
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    Some(o.into_bytes())
}

/// Encoded forms of `v` that are masked in addition to the exact value.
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
        let t: &[u8; 16] = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        v.iter()
            .flat_map(|b| [t[usize::from(b >> 4)], t[usize::from(b & 15)]])
            .collect::<Vec<u8>>()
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
    if !v
        .chars()
        .all(|c| c.is_ascii_digit() || c == ' ' || c == '-')
    {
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

pub struct Masker {
    /// Sorted, deduplicated patterns (for the prefix check).
    patterns: Vec<Vec<u8>>,
    /// One pass over all patterns; overlapping search so overlapping secrets are merged.
    ac: Option<aho_corasick::AhoCorasick>,
    /// Bytes that start at least one pattern (cheap filter for the hold-back check).
    first: [bool; 256],
    max_len: usize,
    carry: Vec<u8>,
    scratch: Vec<u8>,
    skipped_short: usize,
    fed: u64,
}

impl Masker {
    pub fn new<'a>(values: impl IntoIterator<Item = &'a str>) -> Self {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut skipped_short = 0;
        for v in values {
            let mut short = false;
            let forms = card_number_forms(v);
            for cand in [v, v.trim()]
                .into_iter()
                .chain(forms.iter().map(String::as_str))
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
        }
    }

    /// Number of values that were too short to be masked.
    pub fn skipped_short(&self) -> usize {
        self.skipped_short
    }

    /// True if there is nothing to mask.
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Total number of input bytes passed to [`Masker::feed`] / [`Masker::feed_into`].
    pub fn fed_bytes(&self) -> u64 {
        self.fed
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
            if self.patterns[i..]
                .iter()
                .take(2)
                .any(|p| p.len() > l && p.starts_with(suf))
            {
                return l;
            }
        }
        0
    }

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
        let iv = self.intervals(buf);
        // Bytes at or after `upto` might still be the start of a match completed by later input.
        let mut upto = buf.len() - self.held_suffix(buf);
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
        let iv = self.intervals(&buf);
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
        assert_eq!(
            p,
            [
                "-----BEGIN KEY-----",
                "AAAABBBBCCCCDDDD",
                "-----END KEY-----"
            ]
        );
        // binary (invalid UTF-8, NUL) and large attachments are not masked
        assert!(super::attachment_patterns(&[0xff, 0xfe, 0x00, 0x01]).is_empty());
        assert!(super::attachment_patterns(b"AAAABBBBCCCC\0DDDD").is_empty());
        let big = "x".repeat(super::ATTACHMENT_MASK_MAX_BYTES + 1);
        assert!(super::attachment_patterns(big.as_bytes()).is_empty());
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

    #[test]
    fn card_number_variants() {
        for shown in [
            "4111111111111111",
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
        ] {
            for stored in [
                "4111111111111111",
                "4111 1111 1111 1111",
                "4111-1111-1111-1111",
            ] {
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
        assert!(card_number_forms("12-34").is_empty());
        assert!(card_number_forms("abcd 1111 1111 1111").is_empty());
    }

    #[test]
    fn simple_and_trimmed() {
        let mut m = Masker::new(["hunter2-pw", "line\n"]);
        let out = run(&mut m, &[b"a hunter2-pw b line c"]);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("a {MARKER} b {MARKER} c")
        );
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
        assert_eq!(
            String::from_utf8(run(&mut m, &[b"password1"])).unwrap(),
            MARKER
        );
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
            assert!(
                out.contains(MARKER) && !out.contains(leak),
                "encoding {enc}: {out}"
            );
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
        for enc in [
            "YWJjPj4+Pj4/Pz9hYg==",
            "YWJjPj4+Pj4/Pz9hYg",
            "YWJjPj4-Pj4_Pz9hYg",
        ] {
            let mut m = Masker::new(["abc>>>>>???ab"]);
            let out = run(&mut m, &[format!("x {enc} y").as_bytes()]);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                format!("x {MARKER} y"),
                "{enc}"
            );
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
        let out = run(
            &mut m,
            &[b"nothing to see here, 70407373 and cEBz".as_slice()],
        );
        assert_eq!(out, b"nothing to see here, 70407373 and cEBz");
    }

    #[test]
    fn prompt_without_newline_is_emitted_immediately() {
        let mut m = Masker::new(["hunter2-secret"]);
        assert_eq!(m.feed(b"Password: "), b"Password: ");
        assert_eq!(m.feed(b"ok").as_slice(), b"ok");
        assert!(m.finish().is_empty());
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
        let mut seed = 12345u32;
        let mut input = Vec::new();
        for _ in 0..4000 {
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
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
