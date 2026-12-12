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

pub struct Masker {
    patterns: Vec<Vec<u8>>,
    max_len: usize,
    carry: Vec<u8>,
    skipped_short: usize,
}

impl Masker {
    pub fn new<'a>(values: impl IntoIterator<Item = &'a str>) -> Self {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut skipped_short = 0;
        for v in values {
            let mut short = false;
            for cand in [v, v.trim()] {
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
        let max_len = patterns.iter().map(Vec::len).max().unwrap_or(0);
        Self {
            patterns,
            max_len,
            carry: Vec::new(),
            skipped_short,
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

    /// Merged match intervals `[start, end)` in `buf`.
    fn intervals(&self, buf: &[u8]) -> Vec<(usize, usize)> {
        let mut out: Vec<(usize, usize)> = Vec::new();
        for i in 0..buf.len() {
            let mut best = 0;
            for p in &self.patterns {
                if p.len() > best && buf[i..].starts_with(p) {
                    best = p.len();
                }
            }
            if best == 0 {
                continue;
            }
            let end = i + best;
            match out.last_mut() {
                Some(last) if i <= last.1 => last.1 = last.1.max(end),
                _ => out.push((i, end)),
            }
        }
        out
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
        if self.patterns.is_empty() {
            return chunk.to_vec();
        }
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(chunk);
        let iv = self.intervals(&buf);
        // Bytes at or after `hold` might still be the start of a match completed by later input.
        let mut upto = buf.len().saturating_sub(self.max_len - 1);
        for &(s, e) in &iv {
            if s < upto && e > upto {
                upto = s;
            }
        }
        let mut out = Vec::with_capacity(upto);
        Self::render(&buf, upto, &iv, &mut out);
        self.carry = buf[upto..].to_vec();
        out
    }

    /// Flushes the held-back tail at end of stream.
    pub fn finish(&mut self) -> Vec<u8> {
        let buf = std::mem::take(&mut self.carry);
        let iv = self.intervals(&buf);
        let mut out = Vec::with_capacity(buf.len());
        Self::render(&buf, buf.len(), &iv, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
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
}
