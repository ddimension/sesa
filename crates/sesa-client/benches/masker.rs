//! Masker throughput (no criterion): `cargo bench -p sesa-client --bench masker`.
//! Compares the previous naive algorithm (every byte x every pattern) with the Aho-Corasick
//! masker on pseudo-random text with four dummy secrets. Set `BENCH_MIB` to change the size
//! (default 256 for the new masker, the naive one runs on a 1/16 sample and is extrapolated).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "benchmark: a panic is the failure report"
)]

use std::time::Instant;

use sesa_client::masker::{Masker, encodings};

/// Dummy values to mask.
const SECRETS: [&str; 4] = [
    "dummy-secret-one-0123",
    "another/dummy+value==",
    "p4ssw0rd-for-tests-only",
    "token_ABCDEFGH_ijklmnop",
];

/// Deterministic printable filler with line breaks.
fn text(len: usize) -> Vec<u8> {
    let mut seed = 0x9e37_79b9_u32;
    (0..len)
        .map(|i| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            if i % 80 == 79 { b'\n' } else { b' ' + ((seed >> 16) % 95) as u8 }
        })
        .collect()
}

/// The previous implementation: at every byte, test every pattern.
fn naive(patterns: &[Vec<u8>], buf: &[u8]) -> usize {
    let mut n = 0;
    for i in 0..buf.len() {
        let mut best = 0;
        for p in patterns {
            if p.len() > best && buf[i..].starts_with(p) {
                best = p.len();
            }
        }
        if best > 0 {
            n += 1;
        }
    }
    n
}

fn main() {
    let mib: usize = std::env::var("BENCH_MIB").ok().and_then(|v| v.parse().ok()).unwrap_or(256);
    let data = text(mib << 20);
    let mut patterns: Vec<Vec<u8>> = Vec::new();
    for s in SECRETS {
        patterns.push(s.as_bytes().to_vec());
        patterns.extend(encodings(s.as_bytes()));
    }
    let sample = &data[..data.len() / 16];
    let t = Instant::now();
    let found = naive(&patterns, sample);
    #[expect(clippy::cast_precision_loss, reason = "throughput figure for humans")]
    let old = sample.len() as f64 / f64::from(1 << 20) / t.elapsed().as_secs_f64();
    println!("old (naive, {found} matches): {old:.1} MiB/s");

    for chunk in [64 * 1024, 8 * 1024] {
        let mut m = Masker::new(SECRETS);
        let mut out = Vec::with_capacity(chunk * 2);
        let t = Instant::now();
        let mut written = 0usize;
        for c in data.chunks(chunk) {
            out.clear();
            m.feed_into(c, &mut out);
            written += out.len();
        }
        out.clear();
        m.finish_into(&mut out);
        written += out.len();
        #[expect(clippy::cast_precision_loss, reason = "throughput figure for humans")]
        let new = data.len() as f64 / f64::from(1 << 20) / t.elapsed().as_secs_f64();
        println!(
            "new (aho-corasick, {} KiB chunks, {} MiB): {new:.1} MiB/s ({:.0}x), out {written} B",
            chunk / 1024,
            mib,
            new / old
        );
    }
}
