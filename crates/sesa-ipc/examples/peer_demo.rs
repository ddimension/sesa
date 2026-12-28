//! `peer_demo serve <socket>` prints peer info per connection, `peer_demo connect <socket>` connects.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]

use sesa_ipc::peer::{AnchorRule, PeerCred, anchor_label, find_anchor, process_chain};
use sesa_ipc::transport::{LocalListener, LocalStream};
use std::path::Path;

/// Prints a peer, its process chain and the anchor the rules pick.
fn show(c: &PeerCred, rules: &[AnchorRule]) {
    println!("peer pid={} uid={} gid={}", c.pid, c.uid, c.gid);
    let chain = process_chain(c.pid);
    if let Some(p) = chain.first() {
        println!("  exe={:?}\n  cwd={:?}", p.exe, p.cwd);
    }
    for (i, p) in chain.iter().enumerate() {
        println!(
            "  [{i}] pid={} {:?} {:?}",
            p.pid,
            p.exe.as_deref().map(|e| e.display().to_string()),
            p.cmdline.first()
        );
    }
    match find_anchor(&chain, rules) {
        Some(i) => println!(
            "  anchor: [{i}] pid={} ({})",
            chain[i].pid,
            anchor_label(&chain[i], rules).unwrap_or_default()
        ),
        None => println!("  anchor: none"),
    }
}

#[expect(clippy::expect_used, reason = "demo: a failed bind or connect ends the program")]
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    rt.block_on(async {
        match (a.get(1).map(String::as_str), a.get(2)) {
            (Some("serve"), Some(path)) => {
                #[cfg(unix)]
                let _ = std::fs::remove_file(path);
                let l = LocalListener::bind(Path::new(path)).expect("bind");
                eprintln!("listening on {path}");
                let rules = AnchorRule::defaults();
                while let Ok(s) = l.accept().await {
                    match s.peer_cred() {
                        Err(e) => eprintln!("error: {e}"),
                        Ok(c) => show(&c, &rules),
                    }
                }
            }
            (Some("connect"), Some(path)) => {
                let _s = LocalStream::connect(Path::new(path)).await.expect("connect");
                println!("connected");
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
            _ => eprintln!("usage: peer_demo serve|connect <socketpath>"),
        }
    });
}
