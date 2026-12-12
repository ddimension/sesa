//! `peer_demo serve <socket>` prints peer info per connection, `peer_demo connect <socket>` connects.
use sesa_ipc::peer::{AnchorRule, PeerCred, anchor_label, find_anchor, process_chain};
use std::os::unix::net::{UnixListener, UnixStream};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match (a.get(1).map(String::as_str), a.get(2)) {
        (Some("serve"), Some(path)) => {
            let _ = std::fs::remove_file(path);
            let l = UnixListener::bind(path).expect("bind");
            eprintln!("listening on {path}");
            let rules = AnchorRule::defaults();
            for s in l.incoming().flatten() {
                match PeerCred::from_socket(&s) {
                    Err(e) => eprintln!("error: {e}"),
                    Ok(c) => {
                        println!(
                            "peer pid={} uid={} gid={} pidfd={}",
                            c.pid,
                            c.uid,
                            c.gid,
                            c.pidfd.is_some()
                        );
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
                        match find_anchor(&chain, &rules) {
                            Some(i) => println!(
                                "  anchor: [{i}] pid={} ({})",
                                chain[i].pid,
                                anchor_label(&chain[i], &rules).unwrap_or_default()
                            ),
                            None => println!("  anchor: none"),
                        }
                    }
                }
            }
        }
        (Some("connect"), Some(path)) => {
            let _s = UnixStream::connect(path).expect("connect");
            println!("connected");
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        _ => eprintln!("usage: peer_demo serve|connect <socketpath>"),
    }
}
