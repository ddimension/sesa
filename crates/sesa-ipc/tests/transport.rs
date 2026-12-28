//! The local transport on both platforms: connect, peer identification, data and end of stream.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]

use sesa_ipc::transport::{LocalListener, LocalStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

#[test]
fn connect_identify_and_exchange() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sock");
        let l = LocalListener::bind(&path).unwrap();
        // A second listener on the same name is refused. Wine ignores
        // FILE_FLAG_FIRST_PIPE_INSTANCE, so this needs real Windows there.
        if !cfg!(windows) || std::env::var_os("WINEPREFIX").is_none() {
            assert_eq!(
                LocalListener::bind(&path).err().unwrap().kind(),
                std::io::ErrorKind::AddrInUse
            );
        }
        // Two clients in a row: the next instance exists after an accept.
        for _ in 0..2 {
            let (client, server) = tokio::join!(LocalStream::connect(&path), l.accept());
            let (mut client, mut server) = (client.unwrap(), server.unwrap());
            let cred = server.peer_cred().unwrap();
            assert_eq!(cred.pid, std::process::id());
            assert!(cred.is_current_user() && cred.is_alive());
            assert_eq!(client.peer_cred().unwrap().pid, std::process::id());
            client.write_all(b"ping").await.unwrap();
            let mut b = [0u8; 4];
            server.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
            server.write_all(b"pong").await.unwrap();
            drop(server);
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"pong");
        }
    });
}

/// Data written just before the server drops the stream must arrive completely.
#[test]
fn large_reply_survives_an_immediate_drop() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.sock");
        let l = LocalListener::bind(&path).unwrap();
        let (client, server) = tokio::join!(LocalStream::connect(&path), l.accept());
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        let big: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        let send = big.clone();
        let writer = async move {
            server.write_all(&send).await.unwrap();
            server.shutdown().await.unwrap();
        };
        let mut got = Vec::new();
        let ((), n) = tokio::join!(writer, client.read_to_end(&mut got));
        assert_eq!(n.unwrap(), big.len());
        assert!(got == big);
    });
}

#[test]
fn connect_without_listener_is_not_found() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let e = LocalStream::connect(&dir.path().join("none.sock")).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
    });
}

#[cfg(windows)]
#[test]
fn pipe_names() {
    use sesa_ipc::transport::pipe_name;
    use std::path::Path;
    let a = pipe_name(Path::new(r"C:\u\run\sesad.sock")).unwrap();
    assert!(a.starts_with(r"\\.\pipe\sesa-") && a.contains("-sesad.sock-"));
    assert_eq!(a, pipe_name(Path::new("c:/U/run/sesad.sock")).unwrap());
    assert_ne!(a, pipe_name(Path::new(r"C:\u\other\sesad.sock")).unwrap());
    assert_eq!(pipe_name(Path::new(r"\\.\pipe\mine")).unwrap(), r"\\.\pipe\mine");
}
