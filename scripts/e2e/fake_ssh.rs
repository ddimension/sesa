//! Test helper of `scripts/e2e-wine.sh`: the "ssh" of the Windows daemon under wine. A Windows
//! process cannot hand its pipes to a Linux program there, so this program carries stdin and
//! stdout over loopback TCP to the driver (`scripts/e2e_windows.py`), which runs the remote
//! command on the socket. No authentication, no encryption: dummy data on the test machine only.

use std::io::{Read, Write};
use std::net::TcpStream;

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `ssh -G` (and anything without a remote command) succeeds without output.
    let Some(at) = args.iter().position(|a| a == "--") else {
        return Ok(());
    };
    if args.first().is_some_and(|a| a == "-G") {
        return Ok(());
    }
    let addr = std::env::var("SESA_E2E_SSH_ADDR").expect("SESA_E2E_SSH_ADDR");
    let mut tcp = TcpStream::connect(addr)?;
    // all arguments, tab separated: the driver logs them and runs what follows the destination
    writeln!(tcp, "{}\t{}", at, args.join("\t"))?;
    let mut up = tcp.try_clone()?;
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut up);
        let _ = up.shutdown(std::net::Shutdown::Write);
    });
    let mut buf = [0u8; 8192];
    let mut out = std::io::stdout().lock();
    loop {
        let n = tcp.read(&mut buf)?;
        if n == 0 {
            std::process::exit(0); // the stdin thread may still block
        }
        out.write_all(&buf[..n])?;
        out.flush()?;
    }
}
