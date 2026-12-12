//! `sesa-gui` binary.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match sesa_gui::parse_args(&args) {
        Ok(background) => sesa_gui::app::run(background),
        Err((msg, code)) => {
            if code == 0 {
                println!("{msg}");
            } else {
                eprintln!("{msg}");
            }
            std::process::exit(i32::from(code));
        }
    }
}
