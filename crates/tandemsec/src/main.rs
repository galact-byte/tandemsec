fn main() -> std::process::ExitCode {
    let mut out = std::io::stdout();
    match tandemsec::run(std::env::args_os(), &mut out) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
