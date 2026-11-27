fn main() -> std::process::ExitCode {
    let mut out = std::io::stdout();
    match tandemsec::run(std::env::args_os(), &mut out) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        // clap's own messages already start with "error:" and carry usage.
        Err(e) => {
            match e.downcast_ref::<clap::Error>() {
                Some(usage) => eprint!("{usage}"),
                None => eprintln!("error: {e}"),
            }
            std::process::ExitCode::FAILURE
        }
    }
}
