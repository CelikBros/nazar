use ergenekon_agent::{request_health, serve};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Ergenekon Agent error / Ergenekon Agent hatası: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [command, endpoint, token] if command == "serve" => {
            serve(endpoint, token.clone())?;
        }
        [command, endpoint, token] if command == "health" => {
            let response = request_health(endpoint, token.clone())?;
            println!("{}", serde_json::to_string(&response)?);
        }
        _ => {
            return Err(
                "usage / kullanım: ergenekon-agent <serve|health> <endpoint> <64-char-session-token>"
                    .into(),
            );
        }
    }
    Ok(())
}
