use ergenekon_agent::serve;
use ergenekon_ipc_client::AgentClient;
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
            let client = AgentClient::new(endpoint.clone(), token.clone(), None)?;
            let response = client.health()?;
            println!("{}", serde_json::to_string(&response)?);
        }
        [command, endpoint, token, path] if command == "scan" => {
            let client = AgentClient::new(endpoint.clone(), token.clone(), None)?;
            let response = client.scan_path("cli-scan-1".to_owned(), path.clone())?;
            println!("{}", serde_json::to_string(&response)?);
        }
        [command, endpoint, token, scan_id] if command == "cancel" => {
            let client = AgentClient::new(endpoint.clone(), token.clone(), None)?;
            let response = client.cancel_scan(scan_id.clone())?;
            println!("{}", serde_json::to_string(&response)?);
        }
        _ => {
            return Err(
                "usage / kullanım: ergenekon-agent <serve|health|scan|cancel> <endpoint> <64-char-session-token> [path-or-scan-id]"
                    .into(),
            );
        }
    }
    Ok(())
}
