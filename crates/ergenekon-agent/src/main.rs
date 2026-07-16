use ergenekon_agent::{serve, serve_with_database_store};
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
        [command, endpoint, token, database_root, public_key] if command == "serve" => {
            serve_with_database_store(endpoint, token.clone(), database_root, public_key, None)?;
        }
        [
            command,
            endpoint,
            token,
            database_root,
            public_key,
            expected_package_sha256,
        ] if command == "serve" => {
            serve_with_database_store(
                endpoint,
                token.clone(),
                database_root,
                public_key,
                Some(expected_package_sha256),
            )?;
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
                "usage / kullanım: ergenekon-agent <serve|health|scan|cancel> <endpoint> <64-char-session-token> [path-or-scan-id|database-root public-key [expected-package-sha256]]"
                    .into(),
            );
        }
    }
    Ok(())
}
