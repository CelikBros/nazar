use nazar_agent::{end_with_input, serve, serve_with_database_store};
use nazar_ipc_client::AgentClient;
use nazar_protocol::{END_WITH_INPUT_ARGUMENT, MAX_QUICK_SCAN_DURATION_MS};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Nazar Agent error / Nazar Agent hatası: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments
        .first()
        .is_some_and(|argument| argument == END_WITH_INPUT_ARGUMENT)
    {
        arguments.remove(0);
        end_with_input()?;
    }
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
        [command, endpoint, token] if command == "quick" => {
            let client = AgentClient::new(endpoint.clone(), token.clone(), None)?;
            let response = client.scan_quick_with_progress_for(
                "cli-scan-1".to_owned(),
                MAX_QUICK_SCAN_DURATION_MS,
                None,
                |_| {},
            )?;
            println!("{}", serde_json::to_string(&response)?);
        }
        [command, endpoint, token, scan_id] if command == "cancel" => {
            let client = AgentClient::new(endpoint.clone(), token.clone(), None)?;
            let response = client.cancel_scan(scan_id.clone())?;
            println!("{}", serde_json::to_string(&response)?);
        }
        _ => {
            return Err(
                "usage / kullanım: nazar-agent <serve|health|scan|quick|cancel> <endpoint> <64-char-session-token> [path-or-scan-id|database-root public-key [expected-package-sha256]]"
                    .into(),
            );
        }
    }
    Ok(())
}
