//! The licences of everything the installation carries, as the build wrote them.
//! Kurulumun taşıdığı her şeyin lisansları; derlemenin yazdığı biçimde.

use serde::Serialize;
use std::{fs::File, io::Read, path::Path};
use tauri::{AppHandle, Manager};

/// Beside the program; `scripts/build-trial.mjs` puts it there. Other builds carry none.
const NOTICES_FILE: &str = "licenses/THIRD-PARTY-NOTICES.txt";
const MAX_NOTICES_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NoticesError {
    NotFound,
}

#[tauri::command]
pub async fn get_third_party_notices(app: AppHandle) -> Result<String, NoticesError> {
    let installation = app
        .path()
        .resource_dir()
        .map_err(|_| NoticesError::NotFound)?;
    read_notices(&installation)
}

fn read_notices(installation: &Path) -> Result<String, NoticesError> {
    let mut text = String::new();
    File::open(installation.join(NOTICES_FILE))
        .and_then(|file| file.take(MAX_NOTICES_BYTES).read_to_string(&mut text))
        .map_err(|_| NoticesError::NotFound)?;
    if text.is_empty() {
        return Err(NoticesError::NotFound);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::{NOTICES_FILE, NoticesError, read_notices};
    use std::fs;

    #[test]
    fn notices_come_from_the_installation_or_are_reported_missing() {
        let mut random = [0_u8; 8];
        getrandom::fill(&mut random).unwrap();
        let installation =
            std::env::temp_dir().join(format!("nazar-notices-{}", hex::encode(random)));
        assert_eq!(read_notices(&installation), Err(NoticesError::NotFound));

        let file = installation.join(NOTICES_FILE);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "").unwrap();
        assert_eq!(read_notices(&installation), Err(NoticesError::NotFound));
        fs::write(&file, "ClamAV ğüş").unwrap();
        assert_eq!(read_notices(&installation).as_deref(), Ok("ClamAV ğüş"));

        fs::remove_dir_all(&installation).unwrap();
    }
}
