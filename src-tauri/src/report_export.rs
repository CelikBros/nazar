//! Writes the text of a report to a place that the person chooses. Nothing is sent anywhere.
//! Rapor metnini kişinin seçtiği yere yazar. Hiçbir yere bir şey gönderilmez.
//!
//! The text holds what the page has shown as its preview, and it is written exactly so. The
//! chosen path is neither told to the page nor put into an error.

use serde::Serialize;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};
use tauri::{AppHandle, async_runtime};
use tauri_plugin_dialog::DialogExt;

/// A report of 64 KiB written out with its explanations stays far below this.
const MAX_TEXT_BYTES: usize = 1024 * 1024;
const MAX_NAME_CHARS: usize = 80;
const DEFAULT_NAME: &str = "nazar-report";
const EXTENSION: &str = "txt";
/// Names that Windows gives to devices, with any extension.
const DEVICE_NAMES: [&str; 6] = ["con", "prn", "aux", "nul", "conin$", "conout$"];

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportExport {
    Saved,
    Cancelled,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportExportError {
    /// Empty, too long, or with a control character other than a line feed.
    InvalidText,
    NotSaved,
}

#[tauri::command]
pub async fn save_report_text(
    text: String,
    suggested_name: String,
    app: AppHandle,
) -> Result<ReportExport, ReportExportError> {
    if !is_valid_text(&text) {
        return Err(ReportExportError::InvalidText);
    }
    let Some(chosen) = pick_place(&app, safe_name(&suggested_name)).await? else {
        return Ok(ReportExport::Cancelled);
    };
    write_text(chosen, &text)
        .map(|()| ReportExport::Saved)
        .map_err(|_| ReportExportError::NotSaved)
}

async fn pick_place(app: &AppHandle, name: String) -> Result<Option<PathBuf>, ReportExportError> {
    let (tx, mut rx) = async_runtime::channel(1);
    app.dialog()
        .file()
        .set_title("Save the report / Raporu kaydedin")
        .add_filter("Text / Metin", &[EXTENSION])
        .set_file_name(name)
        .save_file(move |selection| {
            let _ = tx.blocking_send(selection);
        });

    rx.recv()
        .await
        .ok_or(ReportExportError::NotSaved)?
        .map(|file_path| {
            file_path
                .into_path()
                .map_err(|_| ReportExportError::NotSaved)
        })
        .transpose()
}

fn is_valid_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_TEXT_BYTES
        && !text
            .chars()
            .any(|character| character.is_control() && character != '\n')
}

/// Only a suggestion for the dialog, but one that is a plain name on every system.
fn safe_name(suggested: &str) -> String {
    let stem = suggested
        .strip_suffix(".txt")
        .unwrap_or(suggested)
        .chars()
        .take(MAX_NAME_CHARS)
        .map(|character| match character {
            ' ' | '.' | '-' | '_' => character,
            _ if character.is_alphanumeric() => character,
            _ => '-',
        })
        .collect::<String>();
    let stem = stem.trim_matches([' ', '.']);
    let first = stem
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_lowercase();
    let is_port = ["com", "lpt"].iter().any(|port| {
        first
            .strip_prefix(port)
            .is_some_and(|number| number.chars().count() == 1)
    });
    if !stem.chars().any(char::is_alphanumeric) {
        format!("{DEFAULT_NAME}.{EXTENSION}")
    } else if is_port || DEVICE_NAMES.contains(&first.as_str()) {
        format!("{DEFAULT_NAME}-{stem}.{EXTENSION}")
    } else {
        format!("{stem}.{EXTENSION}")
    }
}

/// Written beside its place, flushed and put there in one step. The dialog has asked before it
/// lets an existing file be chosen; when the extension is added here nobody was asked about the
/// new name, so then nothing is replaced.
fn write_text(chosen: PathBuf, text: &str) -> io::Result<()> {
    let has_extension = chosen
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case(EXTENSION));
    let place = if has_extension {
        chosen
    } else {
        let mut place = chosen.into_os_string();
        place.push(".");
        place.push(EXTENSION);
        PathBuf::from(place)
    };
    if !has_extension {
        // Takes the name, or fails when there is something already.
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&place)?;
    }
    let written = put_in_place(&place, text);
    if written.is_err() && !has_extension {
        let _ = fs::remove_file(&place);
    }
    written
}

fn put_in_place(place: &Path, text: &str) -> io::Result<()> {
    let mut random = [0_u8; 8];
    getrandom::fill(&mut random).map_err(|_| io::ErrorKind::Other)?;
    let aside = place.with_file_name(format!(".nazar-{}.new", hex::encode(random)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&aside)?;
    let written = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    let written = written.and_then(|()| fs::rename(&aside, place));
    if written.is_err() {
        let _ = fs::remove_file(&aside);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            let mut random = [0_u8; 8];
            getrandom::fill(&mut random).unwrap();
            let path = std::env::temp_dir().join(format!("nazar-export-{}", hex::encode(random)));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<_> = fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_plain_text_of_a_limited_size_is_accepted() {
        assert!(is_valid_text("Satır bir\nİkinci satır: ğüşiöç 漢字\n"));
        assert!(is_valid_text(&"a".repeat(MAX_TEXT_BYTES)));
        assert!(!is_valid_text(&"a".repeat(MAX_TEXT_BYTES + 1)));
        assert!(!is_valid_text(""));
        for control in ['\r', '\t', '\0', '\u{1b}', '\u{7f}', '\u{85}', '\u{9b}'] {
            assert!(!is_valid_text(&format!("a{control}b")), "{control:?}");
        }
    }

    #[test]
    fn a_suggested_name_is_a_plain_name() {
        for (suggested, name) in [
            ("nazar-rapor-2026-12-31.txt", "nazar-rapor-2026-12-31.txt"),
            ("Rapor ğüşİ", "Rapor ğüşİ.txt"),
            ("", "nazar-report.txt"),
            ("...", "nazar-report.txt"),
            ("///", "nazar-report.txt"),
            ("..\\..\\Startup\\x.bat", "-..-Startup-x.bat.txt"),
            ("/etc/passwd", "-etc-passwd.txt"),
            ("C:stream:x", "C-stream-x.txt"),
            ("a\nb\u{202e}txt.exe", "a-b-txt.exe.txt"),
            ("name. . ", "name.txt"),
            ("CON", "nazar-report-CON.txt"),
            ("nul.txt", "nazar-report-nul.txt"),
            ("com1.log", "nazar-report-com1.log.txt"),
            ("company", "company.txt"),
        ] {
            assert_eq!(safe_name(suggested), name, "{suggested:?}");
        }
        assert_eq!(safe_name(&"ğ".repeat(500)).chars().count(), 84);
    }

    #[test]
    fn the_text_is_written_exactly_and_nothing_is_left_beside_it() {
        let folder = Folder::new();
        let place = folder.0.join("Rapor ğ.txt");
        let text = "Birinci\nİkinci\n";
        write_text(place.clone(), text).unwrap();
        assert_eq!(fs::read(&place).unwrap(), text.as_bytes());
        // The dialog has asked about this one.
        write_text(place.clone(), "yeni\n").unwrap();
        assert_eq!(fs::read(&place).unwrap(), b"yeni\n");
        assert_eq!(folder.names(), ["Rapor ğ.txt"]);
    }

    #[test]
    fn an_added_extension_never_replaces_a_file() {
        let folder = Folder::new();
        write_text(folder.0.join("report"), "one\n").unwrap();
        write_text(folder.0.join("start.bat"), "two\n").unwrap();
        assert_eq!(folder.names(), ["report.txt", "start.bat.txt"]);
        assert!(write_text(folder.0.join("report"), "three\n").is_err());
        assert_eq!(fs::read(folder.0.join("report.txt")).unwrap(), b"one\n");
        assert_eq!(folder.names(), ["report.txt", "start.bat.txt"]);
    }

    #[test]
    fn a_failure_leaves_nothing_behind() {
        let folder = Folder::new();
        let place = folder.0.join("taken.txt");
        fs::create_dir_all(place.join("x")).unwrap();
        assert!(write_text(place, "text\n").is_err());
        assert!(write_text(folder.0.join("missing").join("a.txt"), "text\n").is_err());
        assert_eq!(folder.names(), ["taken.txt"]);
    }
}
