//! Imitates `freshclam` for the update tests. It carries out the lines of `updater.txt` beside
//! the program, one command each; the directory it works on is the one from `--datadir=`.
//! Güncelleme testleri için `freshclam` taklidi; yanındaki `updater.txt` satırlarını uygular.

use std::fs;
use std::io::{Write, stdout};
use std::path::{Path, PathBuf};
use std::process::{Command, exit};
use std::thread::sleep;
use std::time::Duration;

fn say(line: &str) {
    let mut out = stdout();
    let _ = out.write_all(line.as_bytes());
    let _ = out.write_all(b"\r\n");
    let _ = out.flush();
}

/// A file with an official header; `tag` makes contents differ.
fn write_database(path: &Path, version: &str, built: &str, tag: &str) {
    let mut content =
        format!("ClamAV-VDB:30 Dec 2026 06-25 +0000:{version}:80:90:md5:signature:builder:{built}");
    while content.len() < 512 {
        content.push(' ');
    }
    content.push_str(tag);
    fs::write(path, content).unwrap_or_else(|_| exit(51));
}

/// As the real one: the new form replaces the old one, and only a `.cvd` has a `.sign`.
fn deliver(directory: &Path, file: &str, version: &str, built: &str, tag: &str) {
    let (database, form) = file.split_once('.').unwrap_or_else(|| exit(52));
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if name.starts_with(&format!("{database}.")) || name.starts_with(&format!("{database}-")) {
            fs::remove_file(entry.path()).unwrap_or_else(|_| exit(53));
        }
    }
    write_database(&directory.join(file), version, built, tag);
    if form == "cvd" {
        let sign = format!("{database}-{version}.cvd.sign");
        fs::write(directory.join(sign), format!("signature {tag}")).unwrap();
    }
}

fn write_state(directory: &Path, until: &str) {
    let mut state = b"FreshClamData\x01\x00\x00\x0000000000-0000-4000-8000-000000000000".to_vec();
    state.resize(61, 0);
    state.extend(until.parse::<u64>().unwrap().to_le_bytes());
    state.resize(90, 0);
    fs::write(directory.join("freshclam.dat"), state).unwrap();
}

fn main() {
    // Only asked by `probe`, for a second process.
    if std::env::args().any(|argument| argument == "--version") {
        return;
    }
    let program = std::env::current_exe().unwrap_or_else(|_| exit(41));
    let script = fs::read_to_string(program.with_file_name("updater.txt")).unwrap_or_default();
    let directory = std::env::args()
        .find_map(|argument| argument.strip_prefix("--datadir=").map(PathBuf::from))
        .unwrap_or_default();

    for line in script.lines() {
        let (command, rest) = line.split_once(' ').unwrap_or((line, ""));
        let words: Vec<&str> = rest.split(' ').collect();
        match command {
            "say" => say(rest),
            "db" => deliver(&directory, words[0], words[1], words[2], words[3]),
            "add" => write_database(&directory.join(words[0]), words[1], words[2], ""),
            "write" => fs::write(directory.join(words[0]), words[1]).unwrap(),
            "remove" => fs::remove_file(directory.join(words[0])).unwrap(),
            "mkdir" => fs::create_dir_all(directory.join(words[0])).unwrap(),
            "readonly" => {
                let path = directory.join(words[0]);
                fs::write(&path, "left behind").unwrap();
                let mut permissions = fs::metadata(&path).unwrap().permissions();
                permissions.set_readonly(true);
                fs::set_permissions(&path, permissions).unwrap();
            }
            "state" => write_state(&directory, words[0]),
            "need-state" => {
                if !directory.join("freshclam.dat").exists() {
                    exit(54);
                }
            }
            // A sign of life outside the directory that is removed.
            "beat" => {
                let mut file = fs::File::create(rest).unwrap();
                loop {
                    file.write_all(b".").unwrap();
                    sleep(Duration::from_millis(20));
                }
            }
            // Until the test makes this file.
            "wait" => {
                while !Path::new(rest).exists() {
                    sleep(Duration::from_millis(10));
                }
            }
            // As with an answer that does not end; stops by itself at 64 MiB.
            "grow" => {
                let mut file = fs::File::create(directory.join(words[0])).unwrap();
                for _ in 0..64 {
                    file.write_all(&vec![0; 1024 * 1024]).unwrap();
                    sleep(Duration::from_millis(20));
                }
            }
            "hang" => loop {
                sleep(Duration::from_secs(1));
            },
            "crash" => std::process::abort(),
            "exit" => exit(rest.parse().unwrap()),
            // Reports what the confinement allows.
            "probe" => {
                let mut names: Vec<String> = std::env::vars_os()
                    .map(|(name, _)| name.to_string_lossy().into_owned())
                    .collect();
                names.sort_unstable();
                let second = Command::new(&program).arg("--version").output().is_ok();
                let place = std::env::current_dir().unwrap() == program.parent().unwrap();
                say(&format!(
                    "probe {} second={second} beside-program={place}",
                    names.join(",")
                ));
                return;
            }
            "memory" => {
                let mut blocks = Vec::new();
                for _ in 0..64 {
                    blocks.push(vec![1_u8; 16 * 1024 * 1024]);
                }
                say(&format!("memory {}", blocks.len()));
            }
            _ => exit(50),
        }
    }
}
