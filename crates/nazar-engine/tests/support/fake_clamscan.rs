//! Imitates `clamscan` for the process tests. The first word of `scenario.txt` beside the
//! program selects what it does.
//! Süreç testleri için `clamscan` taklidi. Davranışı programın yanındaki `scenario.txt` seçer.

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

fn summary() {
    summary_of(2);
}

fn summary_of(signatures: u64) {
    say("");
    say("----------- SCAN SUMMARY -----------");
    say(&format!("Known viruses: {signatures}"));
    say("Engine version: 1.5.5");
    say("Scanned directories: 0");
    say("Scanned files: 1");
    say("Infected files: 0");
    say("Data scanned: 0 B");
    say("Data read: 0 B (ratio 0.00:1)");
    say("Time: 0.009 sec (0 m 0 s)");
    say("Start Date: 2026:12:30 17:42:15");
    say("End Date:   2026:12:30 17:42:15");
}

fn hang() -> ! {
    loop {
        sleep(Duration::from_secs(1));
    }
}

fn option(name: &str) -> PathBuf {
    std::env::args()
        .find_map(|argument| argument.strip_prefix(name).map(PathBuf::from))
        .unwrap_or_else(|| exit(40))
}

/// Every signature file of every `--database=` option.
fn signature_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for source in std::env::args()
        .filter_map(|argument| argument.strip_prefix("--database=").map(PathBuf::from))
    {
        if source.is_dir() {
            files.extend(
                fs::read_dir(source)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        } else {
            files.push(source);
        }
    }
    files
}

/// Loads the signatures like the real one, as far as the update tests need it: official files
/// count what their header says and must not contain `broken`; rules are looked for in the files.
/// `broken` is another word when the scenario names one, as after a change in the scanner.
/// A file of the same name as a listed one in `hold` beside the engine directory lets it wait;
/// `version` there holds the answer to `--version`.
fn scan_with_signatures(files: &[&str], broken: &str) -> ! {
    let engine = std::env::current_exe().unwrap_or_else(|_| exit(41));
    let hold = engine.parent().unwrap().with_file_name("hold");
    for file in files {
        while hold.join(Path::new(file).file_name().unwrap()).exists() {
            sleep(Duration::from_millis(10));
        }
    }
    let mut signatures = 0;
    let mut rules = Vec::new();
    for path in signature_files() {
        let content = fs::read(&path).unwrap_or_else(|_| exit(43));
        let text = String::from_utf8_lossy(&content);
        match path.extension().and_then(|extension| extension.to_str()) {
            Some("cvd" | "cld") if text.contains(broken) => {
                // The library writes to the error output, which nobody reads; the program itself
                // repeats the reason alone.
                eprintln!("LibClamAV Error: Can't load x: Malformed database");
                say("ERROR: Malformed database");
                summary_of(signatures);
                exit(2);
            }
            Some("cvd" | "cld") => {
                signatures += text
                    .split(':')
                    .nth(3)
                    .and_then(|count| count.parse::<u64>().ok())
                    .unwrap_or_else(|| exit(44));
            }
            Some("ndb") => {
                for line in text.lines() {
                    let fields: Vec<&str> = line.split(':').collect();
                    let pattern: Vec<u8> = (0..fields[3].len() / 2)
                        .map(|at| u8::from_str_radix(&fields[3][2 * at..2 * at + 2], 16).unwrap())
                        .collect();
                    rules.push((fields[0].to_owned(), pattern));
                    signatures += 1;
                }
            }
            _ => {}
        }
    }
    let mut found = 0;
    for file in files {
        let content = fs::read(file).unwrap_or_else(|_| exit(45));
        let hit = rules
            .iter()
            .find(|(_, pattern)| content.windows(pattern.len()).any(|part| part == pattern));
        match hit {
            Some((name, _)) => {
                found = 1;
                say(&format!("{file}: {name}.UNOFFICIAL FOUND"));
            }
            None => say(&format!("{file}: OK")),
        }
    }
    summary_of(signatures);
    exit(found);
}

fn can_write(path: &Path) -> bool {
    fs::OpenOptions::new().append(true).open(path).is_ok()
}

fn main() {
    let program = std::env::current_exe().unwrap_or_else(|_| exit(41));
    let scenario = fs::read_to_string(program.with_file_name("scenario.txt")).unwrap_or_default();
    let scenario = scenario.trim();

    if std::env::args().any(|argument| argument == "--version") {
        while program
            .parent()
            .unwrap()
            .with_file_name("hold")
            .join("version")
            .exists()
        {
            sleep(Duration::from_millis(10));
        }
        match scenario {
            "wrong-version" => say("ClamAV 1.5.4/28226/Wed Dec 30 06:25:00 2026"),
            "silent-version" => hang(),
            _ => say("ClamAV 1.5.5/28226/Wed Dec 30 06:25:00 2026"),
        }
        return;
    }

    let list = option("--file-list=");
    let scratch = option("--tempdir=");
    let _ = fs::write(scratch.join("left-behind.tmp"), b"left behind");
    let files = fs::read_to_string(&list).unwrap_or_else(|_| exit(42));
    let files: Vec<&str> = files.lines().collect();
    let result = |file: &str| {
        if file.contains("marker") {
            say(&format!("{file}: Test.Marker.UNOFFICIAL FOUND"));
        } else {
            say(&format!("{file}: OK"));
        }
    };
    let found = i32::from(files.iter().any(|file| file.contains("marker")));

    match scenario {
        "signatures" => scan_with_signatures(&files, "broken"),
        "crash" => {
            result(files[0]);
            std::process::abort();
        }
        "hang" => {
            result(files[0]);
            hang();
        }
        "garbage" => {
            let _ = stdout().write_all(&[0xff, 0x00, 0xfe, b'\n', b':', b' ', b'\n']);
            files.iter().for_each(|file| result(file));
            summary();
            exit(found);
        }
        "endless" => loop {
            say("still nothing useful");
        },
        "lying-exit-code" => {
            files.iter().for_each(|file| result(file));
            summary();
            exit(1 - found);
        }
        "omit-line" => {
            files.iter().skip(1).for_each(|file| result(file));
            summary();
            exit(i32::from(
                files[1..].iter().any(|file| file.contains("marker")),
            ));
        }
        "omit-summary" => {
            files.iter().for_each(|file| result(file));
            exit(found);
        }
        // Reports through its own output what the confinement allows.
        "probe" => {
            let mut open = Vec::new();
            if std::env::var_os("PATH").is_some() || std::env::var_os("USERPROFILE").is_some() {
                open.push("environment");
            }
            if can_write(Path::new(files[0])) {
                open.push("write-user-file");
            }
            if can_write(&list) {
                open.push("write-list");
            }
            if Command::new(&program).arg("--version").output().is_ok() {
                open.push("second-process");
            }
            if fs::read(files[0]).is_err() {
                open.push("cannot-read");
            }
            if !scratch.join("left-behind.tmp").exists() {
                open.push("cannot-write-scratch");
            }
            say(&format!("{}: probe[{}] FOUND", files[0], open.join(",")));
            files[1..].iter().for_each(|file| result(file));
            summary();
            exit(1);
        }
        "memory" => {
            let mut blocks = Vec::new();
            for _ in 0..64 {
                blocks.push(vec![1_u8; 16 * 1024 * 1024]);
            }
            files.iter().for_each(|file| result(file));
            summary();
            exit(found + i32::from(blocks.is_empty()));
        }
        _ => {
            if let Some(broken) = scenario.strip_prefix("signatures ") {
                scan_with_signatures(&files, broken);
            }
            files.iter().for_each(|file| result(file));
            summary();
            exit(found);
        }
    }
}
