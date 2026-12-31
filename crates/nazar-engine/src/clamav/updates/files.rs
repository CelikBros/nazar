//! Small files of the store and the removal of its directories.
//! Deponun küçük dosyaları ve dizinlerinin silinmesi.

use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::thread;
use std::time::Duration;

const MAX_SMALL_FILE_BYTES: u64 = 64 * 1024;
/// Another program, such as an antivirus, can hold a file for a moment.
const ATTEMPTS: u32 = 20;
const PAUSE: Duration = Duration::from_millis(100);

const MARK_FILE: &str = "nazar.mark";
/// A directory without exactly this is not certainly ours.
const MARK: &[u8] = b"Nazar signature store / Nazar imza deposu\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadFailure {
    Missing,
    Damaged,
    Unreadable,
}

pub(super) type Lines = Vec<(String, String)>;

/// Text lines `KEY VALUE` between a title and a checksum. The checksum shows damage; it is no
/// protection against someone who writes the file deliberately.
pub(super) fn seal(title: &str, lines: &[(String, String)]) -> Vec<u8> {
    let mut text = format!("{title} 1\n");
    for (key, value) in lines {
        text.push_str(&format!("{key} {value}\n"));
    }
    let digest = hex::encode(Sha256::digest(text.as_bytes()));
    text.push_str(&format!("sha256 {digest}\n"));
    text.into_bytes()
}

fn unseal(title: &str, bytes: &[u8]) -> Option<Lines> {
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    let (body, last) = text.rsplit_once('\n')?;
    let digest = last.strip_prefix("sha256 ")?;
    let sealed = &bytes[..=body.len()];
    if hex::encode(Sha256::digest(sealed)) != digest {
        return None;
    }
    let mut lines = body.lines();
    if lines.next()? != format!("{title} 1") {
        return None;
    }
    lines
        .map(|line| {
            line.split_once(' ')
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
        })
        .collect()
}

pub(super) fn read_sealed(path: &Path, title: &str) -> Result<Lines, ReadFailure> {
    unseal(title, &read_small(path)?).ok_or(ReadFailure::Damaged)
}

/// Reads a small regular file without following a link.
pub(super) fn read_small(path: &Path) -> Result<Vec<u8>, ReadFailure> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        match read_once(path) {
            Ok(Some(bytes)) => return Ok(bytes),
            Ok(None) => return Err(ReadFailure::Damaged),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(ReadFailure::Missing);
            }
            Err(_) if attempt < ATTEMPTS => thread::sleep(PAUSE),
            Err(_) => return Err(ReadFailure::Unreadable),
        }
    }
}

fn read_once(path: &Path) -> io::Result<Option<Vec<u8>>> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_SMALL_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= MAX_SMALL_FILE_BYTES).then_some(bytes))
}

pub(super) const ASIDE_SUFFIX: &str = ".new";

/// Writes the content aside, flushes it and puts it in place in one step: a reader sees the old
/// file or the new one. Only the holder of the store lock calls this.
pub(super) fn replace(path: &Path, content: &[u8], written: impl FnOnce()) -> io::Result<()> {
    let mut aside = path.as_os_str().to_owned();
    aside.push(ASIDE_SUFFIX);
    let aside = Path::new(&aside);
    match fs::remove_file(aside) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(aside)?;
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    written();
    rename(aside, path)
}

/// Also flushes the directory where the system can do that.
pub(super) fn rename(from: &Path, to: &Path) -> io::Result<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        match fs::rename(from, to) {
            Ok(()) => break,
            Err(error) if attempt == ATTEMPTS || error.kind() == io::ErrorKind::NotFound => {
                return Err(error);
            }
            Err(_) => thread::sleep(PAUSE),
        }
    }
    match to.parent() {
        Some(parent) => flush_directory(parent),
        None => Ok(()),
    }
}

pub(super) fn flush_directory(directory: &Path) -> io::Result<()> {
    // Windows gives no way to do this without special rights.
    if cfg!(unix) {
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

/// On Windows a junction counts as a link here, too.
pub(super) fn is_real_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

pub(super) fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
}

/// Makes a new directory of the store.
pub(super) fn create_marked(directory: &Path) -> io::Result<()> {
    fs::create_dir(directory)?;
    let mut mark = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(MARK_FILE))?;
    mark.write_all(MARK)?;
    mark.sync_all()
}

pub(super) fn is_marked(directory: &Path) -> bool {
    is_real_directory(directory)
        && read_small(&directory.join(MARK_FILE)).is_ok_and(|content| content == MARK)
}

fn is_mark(name: &str) -> bool {
    name == MARK_FILE
}

/// Removes a directory of ours; `false` when something of it is left. Whatever does not carry our
/// mark stays, and that is no failure. The mark goes last, so that a removal that was
/// interrupted can be continued.
pub(super) fn remove_marked(directory: &Path) -> bool {
    if !is_real_directory(directory) {
        return true;
    }
    if !is_marked(directory) {
        // Interrupted before the mark was complete or after it was removed. An empty directory
        // is all that can be left then, or one with a mark that was cut short.
        let cut = directory.join(MARK_FILE);
        if read_small(&cut).is_ok_and(|content| MARK.starts_with(&content))
            && fs::read_dir(directory).is_ok_and(|entries| entries.count() == 1)
        {
            let _ = fs::remove_file(&cut);
        }
        let _ = fs::remove_dir(directory);
        return true;
    }
    let Ok(entries) = fs::read_dir(directory) else {
        return false;
    };
    let mut removed = true;
    for entry in entries {
        let Ok(entry) = entry else {
            removed = false;
            continue;
        };
        if !is_mark(&entry.file_name().to_string_lossy()) {
            removed &= remove_entry(&entry.path());
        }
    }
    removed && remove_entry(&directory.join(MARK_FILE)) && remove_entry(directory)
}

/// Removes a file, a link itself, or a directory with all that is really inside it.
pub(super) fn remove_entry(path: &Path) -> bool {
    clear_read_only(path);
    if is_real_directory(path) {
        return super::super::remove_run_directory(path);
    }
    for _ in 0..ATTEMPTS {
        // A link to a directory is removed like a directory on Windows.
        match fs::remove_file(path).or_else(|error| fs::remove_dir(path).map_err(|_| error)) {
            Ok(()) => return true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return true,
            Err(_) => thread::sleep(PAUSE),
        }
    }
    false
}

/// The updater leaves read-only files behind, which Windows does not remove.
#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
pub(super) fn clear_read_only(path: &Path) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.is_dir() {
        for entry in fs::read_dir(path).into_iter().flatten().flatten() {
            clear_read_only(&entry.path());
        }
    } else if metadata.is_file() && metadata.permissions().readonly() {
        let mut permissions = metadata.permissions();
        permissions.set_readonly(false);
        let _ = fs::set_permissions(path, permissions);
    }
}

/// Elsewhere the directory decides about removal, not the file.
#[cfg(not(windows))]
pub(super) fn clear_read_only(_path: &Path) {}
