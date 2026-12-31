use std::fmt::Debug;
use std::fs::DirEntry;
use std::io;
use std::path::Path;

/// Where the content of a file, or the list of a folder, lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Residence {
    Local,
    /// Reading it would make the system fetch it from the provider.
    CloudOnlyFile,
    /// Listing it would do the same.
    CloudOnlyFolder,
}

/// Tells where something lies without opening it. Tests put their own source in place of the system.
pub trait ResidenceSource: Debug + Send + Sync {
    /// From the listing in which the entry was found.
    fn of_entry(&self, entry: &DirEntry) -> io::Result<Residence>;

    /// For a path without such an entry at hand, and to look again later.
    fn of_path(&self, path: &Path) -> io::Result<Residence>;
}

/// Asks the operating system. Only Windows is known to mark such files; elsewhere all are local.
///
/// What a listing of a OneDrive folder shows to a program like this one (Windows 11, 10.0.26300):
/// `RECALL_ON_DATA_ACCESS` for every file that lies only in the cloud and for no other. The system
/// hides `OFFLINE` and the reparse point from programs that do not ask for them. No folder there
/// carried a mark. `RECALL_ON_OPEN` appears in listings only, never on an opened file.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResidence;

#[cfg(not(windows))]
impl ResidenceSource for SystemResidence {
    fn of_entry(&self, _entry: &DirEntry) -> io::Result<Residence> {
        Ok(Residence::Local)
    }

    fn of_path(&self, _path: &Path) -> io::Result<Residence> {
        Ok(Residence::Local)
    }
}

#[cfg(windows)]
impl ResidenceSource for SystemResidence {
    fn of_entry(&self, entry: &DirEntry) -> io::Result<Residence> {
        use std::os::windows::fs::MetadataExt;

        // On Windows this is what the listing said; the file is not opened.
        entry
            .metadata()
            .map(|metadata| judge(metadata.file_attributes()))
    }

    /// Asks the folder for this one entry, because even an opening without any right to read could
    /// fetch a file that is marked `RECALL_ON_OPEN`.
    fn of_path(&self, path: &Path) -> io::Result<Residence> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, WIN32_FIND_DATAW,
        };

        // The top of a drive or share is in no listing.
        if path.file_name().is_none() {
            return Ok(Residence::Local);
        }
        let name = listing_name(path)?;
        let mut found = WIN32_FIND_DATAW::default();
        // SAFETY: the name ends with a zero and lives through the call; the out pointer is a live, writable structure of the requested class. / GÜVENLİK: ad sıfırla biter ve çağrı boyunca yaşar; çıkış işaretçisi istenen sınıfın canlı ve yazılabilir yapısıdır.
        let search = unsafe {
            FindFirstFileExW(
                name.as_ptr(),
                FindExInfoBasic,
                (&raw mut found).cast(),
                FindExSearchNameMatch,
                std::ptr::null(),
                0,
            )
        };
        if search == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the handle comes from the successful search above and is closed once. / GÜVENLİK: tutamaç yukarıdaki başarılı aramadan gelir ve bir kez kapatılır.
        unsafe { FindClose(search) };
        Ok(judge(found.dwFileAttributes))
    }
}

/// The path in the form that has no length limit, as UTF-16 with a zero at the end.
#[cfg(windows)]
fn listing_name(path: &Path) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Component, Prefix};

    let path = std::path::absolute(path)?;
    let wide = |text: &str| text.encode_utf16().collect::<Vec<_>>();
    let given: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .take_while(|unit| *unit != 0)
        .collect();
    let (start, rest) = match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(_) => (wide(r"\\?\"), &given[..]),
            Prefix::UNC(..) => (wide(r"\\?\UNC\"), &given[2..]),
            _ => (wide(""), &given[..]),
        },
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    // A search reads these signs as patterns and could answer for another entry.
    let is_pattern = |unit: &u16| "*?<>\"".encode_utf16().any(|sign| sign == *unit);
    let after_prefix = if start.is_empty() { 4 } else { 0 };
    if rest.iter().skip(after_prefix).any(is_pattern) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut name = [&start[..], rest].concat();
    while name.last() == Some(&u16::from(b'\\')) {
        name.pop();
    }
    name.push(0);
    Ok(name)
}

#[cfg(windows)]
fn judge(attributes: u32) -> Residence {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
        FILE_ATTRIBUTE_RECALL_ON_OPEN,
    };

    const ELSEWHERE: u32 = FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        | FILE_ATTRIBUTE_RECALL_ON_OPEN;
    match (
        attributes & ELSEWHERE != 0,
        attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
    ) {
        (false, _) => Residence::Local,
        (true, false) => Residence::CloudOnlyFile,
        (true, true) => Residence::CloudOnlyFolder,
    }
}

#[cfg(all(test, windows))]
pub(crate) mod tests {
    use super::{Residence, ResidenceSource, SystemResidence, judge};
    use std::fs;
    use std::path::{Path, PathBuf};
    use tempfile::tempdir;

    /// `OFFLINE` is the only one of the three marks that an ordinary program may set.
    pub(crate) fn mark_offline(path: &Path) {
        let done = std::process::Command::new("attrib")
            .arg("+O")
            .arg(path)
            .status()
            .expect("attrib should run");
        assert!(done.success());
    }

    #[test]
    fn each_of_the_three_marks_means_elsewhere() {
        for mark in [0x1000, 0x4_0000, 0x40_0000] {
            assert_eq!(judge(0x20 | mark), Residence::CloudOnlyFile);
            assert_eq!(judge(0x10 | mark), Residence::CloudOnlyFolder);
        }
        // Archive, pinned, unpinned, sparse, reparse point.
        for other in [0x20, 0x8_0000, 0x10_0000, 0x200, 0x400] {
            assert_eq!(judge(other), Residence::Local);
        }
    }

    #[test]
    fn a_path_is_judged_as_its_entry_in_the_listing() {
        let directory = tempdir().expect("temporary directory should be created");
        let root = directory.path();
        let mut long = PathBuf::from(format!(r"\\?\{}", root.display()));
        for _ in 0..4 {
            long.push("uzun klasör adı ".to_owned() + &"x".repeat(80));
        }
        fs::create_dir_all(&long).expect("long folder should be created");
        let files = [
            root.join("here.bin"),
            root.join("away ğ 文件.bin"),
            long.join("here.bin"),
        ];
        for file in &files {
            fs::write(file, b"content").expect("fixture should be written");
        }
        mark_offline(&files[1]);
        let source = SystemResidence;
        assert_eq!(source.of_path(&files[0]).unwrap(), Residence::Local);
        assert_eq!(source.of_path(&files[1]).unwrap(), Residence::CloudOnlyFile);
        assert_eq!(source.of_path(&files[2]).unwrap(), Residence::Local);
        assert_eq!(source.of_path(root).unwrap(), Residence::Local);
        assert_eq!(
            source
                .of_path(&PathBuf::from(format!("{}\\", root.display())))
                .unwrap(),
            Residence::Local
        );
        assert_eq!(source.of_path(Path::new(r"C:\")).unwrap(), Residence::Local);
        for entry in fs::read_dir(root).expect("folder should be listed") {
            let entry = entry.expect("entry");
            assert_eq!(
                source.of_entry(&entry).unwrap(),
                source.of_path(&entry.path()).unwrap()
            );
        }
        // Nothing is said about a missing file or for a pattern that would match another one.
        for name in ["missing.bin", "here.*", "her?.bin"] {
            assert!(source.of_path(&root.join(name)).is_err(), "{name}");
        }
    }
}
