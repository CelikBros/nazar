//! What Windows itself says about its folders, about what starts with it and about what runs.
//! Klasörler, Windows ile birlikte başlayanlar ve çalışanlar hakkında Windows'un söyledikleri.

use super::{Folder, Programs, StartupEntries, StartupEntry, Surroundings};
use nazar_engine::clamav::TEMP_DIR_SETTING;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
    ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, GetLastError,
};
use windows_sys::Win32::Globalization::{CP_ACP, MB_ERR_INVALID_CHARS, MultiByteToWideChar};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::ProcessStatus::EnumProcesses;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ,
    RegCloseKey, RegEnumValueW, RegOpenKeyExW,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_CommonStartup, FOLDERID_Desktop, FOLDERID_Downloads, FOLDERID_Startup,
    FOLDERID_Windows, KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath,
};
use windows_sys::core::GUID;

/// The longest path that Windows has, in UTF-16 units.
const MAX_PATH_UNITS: usize = 32_768;
/// The longest name of a value in the registry, with its zero.
const MAX_NAME_UNITS: usize = 16_384;
/// More than any command line; a longer value is not understood.
const MAX_VALUE_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub(crate) struct WindowsSurroundings;

impl Surroundings for WindowsSurroundings {
    fn folder(&self, folder: Folder) -> Option<PathBuf> {
        match folder {
            Folder::Downloads => known_folder(&FOLDERID_Downloads),
            Folder::Desktop => known_folder(&FOLDERID_Desktop),
            Folder::Startup => known_folder(&FOLDERID_Startup),
            Folder::CommonStartup => known_folder(&FOLDERID_CommonStartup),
            Folder::Temporary => Some(std::env::temp_dir()),
        }
    }

    fn own_folder(&self) -> Option<PathBuf> {
        std::env::var_os(TEMP_DIR_SETTING)
            .filter(|folder| !folder.is_empty())
            .map(PathBuf::from)
    }

    fn windows_folder(&self) -> Option<PathBuf> {
        known_folder(&FOLDERID_Windows)
    }

    fn search_folders(&self) -> Vec<PathBuf> {
        let windows = self.windows_folder();
        let path = std::env::var_os("PATH").unwrap_or_default();
        windows
            .iter()
            .flat_map(|windows| [windows.join("System32"), windows.clone()])
            .chain(std::env::split_paths(&path))
            .collect()
    }

    fn variable(&self, name: &str) -> Option<String> {
        // Such a name would be refused with a panic.
        if name.is_empty() || name.contains(['=', '\0']) {
            return None;
        }
        std::env::var(name).ok()
    }

    fn is_elsewhere(&self, path: &Path) -> bool {
        nazar_core::may_download(path)
    }

    fn text(&self, bytes: &[u8]) -> Option<String> {
        if bytes.is_empty() {
            return Some(String::new());
        }
        let length = i32::try_from(bytes.len()).ok()?;
        // Never more units than bytes.
        let mut wide = vec![0_u16; bytes.len()];
        // SAFETY: both lengths are those of the live buffers. / GÜVENLİK: iki uzunluk da canlı tamponlarınkidir.
        let written = unsafe {
            MultiByteToWideChar(
                CP_ACP,
                MB_ERR_INVALID_CHARS,
                bytes.as_ptr(),
                length,
                wide.as_mut_ptr(),
                length,
            )
        };
        let written = usize::try_from(written).ok().filter(|count| *count > 0)?;
        String::from_utf16(&wide[..written]).ok()
    }

    /// The keys of the 32-bit view are named directly. The user's own exists only when a program
    /// made it, and then the system shows it under the same name.
    fn startup_entries(&self) -> StartupEntries {
        const NORMAL: &str = r"Software\Microsoft\Windows\CurrentVersion";
        const FOR_32_BIT: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion";
        let mut entries = StartupEntries::default();
        for (root, short) in [(HKEY_CURRENT_USER, "HKCU"), (HKEY_LOCAL_MACHINE, "HKLM")] {
            for (parent, for_32_bit) in [(NORMAL, false), (FOR_32_BIT, true)] {
                for key in ["Run", "RunOnce"] {
                    let path = format!(r"{parent}\{key}");
                    let place = format!(r"{short}\{path}");
                    if !read_values(root, &path, |name, command| {
                        entries.entries.push(StartupEntry {
                            place: format!(r"{place}\{name}"),
                            command,
                            for_32_bit,
                        });
                    }) {
                        entries.unread.push(place);
                    }
                }
            }
        }
        entries
    }

    fn programs(&self) -> Option<Programs> {
        let mut ids = vec![0_u32; 1024];
        let count = loop {
            let size = u32::try_from(size_of_val(&ids[..])).ok()?;
            let mut used = 0;
            // SAFETY: the size is the one of the live, writable buffer. / GÜVENLİK: boyut canlı ve yazılabilir tamponunkidir.
            if unsafe { EnumProcesses(ids.as_mut_ptr(), size, &raw mut used) } == 0 {
                return None;
            }
            // A full buffer may have left some out.
            if used < size {
                break used as usize / size_of::<u32>();
            }
            ids.resize(ids.len() * 2, 0);
        };
        let mut programs = Programs::default();
        // The first two are the idle time and the system itself.
        for id in ids[..count].iter().filter(|id| **id > 4) {
            match program_file(*id) {
                Ok(file) => programs.files.push(file),
                Err(ERROR_INVALID_PARAMETER) => {} // It has ended meanwhile.
                Err(_) => programs.unseen += 1,
            }
        }
        Some(programs)
    }
}

fn known_folder(id: &GUID) -> Option<PathBuf> {
    let mut found = std::ptr::null_mut();
    // SAFETY: the id and the out pointer live through the call; no user is named. / GÜVENLİK: kimlik ve çıkış işaretçisi çağrı boyunca yaşar; kullanıcı belirtilmez.
    let result = unsafe {
        SHGetKnownFolderPath(
            id,
            KF_FLAG_DONT_VERIFY as u32,
            std::ptr::null_mut(),
            &raw mut found,
        )
    };
    if found.is_null() {
        return None;
    }
    // SAFETY: the system returned a text that ends with a zero and leaves its memory to us; it is copied before it is freed once. / GÜVENLİK: sistem sıfırla biten bir metin döndürdü ve belleğini bize bıraktı; bir kez bırakılmadan önce kopyalanır.
    let path = unsafe {
        let length = (0..).take_while(|unit| *found.add(*unit) != 0).count();
        let path = OsString::from_wide(std::slice::from_raw_parts(found, length));
        CoTaskMemFree(found.cast());
        path
    };
    (result >= 0 && !path.is_empty()).then(|| path.into())
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened by us and is closed once. / GÜVENLİK: anahtarı biz açtık ve bir kez kapatılır.
        unsafe { RegCloseKey(self.0) };
    }
}

/// `add` receives every value; one that is no text comes as `None`. `false` when not all of them
/// could be read. A key that does not exist has none.
fn read_values(root: HKEY, path: &str, mut add: impl FnMut(String, Option<String>)) -> bool {
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let mut key = std::ptr::null_mut();
    // SAFETY: the path ends with a zero and lives through the call, as does the out pointer. / GÜVENLİK: yol sıfırla biter ve çıkış işaretçisi gibi çağrı boyunca yaşar.
    let opened = unsafe {
        RegOpenKeyExW(
            root,
            wide.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &raw mut key,
        )
    };
    match opened {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return true,
        _ => return false,
    }
    let key = Key(key);
    let mut name = vec![0_u16; MAX_NAME_UNITS];
    let mut data = vec![0_u8; 4096];
    let mut index = 0;
    loop {
        let mut name_length = MAX_NAME_UNITS as u32;
        let mut size = data.len() as u32;
        let mut kind = 0;
        // SAFETY: the key is open; both lengths are those of the live, writable buffers. / GÜVENLİK: anahtar açık; iki uzunluk da canlı ve yazılabilir tamponlarınkidir.
        let read = unsafe {
            RegEnumValueW(
                key.0,
                index,
                name.as_mut_ptr(),
                &raw mut name_length,
                std::ptr::null(),
                &raw mut kind,
                data.as_mut_ptr(),
                &raw mut size,
            )
        };
        let is_too_long = read == ERROR_MORE_DATA && data.len() >= MAX_VALUE_BYTES;
        match read {
            ERROR_SUCCESS => {}
            ERROR_NO_MORE_ITEMS => return true,
            ERROR_MORE_DATA if !is_too_long => {
                data.resize(data.len() * 4, 0);
                continue;
            }
            ERROR_MORE_DATA => {}
            _ => return false,
        }
        let name = String::from_utf16_lossy(&name[..(name_length as usize).min(MAX_NAME_UNITS)]);
        let is_text = !is_too_long && matches!(kind, REG_SZ | REG_EXPAND_SZ);
        add(name, is_text.then(|| registry_text(&data[..size as usize])));
        index += 1;
    }
}

fn registry_text(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|two| u16::from_le_bytes([two[0], two[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// The error is the one of the system.
fn program_file(id: u32) -> Result<PathBuf, u32> {
    // SAFETY: no pointer is passed; a handle that is not null is new and belongs to us from here on. / GÜVENLİK: işaretçi verilmez; boş olmayan tutamaç yenidir ve bundan sonra bizimdir.
    let process = unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id);
        if process.is_null() {
            return Err(GetLastError());
        }
        OwnedHandle::from_raw_handle(process)
    };
    let mut path = vec![0_u16; MAX_PATH_UNITS];
    let mut length = MAX_PATH_UNITS as u32;
    // SAFETY: the handle is open and the length is the one of the live, writable buffer. / GÜVENLİK: tutamaç açık; uzunluk canlı ve yazılabilir tamponunkidir.
    unsafe {
        let named = QueryFullProcessImageNameW(
            process.as_raw_handle(),
            0,
            path.as_mut_ptr(),
            &raw mut length,
        );
        if named == 0 || length == 0 {
            // Never the number that means an ended program.
            return Err(ERROR_FILE_NOT_FOUND);
        }
    }
    Ok(OsString::from_wide(&path[..length as usize]).into())
}

#[cfg(test)]
mod tests {
    use super::{Folder, Surroundings, WindowsSurroundings};

    /// Only looks: nothing in the registry or in these folders is changed or opened.
    #[test]
    fn windows_names_its_folders_its_startup_entries_and_the_running_programs() {
        let system = WindowsSurroundings;
        for folder in [
            Folder::Downloads,
            Folder::Desktop,
            Folder::Startup,
            Folder::CommonStartup,
            Folder::Temporary,
        ] {
            assert!(system.folder(folder).unwrap().is_absolute(), "{folder:?}");
        }
        let windows = system.windows_folder().unwrap();
        assert!(windows.join("explorer.exe").is_file());
        assert_eq!(system.search_folders()[0], windows.join("System32"));

        let programs = system.programs().unwrap();
        let own = std::env::current_exe().unwrap().canonicalize().unwrap();
        assert!(
            programs
                .files
                .iter()
                .any(|file| file.canonicalize().is_ok_and(|file| file == own))
        );
        let entries = system.startup_entries();
        assert_eq!(entries.unread, Vec::<String>::new());
        assert!(entries.entries.iter().all(|entry| {
            entry.place.starts_with("HKCU\\Software\\") || entry.place.starts_with("HKLM\\")
        }));

        assert_eq!(system.text(b"C:\\a.exe").unwrap(), "C:\\a.exe");
        assert_eq!(system.text(b"").unwrap(), "");
        assert_eq!(system.variable("a=b"), None);
    }
}
