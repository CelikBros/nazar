//! USB sticks and memory cards that are plugged in, so that they can be scanned by their name.
//! Takılı USB bellekler ve hafıza kartları; adlarıyla taranabilsinler diye.
//!
//! Only drives that the system calls removable and that hold a readable medium. An external disk
//! calls itself a fixed one; it is scanned like any folder that a person chooses.

use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UsbStick {
    /// The letter with the number that the medium was given when it was formatted. The window gives
    /// it back unchanged: another stick under the same letter is not the one that was chosen.
    pub id: String,
    /// `E:`
    pub drive: String,
    /// Absent when the stick was never given one.
    pub name: Option<String>,
    pub size_bytes: Option<u64>,
}

impl UsbStick {
    /// Everything on it.
    pub fn root(&self) -> PathBuf {
        PathBuf::from(format!("{}\\", self.drive))
    }
}

/// The stick with this `id`, if it is still plugged in. The window cannot name any other place.
pub fn present(id: &str) -> Option<UsbStick> {
    chosen(plugged_in(), id)
}

fn chosen(sticks: Vec<UsbStick>, id: &str) -> Option<UsbStick> {
    sticks.into_iter().find(|stick| stick.id == id)
}

/// Not on the main thread: a drive can take a moment to answer.
#[tauri::command]
pub async fn list_usb_sticks() -> Vec<UsbStick> {
    plugged_in()
}

#[cfg(not(windows))]
fn plugged_in() -> Vec<UsbStick> {
    Vec::new()
}

#[cfg(windows)]
fn plugged_in() -> Vec<UsbStick> {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

    let _quiet = NoQuestions::new();
    // SAFETY: takes nothing and only answers. / GÜVENLİK: bir şey almaz, yalnız yanıt verir.
    let present = unsafe { GetLogicalDrives() };
    (b'A'..=b'Z')
        .filter(|letter| present & (1 << (letter - b'A')) != 0)
        .filter_map(stick_at)
        .collect()
}

/// `None` for every other kind of drive, for a card reader without a card and for a stick that the
/// system cannot read, such as a locked one.
#[cfg(windows)]
fn stick_at(letter: u8) -> Option<UsbStick> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetVolumeInformationW,
    };
    /// `DRIVE_REMOVABLE`
    const REMOVABLE: u32 = 2;
    /// `MAX_PATH` and the zero at the end.
    const NAME: usize = 261;

    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: the name ends with a zero and lives through the call. / GÜVENLİK: ad sıfırla biter ve çağrı boyunca yaşar.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != REMOVABLE {
        return None;
    }
    let mut name = [0_u16; NAME];
    let mut number = 0_u32;
    // SAFETY: the root ends with a zero; the length is the one of the live, writable buffer, and what is not wanted is null. / GÜVENLİK: kök sıfırla biter; uzunluk canlı ve yazılabilir tamponunkidir, istenmeyenler null'dır.
    let has_medium = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            name.as_mut_ptr(),
            NAME as u32,
            &raw mut number,
            null_mut(),
            null_mut(),
            null_mut(),
            0,
        )
    } != 0;
    if !has_medium {
        return None;
    }
    let mut size = 0_u64;
    // SAFETY: the root ends with a zero, `size` is live and writable, and what is not wanted is null. / GÜVENLİK: kök sıfırla biter, `size` canlı ve yazılabilirdir, istenmeyenler null'dır.
    let has_size =
        unsafe { GetDiskFreeSpaceExW(root.as_ptr(), null_mut(), &raw mut size, null_mut()) } != 0;
    let length = name.iter().position(|unit| *unit == 0).unwrap_or(NAME);
    let name = String::from_utf16_lossy(&name[..length]).trim().to_owned();
    let drive = format!("{}:", char::from(letter));
    Some(UsbStick {
        id: format!("{drive}{number:08x}"),
        drive,
        name: (!name.is_empty()).then_some(name),
        size_bytes: has_size.then_some(size),
    })
}

/// While it lives, Windows does not ask this thread's user to put a medium into an empty drive.
#[cfg(windows)]
struct NoQuestions(u32);

#[cfg(windows)]
impl NoQuestions {
    fn new() -> Self {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SEM_FAILCRITICALERRORS, SetThreadErrorMode,
        };
        let mut before = 0;
        // SAFETY: `before` is live and writable. / GÜVENLİK: `before` canlı ve yazılabilirdir.
        unsafe { SetThreadErrorMode(SEM_FAILCRITICALERRORS, &raw mut before) };
        Self(before)
    }
}

#[cfg(windows)]
impl Drop for NoQuestions {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Diagnostics::Debug::SetThreadErrorMode;
        // SAFETY: gives back what `new` was told; the old value is not wanted. / GÜVENLİK: `new`in öğrendiği değeri geri verir; eskisi istenmez.
        unsafe { SetThreadErrorMode(self.0, std::ptr::null_mut()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stick(drive: &str, number: &str) -> UsbStick {
        UsbStick {
            id: format!("{drive}{number}"),
            drive: drive.to_owned(),
            name: Some("OKUL".to_owned()),
            size_bytes: Some(8_000_000_000),
        }
    }

    #[test]
    fn only_a_stick_that_is_still_there_can_be_chosen() {
        let sticks = || vec![stick("E:", "0000abcd"), stick("F:", "00001234")];
        let found = chosen(sticks(), "F:00001234").unwrap();
        assert_eq!(found.root(), PathBuf::from("F:\\"));
        // Another stick under the letter, another drive, a path.
        for id in ["E:00001234", "C:", "C:\\", "E:", "F:\\", ""] {
            assert_eq!(chosen(sticks(), id), None, "{id}");
        }
    }

    #[test]
    fn the_window_learns_the_name_the_letter_and_the_size() {
        assert_eq!(
            serde_json::to_string(&stick("E:", "0000abcd")).unwrap(),
            r#"{"id":"E:0000abcd","drive":"E:","name":"OKUL","sizeBytes":8000000000}"#
        );
    }

    #[cfg(windows)]
    #[test]
    fn the_disk_of_the_system_is_no_stick() {
        let system = std::env::var("SystemDrive").unwrap();
        assert!(plugged_in().iter().all(|stick| stick.drive != system));
        assert_eq!(stick_at(system.as_bytes()[0]), None);
    }
}
