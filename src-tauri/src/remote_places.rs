//! Places whose files a scan may have to fetch first: network drives, and drives that a cloud
//! program provides. Files of a synchronised folder, such as OneDrive, tell themselves that they
//! lie only in the cloud and are left alone; the files of such a drive need not.
//! Dosyaları taranırken indirilmesi gerekebilecek yerler: ağ sürücüleri ve bulut programlarının
//! sunduğu sürücüler.

use std::path::Path;
use tauri::{AppHandle, Manager, async_runtime};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

struct Texts {
    title: &'static str,
    question: &'static str,
    scan: &'static str,
    cancel: &'static str,
}

const TURKISH: Texts = Texts {
    title: "Dosyalar indirilebilir",
    question: "Seçtiğiniz yer bir ağ ya da bulut sürücüsü gibi görünüyor. Oradaki dosyaları \
               incelemek için bilgisayarınızın onları indirmesi gerekebilir. Bu uzun sürebilir ve \
               internet kotanızı kullanabilir.\n\nYine de taransın mı?",
    scan: "Tara",
    cancel: "Vazgeç",
};
const ENGLISH: Texts = Texts {
    title: "Files may be downloaded",
    question: "The place you chose looks like a network or cloud drive. To examine the files \
               there, your computer may have to download them. This can take long and use up your \
               internet allowance.\n\nScan anyway?",
    scan: "Scan",
    cancel: "Cancel",
};

/// Asks the person when `path` is such a place. `true` when the scan may start.
pub async fn may_scan(app: &AppHandle, path: &Path, language: Option<&str>) -> bool {
    if !may_download(path) {
        return true;
    }
    let texts = if language == Some("en") {
        ENGLISH
    } else {
        TURKISH
    };
    let mut dialog = app
        .dialog()
        .message(texts.question)
        .title(texts.title)
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(
            texts.scan.to_owned(),
            texts.cancel.to_owned(),
        ));
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.parent(&window);
    }
    let (tx, mut rx) = async_runtime::channel(1);
    dialog.show(move |agreed| {
        let _ = tx.blocking_send(agreed);
    });
    rx.recv().await.unwrap_or(false)
}

#[cfg(not(windows))]
fn may_download(_path: &Path) -> bool {
    false
}

#[cfg(windows)]
fn may_download(path: &Path) -> bool {
    use std::path::{Component, Prefix};

    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    match prefix.kind() {
        Prefix::UNC(..) | Prefix::VerbatimUNC(..) => true,
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
            is_remote(letter) || device_of(letter).is_some_and(|device| !is_ordinary(&device))
        }
        _ => false,
    }
}

#[cfg(windows)]
fn is_remote(letter: u8) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    /// `DRIVE_REMOTE`
    const REMOTE: u32 = 4;

    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: the name ends with a zero and lives through the call. / GÜVENLİK: ad sıfırla biter ve çağrı boyunca yaşar.
    unsafe { GetDriveTypeW(root.as_ptr()) == REMOTE }
}

/// The name of the device behind a drive letter.
#[cfg(windows)]
fn device_of(letter: u8) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

    let drive = [u16::from(letter), u16::from(b':'), 0];
    let mut target = [0_u16; 1024];
    // SAFETY: the name ends with a zero; the length is the one of the live, writable buffer. / GÜVENLİK: ad sıfırla biter; uzunluk canlı ve yazılabilir tamponunkidir.
    let written = unsafe { QueryDosDeviceW(drive.as_ptr(), target.as_mut_ptr(), 1024) };
    if written == 0 {
        return None;
    }
    let end = target.iter().position(|unit| *unit == 0)?;
    Some(String::from_utf16_lossy(&target[..end]))
}

/// Disks and disc drives of the computer itself. A cloud program calls its drive a fixed disk, but
/// the device behind it has another name. An encrypted container has one, too, and is asked about
/// without need.
#[cfg(windows)]
fn is_ordinary(device: &str) -> bool {
    let device = device.to_ascii_lowercase();
    if let Some(folder) = device.strip_prefix(r"\??\") {
        // A letter that stands for a folder of another drive.
        return !may_download(Path::new(folder)) && !folder.starts_with(r"unc\");
    }
    [
        r"\device\harddiskvolume",
        r"\device\cdrom",
        r"\device\floppy",
    ]
    .iter()
    .any(|known| device.starts_with(known))
}

#[cfg(all(test, windows))]
mod tests {
    use super::{is_ordinary, may_download};
    use std::path::Path;

    #[test]
    fn only_drives_of_the_computer_itself_need_no_question() {
        assert!(!may_download(&std::env::temp_dir()));
        for share in [r"\\server\share\folder", r"\\?\UNC\server\share"] {
            assert!(may_download(Path::new(share)), "{share}");
        }
        for ordinary in [
            r"\Device\HarddiskVolume3",
            r"\Device\CdRom0",
            r"\??\C:\folder",
        ] {
            assert!(is_ordinary(ordinary), "{ordinary}");
        }
        for other in [
            r"\Device\Volume{6b2d7c1e-0000-0000-0000-000000000000}",
            r"\Device\LanmanRedirector\;Z:0\server\share",
            r"\??\UNC\server\share",
        ] {
            assert!(!is_ordinary(other), "{other}");
        }
    }
}
