//! Places whose files a scan may have to fetch first: network drives, and drives that a cloud
//! program provides. Files of a synchronised folder, such as OneDrive, tell themselves that they
//! lie only in the cloud and are left alone; the files of such a drive need not.
//! Dosyaları taranırken indirilmesi gerekebilecek yerler: ağ sürücüleri ve bulut programlarının
//! sunduğu sürücüler.

use nazar_core::may_download;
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
