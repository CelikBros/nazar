//! Header of an official signature database / Resmî imza veritabanının başlığı

use std::fs::File;
use std::io::Read;

pub(super) struct DatabaseHeader {
    pub version: u32,
    /// Seconds since 1970.
    pub built: Option<u64>,
}

/// Reads `ClamAV-VDB:DATE:VERSION:SIGNATURES:LEVEL:MD5:SIGNATURE:BUILDER:SECONDS`. This proves
/// nothing: the scanner itself checks the signature of the file when it loads it.
pub(super) fn read_header(file: &mut File) -> Option<DatabaseHeader> {
    let mut header = Vec::with_capacity(512);
    file.take(512).read_to_end(&mut header).ok()?;
    let mut fields = header.split(|byte| *byte == b':');
    if fields.next()? != b"ClamAV-VDB" {
        return None;
    }
    let version = std::str::from_utf8(fields.nth(1)?).ok()?.parse().ok()?;
    let built = fields
        .nth(5)
        .and_then(|field| std::str::from_utf8(field).ok())
        .and_then(|field| field.trim_end().parse().ok());
    Some(DatabaseHeader { version, built })
}
