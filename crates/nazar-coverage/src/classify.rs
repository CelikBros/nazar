use crate::embedded::has_embedded_archive;
use crate::error::InspectError;
use crate::source::Source;
use crate::zip::{TAIL_BYTES, has_plausible_end_record};
use std::io::{Read, Seek};

const TAR_MAGIC_OFFSET: usize = 257;
const ISO_MAGIC_OFFSET: usize = 0x8001;
pub(crate) const HEAD_BYTES: u64 = 0x8006;
/// PDF readers accept the header anywhere in the first 1024 bytes.
const PDF_SEARCH_BYTES: usize = 1024;
const MAX_CLASSIFY_OPERATIONS: u64 = 4_096;

/// What a file is, by content only; the file name is never considered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// ZIP family (zip, docx, jar, apk, ...): `inspect_zip` applies.
    Zip,
    /// A container this crate recognises but cannot inspect.
    Other(OtherContainer),
    /// Not a container itself, but an archive starts somewhere inside, such as in a
    /// self-extracting program. It is not known whether an engine looks into it.
    EmbeddedArchive,
    /// No known container signature. Formats outside the table also end up here.
    Plain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtherContainer {
    SevenZip,
    Rar4,
    Rar5,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    Tar,
    Cab,
    Iso9660,
    Ole2,
    Pdf,
}

/// Classifies a source by its first bytes and, when these name no container, by a ZIP end record in
/// its last bytes (self-extracting programs and other files with an archive appended). A file that
/// is still nothing is searched for an archive inside it.
pub fn classify<R: Read + Seek>(source: &mut R, length: u64) -> Result<FileKind, InspectError> {
    let mut source = Source::new(source, length, MAX_CLASSIFY_OPERATIONS);
    let head = source.read_vec(0, length.min(HEAD_BYTES))?;
    let kind = classify_head(&head);
    if kind != FileKind::Plain {
        return Ok(kind);
    }
    let tail_size = length.min(TAIL_BYTES);
    let tail_start = length.saturating_sub(tail_size);
    let tail = source.read_vec(tail_start, tail_size)?;
    if has_plausible_end_record(&tail, tail_start) {
        return Ok(FileKind::Zip);
    }
    if has_embedded_archive(&mut source, length)? {
        return Ok(FileKind::EmbeddedArchive);
    }
    Ok(FileKind::Plain)
}

pub(crate) fn classify_head(head: &[u8]) -> FileKind {
    use OtherContainer::*;

    let has = |offset: usize, magic: &[u8]| {
        head.get(offset..)
            .is_some_and(|bytes| bytes.starts_with(magic))
    };

    // Signatures at a later offset come first: a file that also starts like a ZIP is a deliberate
    // mixture, and the container that cannot be inspected must win.
    if has(ISO_MAGIC_OFFSET, b"CD001") {
        return FileKind::Other(Iso9660);
    }
    if has(TAR_MAGIC_OFFSET, b"ustar") {
        return FileKind::Other(Tar);
    }
    if has(0, b"PK\x03\x04") || has(0, b"PK\x05\x06") || has(0, b"PK\x07\x08") {
        return FileKind::Zip;
    }

    const PREFIXES: [(&[u8], OtherContainer); 9] = [
        (b"7z\xBC\xAF\x27\x1C", SevenZip),
        (b"Rar!\x1A\x07\x00", Rar4),
        (b"Rar!\x1A\x07\x01\x00", Rar5),
        (b"\x1F\x8B", Gzip),
        (b"\xFD7zXZ\x00", Xz),
        (b"\x28\xB5\x2F\xFD", Zstd),
        (b"MSCF", Cab),
        (b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", Ole2),
        (b"%PDF-", Pdf),
    ];
    for (magic, container) in PREFIXES {
        if has(0, magic) {
            return FileKind::Other(container);
        }
    }
    if has(0, b"BZh")
        && head
            .get(3)
            .is_some_and(|level| matches!(level, b'1'..=b'9'))
    {
        return FileKind::Other(Bzip2);
    }
    // A Zstandard stream may begin with a skippable frame (0x184D2A50..=0x184D2A5F).
    if has(1, b"\x2A\x4D\x18") && head.first().is_some_and(|byte| byte & 0xF0 == 0x50) {
        return FileKind::Other(Zstd);
    }
    if head
        .windows(5)
        .take(PDF_SEARCH_BYTES)
        .any(|bytes| bytes == b"%PDF-")
    {
        return FileKind::Other(Pdf);
    }
    FileKind::Plain
}
