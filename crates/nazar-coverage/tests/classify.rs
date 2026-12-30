mod common;

use common::{dwords, item, qwords, zip};
use nazar_coverage::{FileKind, InspectError, OtherContainer::*, classify};
use std::io::{Cursor, ErrorKind};

fn kind(bytes: &[u8]) -> FileKind {
    classify(&mut Cursor::new(bytes), bytes.len() as u64).unwrap()
}

fn at(offset: usize, magic: &[u8]) -> Vec<u8> {
    let mut bytes = vec![b'.'; offset];
    bytes.extend(magic);
    bytes
}

#[test]
fn magic_bytes_table() {
    let other = [
        (at(0, b"7z\xBC\xAF\x27\x1C"), SevenZip),
        (at(0, b"Rar!\x1A\x07\x00"), Rar4),
        (at(0, b"Rar!\x1A\x07\x01\x00"), Rar5),
        (at(0, b"\x1F\x8B\x08"), Gzip),
        (at(0, b"BZh9"), Bzip2),
        (at(0, b"\xFD7zXZ\x00"), Xz),
        (at(0, b"\x28\xB5\x2F\xFD"), Zstd),
        (at(0, b"\x53\x2A\x4D\x18"), Zstd),
        (at(257, b"ustar\x0000"), Tar),
        (at(257, b"ustar  \x00"), Tar),
        (at(0, b"MSCF"), Cab),
        (at(0x8001, b"CD001"), Iso9660),
        (at(0, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"), Ole2),
        (at(0, b"%PDF-1.7"), Pdf),
        (at(1023, b"%PDF-1.7"), Pdf),
    ];
    for (bytes, expected) in other {
        assert_eq!(kind(&bytes), FileKind::Other(expected));
        // One byte less than the signature is not that container.
        let cut = bytes.len() - 1;
        if matches!(expected, Gzip | Tar | Pdf) {
            continue;
        }
        assert_eq!(kind(&bytes[..cut]), FileKind::Plain, "{expected:?}");
    }
    for start in [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"] {
        assert_eq!(kind(start), FileKind::Zip);
    }
}

#[test]
fn short_empty_and_ordinary_inputs_are_plain() {
    for bytes in [
        &b""[..],
        b"P",
        b"PK\x03",
        b"Rar!",
        b"BZh",
        b"BZh0",
        b"MZ\x90\x00",
        b"plain text",
    ] {
        assert_eq!(kind(bytes), FileKind::Plain, "{bytes:?}");
    }
    assert_eq!(kind(&at(1024, b"%PDF-")), FileKind::Plain);
    assert_eq!(kind(&at(256, b"ustar")), FileKind::Plain);
}

#[test]
fn archive_appended_to_another_file_is_a_zip() {
    let mut bytes = b"MZ".to_vec();
    bytes.extend([0; 100_000]);
    assert_eq!(kind(&bytes), FileKind::Plain);
    bytes.extend(zip(&[item("a", b"x")]));
    assert_eq!(kind(&bytes), FileKind::Zip);
    bytes.extend([0; 1_000]);
    assert_eq!(kind(&bytes), FileKind::Zip);
}

/// Smallest starts that pass the checks, each with room for what the header announces.
fn archive_starts() -> [Vec<u8>; 6] {
    let zip = zip(&[item("a.txt", b"content")]);
    let mut seven_zip = b"7z\xBC\xAF\x27\x1C\x00\x04crc.".to_vec();
    seven_zip.extend(qwords(&[10, 6]));
    seven_zip.extend([b'.'; 20]);
    let mut cabinet = b"MSCF".to_vec();
    cabinet.extend(dwords(&[0, 60, 0, 44, 0]));
    cabinet.extend(b"\x03\x01");
    cabinet.extend([b'.'; 34]);
    [
        zip[..zip.len() - 22].to_vec(),
        b"Rar!\x1A\x07\x00cs\x73\0\0\x0D\0......".to_vec(),
        b"Rar!\x1A\x07\x01\x00crc.\x0D\x01....".to_vec(),
        b"Rar!\x1A\x07\x01\x00crc.\x85\x01\x04....".to_vec(),
        seven_zip,
        cabinet,
    ]
}

#[test]
fn archive_inside_another_file_is_embedded() {
    for archive in archive_starts() {
        // Also across the borders of the pieces that are read.
        for before in [1, 100, 256 * 1024 - 3, 256 * 1024, 700_000] {
            for after in [0, 100_000] {
                let mut bytes = b"MZ".to_vec();
                bytes.resize(before + 1, b'.');
                bytes.extend(&archive);
                bytes.extend(vec![b'.'; after]);
                let name = String::from_utf8_lossy(&archive[..4]).into_owned();
                assert_eq!(
                    kind(&bytes),
                    FileKind::EmbeddedArchive,
                    "{name} {before} {after}"
                );
            }
        }
    }
}

/// Programs that open archives contain the magic bytes without an archive behind them.
#[test]
fn magic_bytes_without_a_sensible_header_are_not_embedded() {
    for archive in archive_starts() {
        let magic = if archive.starts_with(b"Rar") {
            8
        } else if archive.starts_with(b"7z") {
            6
        } else {
            4
        };
        for filler in [0, b'.', 0xCC, 0xFF] {
            let mut bytes = b"MZ..".to_vec();
            bytes.extend(&archive[..magic]);
            assert_eq!(kind(&bytes), FileKind::Plain);
            bytes.extend([filler; 2_000]);
            assert_eq!(kind(&bytes), FileKind::Plain, "{filler}");
        }
    }
    let all = b"MZ..PK\x03\x04PK\x01\x02PK\x05\x06Rar!\x1A\x07\x00Rar!\x1A\x07\x01\x007z\xBC\xAF\x27\x1CMSCF";
    assert_eq!(kind(all), FileKind::Plain);
}

#[test]
fn chance_end_signature_with_impossible_size_is_plain() {
    let mut bytes = vec![b'.'; 100];
    bytes.extend(b"PK\x05\x06");
    bytes.extend([0xEE; 40]);
    assert_eq!(kind(&bytes), FileKind::Plain);
}

#[test]
fn uninspectable_container_wins_over_a_zip_start() {
    let mut bytes = b"PK\x03\x04".to_vec();
    bytes.resize(257, 0);
    bytes.extend(b"ustar");
    assert_eq!(kind(&bytes), FileKind::Other(Tar));
}

#[test]
fn source_shorter_than_declared_is_an_error() {
    assert_eq!(
        classify(&mut Cursor::new(b"abc"), 4),
        Err(InspectError::Io(ErrorKind::UnexpectedEof))
    );
}
