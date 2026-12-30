//! Archives inside a file that is not itself recognised as a container.
//!
//! Magic bytes alone also occur in ordinary programs that can open archives, so the fields behind
//! them must make sense too. A header altered to fail these checks is not noticed.

use crate::error::InspectError;
use crate::source::{Source, u16_at, u32_at, u64_at};
use std::io::{Read, Seek};

/// The default file size limit of the engine; a larger file is a gap by itself.
const MAX_SEARCH_BYTES: u64 = 100 * 1024 * 1024;
const CHUNK_BYTES: u64 = 256 * 1024;
/// Longest header part a check looks at; the parts of a header may lie in two chunks.
const HEADER_BYTES: usize = 30 + MAX_NAME_BYTES;
const MAX_NAME_BYTES: usize = 1_024;

/// Looks through the first [`MAX_SEARCH_BYTES`] of the source.
pub(crate) fn has_embedded_archive<R: Read + Seek>(
    source: &mut Source<'_, R>,
    length: u64,
) -> Result<bool, InspectError> {
    let searched = length.min(MAX_SEARCH_BYTES);
    let mut start = 0;
    while start < searched {
        let next = start.saturating_add(CHUNK_BYTES).min(searched);
        let end = next.saturating_add(HEADER_BYTES as u64).min(length);
        let bytes = source.read_vec(start, end.saturating_sub(start))?;
        let own = usize::try_from(next.saturating_sub(start)).unwrap_or(usize::MAX);
        for (position, byte) in bytes.iter().take(own).enumerate() {
            if matches!(byte, b'P' | b'R' | b'7' | b'M')
                && let Some(header) = bytes.get(position..)
                && is_archive_start(
                    header,
                    length.saturating_sub(start.saturating_add(position as u64)),
                )
            {
                return Ok(true);
            }
        }
        start = next;
    }
    Ok(false)
}

/// `available` is the number of bytes from the start of `header` to the end of the file.
fn is_archive_start(header: &[u8], available: u64) -> bool {
    match header {
        [b'P', b'K', 3, 4, ..] => is_zip_entry(header, available),
        [b'R', b'a', b'r', b'!', 0x1A, 7, 0, rest @ ..] => {
            // The main header, type 0x73, follows after a checksum of two bytes.
            rest.get(2) == Some(&0x73)
        }
        [b'R', b'a', b'r', b'!', 0x1A, 7, 1, 0, rest @ ..] => is_rar5_header(rest),
        [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0, ..] => {
            // Place and size of the closing header, counted from the end of the first one; an
            // archive without one is empty.
            u64_at(header, 12)
                .zip(u64_at(header, 20).filter(|size| *size > 0))
                .and_then(|(offset, size)| offset.checked_add(size)?.checked_add(32))
                .is_some_and(|end| end <= available)
        }
        [b'M', b'S', b'C', b'F', ..] => {
            // Two reserved fields are zero, the cabinet fits into the file, format version 1.3.
            u32_at(header, 4) == Some(0)
                && u32_at(header, 12) == Some(0)
                && u32_at(header, 8).is_some_and(|size| size >= 36 && u64::from(size) <= available)
                && header.get(24..26) == Some(&[3, 1])
        }
        _ => false,
    }
}

fn is_zip_entry(header: &[u8], available: u64) -> bool {
    let (Some(version), Some(method), Some(name_length), Some(extra_length)) = (
        header.get(4),
        u16_at(header, 8),
        u16_at(header, 26),
        u16_at(header, 28),
    ) else {
        return false;
    };
    let name_length = usize::from(name_length);
    let variable = 30_u64
        .saturating_add(name_length as u64)
        .saturating_add(u64::from(extra_length));
    *version <= 63
        && matches!(method, 0..=20 | 93..=99)
        && (1..=MAX_NAME_BYTES).contains(&name_length)
        && variable <= available
        && header
            .get(30..)
            .and_then(|rest| rest.get(..name_length))
            .is_some_and(|name| name.iter().all(|byte| *byte >= b' '))
}

/// Checksum of four bytes, header size, header type; the last two are numbers of variable length.
fn is_rar5_header(rest: &[u8]) -> bool {
    const MAIN_ARCHIVE: u8 = 1;
    const ENCRYPTION: u8 = 4;
    let Some(fields) = rest.get(4..) else {
        return false;
    };
    // A header size has at most three bytes; all but the last have the highest bit set.
    let Some(last) = fields.iter().take(3).position(|byte| byte & 0x80 == 0) else {
        return false;
    };
    fields.first() != Some(&0)
        && last
            .checked_add(1)
            .and_then(|position| fields.get(position))
            .is_some_and(|kind| matches!(*kind, MAIN_ARCHIVE | ENCRYPTION))
}
