//! Reads where a shortcut leads, without the shell: nothing is resolved, searched or started.
//! Bir kısayolun nereye gittiğini kabuk olmadan okur: hiçbir şey çözdürülmez, aranmaz, başlatılmaz.
//!
//! The format is described in [MS-SHLLINK]. Every length comes from the file and is not trusted.

/// A larger shortcut is not read; ordinary ones have a few thousand bytes.
pub(super) const MAX_BYTES: usize = 1024 * 1024;

const HEADER_BYTES: usize = 76;
const CLASS: &[u8] = b"\x01\x14\x02\0\0\0\0\0\xC0\0\0\0\0\0\0\x46";

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Shortcut {
    /// All places that it names; more than one when its parts do not agree. They can hold
    /// variables. Empty when it leads to something without a path, such as a part of the system.
    pub(super) targets: Vec<String>,
    pub(super) arguments: String,
    /// It leads to a network share.
    pub(super) is_remote: bool,
}

/// `text` turns bytes in the code page of the system into characters. Windows uses these alone
/// whenever they are enough for a path, so they are needed for Turkish names, too.
pub(super) fn read(bytes: &[u8], text: &dyn Fn(&[u8]) -> Option<String>) -> Option<Shortcut> {
    if u32_at(bytes, 0)? != HEADER_BYTES || !bytes.get(4..)?.starts_with(CLASS) {
        return None;
    }
    let flags = u32_at(bytes, 20)?;
    let has = |flag: usize| flags & flag != 0;
    let mut shortcut = Shortcut {
        targets: Vec::new(),
        arguments: String::new(),
        is_remote: false,
    };
    let mut add = |target: String| {
        if !target.is_empty() && !shortcut.targets.contains(&target) {
            shortcut.targets.push(target);
        }
    };

    let mut position = HEADER_BYTES;
    if has(0x1) {
        position += 2 + usize::from(u16_at(bytes, position)?);
    }
    if has(0x2) {
        let size = u32_at(bytes, position)?;
        let block = bytes.get(position..position.checked_add(size)?)?;
        let header = u32_at(block, 4)?;
        let kind = u32_at(block, 8)?;
        if kind & 1 != 0 {
            let narrow = |offset| text(until_zero(block.get(u32_at(block, offset)?..)?));
            let wide = |offset| Some(wide_until_zero(block.get(u32_at(block, offset)?..)?));
            let (base, rest) = if header >= 0x24 {
                (wide(28)?, wide(32)?)
            } else {
                (narrow(16)?, narrow(24)?)
            };
            add(base + &rest);
        } else if kind & 2 != 0 {
            shortcut.is_remote = true;
        }
        position += size;
    }
    // Name, relative path, working folder, arguments, icon.
    for flag in [0x4, 0x8, 0x10, 0x20, 0x40] {
        if !has(flag) {
            continue;
        }
        let characters = usize::from(u16_at(bytes, position)?);
        position += 2;
        let size = if has(0x80) {
            2 * characters
        } else {
            characters
        };
        let content = bytes.get(position..position + size)?;
        position += size;
        if flag == 0x20 {
            shortcut.arguments = if has(0x80) {
                wide_until_zero(content)
            } else {
                text(content)?
            };
        }
    }
    // Further blocks; one of them holds the target with variables.
    while let Some(size @ 8..) = u32_at(bytes, position) {
        let Some(block) = position
            .checked_add(size)
            .and_then(|end| bytes.get(position..end))
        else {
            break;
        };
        if u32_at(block, 4) == Some(0xA000_0001) {
            let wide = block.get(268..).map(wide_until_zero).unwrap_or_default();
            let narrow = block.get(8..268).map(until_zero).unwrap_or_default();
            match wide.is_empty() {
                false => add(wide),
                true => add(text(narrow)?),
            }
        }
        position += size;
    }
    Some(shortcut)
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes
        .get(offset..)?
        .first_chunk()
        .map(|two| u16::from_le_bytes(*two))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<usize> {
    let four = bytes.get(offset..)?.first_chunk()?;
    usize::try_from(u32::from_le_bytes(*four)).ok()
}

fn until_zero(bytes: &[u8]) -> &[u8] {
    bytes.split(|byte| *byte == 0).next().unwrap_or_default()
}

fn wide_until_zero(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|two| u16::from_le_bytes([two[0], two[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}
