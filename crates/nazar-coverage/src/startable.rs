//! Whether a file is of a kind that can carry or start a program. A quick scan looks at these only.
//! Bir dosyanın program taşıyabilen ya da başlatabilen türden olup olmadığı. Hızlı tarama yalnız
//! bunlara bakar.
//!
//! The name and the first bytes are asked separately, because either of them can lie.

use crate::classify::{FileKind, HEAD_BYTES, classify_head};
use std::path::Path;

/// How many of the first bytes [`starts_like_startable`] wants to see.
pub const FIRST_BYTES: usize = HEAD_BYTES as usize;

/// How far into a text its first word is looked for.
const TEXT_BYTES: usize = 1024;

/// Lower case and without the dot.
const ENDINGS: &[&str] = &[
    // Programs and parts of them.
    "exe",
    "com",
    "scr",
    "pif",
    "cpl",
    "dll",
    "ocx",
    "sys",
    "drv",
    "efi",
    "xll",
    "wll",
    "jar",
    // Installers.
    "msi",
    "msp",
    "mst",
    "msu",
    "msix",
    "msixbundle",
    "appx",
    "appxbundle",
    "appinstaller",
    "application",
    "deb",
    "rpm",
    "apk",
    "pkg",
    "appimage",
    // Scripts and settings that start something.
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "psd1",
    "ps1xml",
    "psc1",
    "vbs",
    "vbe",
    "vb",
    "js",
    "jse",
    "wsf",
    "wsh",
    "wsc",
    "sct",
    "hta",
    "py",
    "pyw",
    "pyz",
    "rb",
    "pl",
    "sh",
    "ahk",
    "au3",
    "reg",
    "inf",
    "gadget",
    "msc",
    "diagcab",
    "settingcontent-ms",
    "library-ms",
    "search-ms",
    // Shortcuts.
    "lnk",
    "url",
    "scf",
    "appref-ms",
    "website",
    "desktop",
    "rdp",
    // Archives and disk images.
    "zip",
    "zipx",
    "rar",
    "7z",
    "gz",
    "tgz",
    "bz2",
    "tbz2",
    "xz",
    "txz",
    "zst",
    "tar",
    "cab",
    "arj",
    "lzh",
    "lha",
    "ace",
    "z",
    "iso",
    "img",
    "udf",
    "vhd",
    "vhdx",
    "vmdk",
    "wim",
    "dmg",
    // Office.
    "doc",
    "docx",
    "docm",
    "dot",
    "dotx",
    "dotm",
    "xls",
    "xlsx",
    "xlsm",
    "xlsb",
    "xlt",
    "xltx",
    "xltm",
    "xla",
    "xlam",
    "ppt",
    "pptx",
    "pptm",
    "pot",
    "potx",
    "potm",
    "pps",
    "ppsx",
    "ppsm",
    "ppa",
    "ppam",
    "sldx",
    "sldm",
    "rtf",
    "odt",
    "ods",
    "odp",
    "odg",
    "mdb",
    "accdb",
    "accde",
    "one",
    "onepkg",
    "pub",
    "vsd",
    "vsdx",
    "vsdm",
    "slk",
    "iqy",
    "msg",
    // PDF, HTML and what a browser or the help program opens like it.
    "pdf",
    "htm",
    "html",
    "xhtml",
    "shtml",
    "mht",
    "mhtml",
    "svg",
    "chm",
    "hlp",
];

pub fn has_startable_name(path: &Path) -> bool {
    path.extension()
        .and_then(|ending| ending.to_str())
        .is_some_and(|ending| ENDINGS.contains(&ending.to_ascii_lowercase().as_str()))
}

/// `head` holds the first [`FIRST_BYTES`] of the file, or all of a smaller one.
pub fn starts_like_startable(head: &[u8]) -> bool {
    const SIGNATURES: &[&[u8]] = &[
        b"MZ",
        b"\x7FELF",
        b"\xCF\xFA\xED\xFE",
        b"\xCE\xFA\xED\xFE",
        b"\xCA\xFE\xBA\xBE",
        // A shortcut: the size of its header and the start of its class number.
        b"L\0\0\0\x01\x14\x02\0",
        // Compiled help, disk images, OneNote, an encoded script, an older archive.
        b"ITSF",
        b"conectix",
        b"vhdxfile",
        b"MSWIM\0\0\0",
        b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D",
        b"#@~^",
        b"!<arch>",
    ];
    SIGNATURES
        .iter()
        .any(|signature| head.starts_with(signature))
        || classify_head(head) != FileKind::Plain
        || starts_like_script(head)
}

/// Rich text, web pages and scripts that say at their beginning what they are.
fn starts_like_script(head: &[u8]) -> bool {
    const WORDS: &[&str] = &[
        "{\\rt",
        "#!",
        "@echo",
        "<!doctype html",
        "<html",
        "<head",
        "<body",
        "<script",
        "<svg",
        "<job",
        "<package",
        "<scriptlet",
        "<component",
        "<hta:",
        "<%",
        "<?php",
        "mime-version:",
        "[internetshortcut]",
        "windows registry editor",
        "regedit4",
    ];
    /// Only together with one of these further on; other XML starts nothing.
    const IN_XML: &[&str] = &[
        "<job",
        "<package",
        "<scriptlet",
        "<component",
        "<html",
        "<svg",
        "mso-application",
    ];

    let text = beginning(head);
    let text = text.trim_start();
    WORDS.iter().any(|word| text.starts_with(word))
        || ((text.starts_with("<?xml") || text.starts_with("<!--"))
            && IN_XML.iter().any(|word| text.contains(word)))
}

/// The first characters in lower case. Everything that is no ASCII becomes a sign of its own, which
/// is enough to compare words.
fn beginning(head: &[u8]) -> String {
    let head = &head[..head.len().min(TEXT_BYTES)];
    let units: Vec<u8> = match head {
        [0xEF, 0xBB, 0xBF, rest @ ..] => rest.to_vec(),
        // Two bytes per character.
        [0xFF, 0xFE, rest @ ..] => rest.iter().step_by(2).copied().collect(),
        [0xFE, 0xFF, rest @ ..] => rest.iter().skip(1).step_by(2).copied().collect(),
        _ => head.to_vec(),
    };
    units
        .iter()
        .map(|unit| char::from(unit.to_ascii_lowercase()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{ENDINGS, FIRST_BYTES, has_startable_name, starts_like_startable};
    use std::path::Path;

    #[test]
    fn a_name_counts_by_its_last_ending_in_any_case() {
        for name in [
            "setup.exe",
            "SETUP.EXE",
            "fatura.pdf.js",
            "a.b.Lnk",
            "belge.docm",
            "x.iso",
            "y.HTML",
        ] {
            assert!(has_startable_name(Path::new(name)), "{name}");
        }
        for name in [
            "photo.jpg",
            "notes.txt",
            "exe",
            ".exe",
            "a.exe.txt",
            "film.mp4",
            "x.",
        ] {
            assert!(!has_startable_name(Path::new(name)), "{name}");
        }
        assert!(
            ENDINGS
                .iter()
                .all(|ending| *ending == ending.to_ascii_lowercase())
        );
    }

    #[test]
    fn the_first_bytes_tell_what_a_harmless_name_hides() {
        let tar = [vec![0; 257], b"ustar".to_vec()].concat();
        let iso = [vec![0; 0x8001], b"CD001".to_vec()].concat();
        assert!(iso.len() <= FIRST_BYTES);
        let wide: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain("<HTML>".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        for head in [
            b"MZ\x90\0".as_slice(),
            b"\x7FELF",
            b"PK\x03\x04",
            b"7z\xBC\xAF\x27\x1C",
            b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
            b"%PDF-1.7",
            b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xC0",
            b"{\\rtf1",
            b"#!/bin/sh",
            b"@ECHO off",
            b"\xEF\xBB\xBF\r\n <!DOCTYPE HTML>",
            b"<?xml version=\"1.0\"?>\n<scriptlet>",
            &tar,
            &iso,
            &wide,
        ] {
            assert!(
                starts_like_startable(head),
                "{:?}",
                &head[..head.len().min(20)]
            );
        }
        for head in [
            b"".as_slice(),
            b"M",
            b"\xFF\xD8\xFF\xE0\0\x10JFIF",
            b"\x89PNG\r\n\x1A\n",
            b"Liebe Leute, <html> comes later",
            b"<?xml version=\"1.0\"?>\n<settings/>",
            b"ID3\x04",
            &[0; 40_000],
        ] {
            assert!(
                !starts_like_startable(head),
                "{:?}",
                &head[..head.len().min(20)]
            );
        }
    }
}
