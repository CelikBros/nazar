//! Hand-assembled ZIP structures and a reader that counts what is asked of it.

#![allow(dead_code)]

use nazar_coverage::{Gap, GapReason, ZipCoverage, ZipOptions, inspect_zip};
use std::io::{self, Cursor, Read, Seek, SeekFrom};

#[derive(Clone)]
pub struct Item {
    pub name: Vec<u8>,
    pub data: Vec<u8>,
    pub declared_size: u32,
    pub declared_compressed: u32,
    pub method: u16,
    pub flags: u16,
    pub extra: Vec<u8>,
    pub comment: Vec<u8>,
    pub disk: u16,
    pub local_method: u16,
    pub local_flags: u16,
    pub local_sizes: (u32, u32),
    pub offset: Option<u32>,
}

pub fn item(name: &str, data: &[u8]) -> Item {
    let size = u32::try_from(data.len()).unwrap();
    Item {
        name: name.into(),
        data: data.into(),
        declared_size: size,
        declared_compressed: size,
        method: 0,
        flags: 0,
        extra: vec![],
        comment: vec![],
        disk: 0,
        local_method: 0,
        local_flags: 0,
        local_sizes: (size, size),
        offset: None,
    }
}

impl Item {
    pub fn method(mut self, method: u16) -> Self {
        self.method = method;
        self.local_method = method;
        self
    }

    pub fn flags(mut self, flags: u16) -> Self {
        self.flags = flags;
        self.local_flags = flags;
        self
    }

    pub fn declared_size(mut self, size: u32) -> Self {
        self.declared_size = size;
        self.local_sizes.1 = size;
        self
    }

    pub fn extra(mut self, id: u16, data: &[u8]) -> Self {
        self.extra.extend(id.to_le_bytes());
        self.extra
            .extend(u16::try_from(data.len()).unwrap().to_le_bytes());
        self.extra.extend(data);
        self
    }
}

pub fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

pub fn dwords(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

pub fn qwords(values: &[u64]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// Entries and central directory, without any end record.
pub struct Parts {
    pub entries: Vec<u8>,
    pub directory: Vec<u8>,
    pub count: u16,
}

pub fn parts(items: &[Item]) -> Parts {
    let mut entries = vec![];
    let mut directory = vec![];
    for item in items {
        let offset = u32::try_from(entries.len()).unwrap();
        let name = u16::try_from(item.name.len()).unwrap();
        entries.extend(b"PK\x03\x04");
        entries.extend(words(&[20, item.local_flags, item.local_method, 0, 0]));
        entries.extend(dwords(&[0, item.local_sizes.0, item.local_sizes.1]));
        entries.extend(words(&[name, 0]));
        entries.extend(&item.name);
        entries.extend(&item.data);

        directory.extend(b"PK\x01\x02");
        directory.extend(words(&[20, 20, item.flags, item.method, 0, 0]));
        directory.extend(dwords(&[0, item.declared_compressed, item.declared_size]));
        directory.extend(words(&[
            name,
            u16::try_from(item.extra.len()).unwrap(),
            u16::try_from(item.comment.len()).unwrap(),
            item.disk,
            0,
        ]));
        directory.extend(dwords(&[0, item.offset.unwrap_or(offset)]));
        directory.extend(&item.name);
        directory.extend(&item.extra);
        directory.extend(&item.comment);
    }
    Parts {
        entries,
        directory,
        count: u16::try_from(items.len()).unwrap(),
    }
}

pub fn end_record(count: u16, size: u32, offset: u32, comment: &[u8]) -> Vec<u8> {
    let mut out = b"PK\x05\x06".to_vec();
    out.extend(words(&[0, 0, count, count]));
    out.extend(dwords(&[size, offset]));
    out.extend(words(&[u16::try_from(comment.len()).unwrap()]));
    out.extend(comment);
    out
}

impl Parts {
    pub fn finish(&self, comment: &[u8]) -> Vec<u8> {
        self.finish_as(self.count, comment)
    }

    pub fn finish_as(&self, count: u16, comment: &[u8]) -> Vec<u8> {
        let mut out = self.entries.clone();
        out.extend(&self.directory);
        out.extend(end_record(
            count,
            u32::try_from(self.directory.len()).unwrap(),
            u32::try_from(self.entries.len()).unwrap(),
            comment,
        ));
        out
    }

    /// ZIP64 end record and locator, with every classic field saturated.
    pub fn finish_zip64(&self) -> Vec<u8> {
        let mut out = self.entries.clone();
        out.extend(&self.directory);
        let position = out.len() as u64;
        let count = u64::from(self.count);
        out.extend(b"PK\x06\x06");
        out.extend(qwords(&[44]));
        out.extend(words(&[45, 45]));
        out.extend(dwords(&[0, 0]));
        out.extend(qwords(&[
            count,
            count,
            self.directory.len() as u64,
            self.entries.len() as u64,
        ]));
        out.extend(b"PK\x06\x07");
        out.extend(dwords(&[0]));
        out.extend(qwords(&[position]));
        out.extend(dwords(&[1]));
        out.extend(end_record(u16::MAX, u32::MAX, u32::MAX, b""));
        out
    }
}

pub fn zip(items: &[Item]) -> Vec<u8> {
    parts(items).finish(b"")
}

pub fn inspect(bytes: &[u8]) -> ZipCoverage {
    inspect_with(bytes, &ZipOptions::default())
}

pub fn inspect_with(bytes: &[u8], options: &ZipOptions) -> ZipCoverage {
    inspect_zip(&mut Cursor::new(bytes), bytes.len() as u64, options)
}

#[track_caller]
pub fn gaps(coverage: &ZipCoverage) -> Vec<(GapReason, u64)> {
    match coverage {
        ZipCoverage::Gaps { gaps, .. } => gaps
            .iter()
            .map(|Gap { reason, count }| (*reason, *count))
            .collect(),
        other => panic!("expected gaps, got {other:?}"),
    }
}

/// Counts operations and bytes; fails the test on any read past the declared length.
pub struct Metered<'a> {
    pub inner: Cursor<&'a [u8]>,
    pub operations: u64,
    pub bytes: u64,
    /// Largest number of bytes one read call returns.
    pub step: usize,
}

impl<'a> Metered<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            inner: Cursor::new(bytes),
            operations: 0,
            bytes: 0,
            step: usize::MAX,
        }
    }
}

impl Read for Metered<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.operations += 1;
        let end = self.inner.position() + buffer.len() as u64;
        assert!(end <= self.inner.get_ref().len() as u64, "read past end");
        let size = buffer.len().min(self.step);
        let count = self.inner.read(&mut buffer[..size])?;
        self.bytes += count as u64;
        Ok(count)
    }
}

impl Seek for Metered<'_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.operations += 1;
        self.inner.seek(position)
    }
}
