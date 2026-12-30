use crate::error::{Budget, Damage, InspectError};
use crate::source::{Source, array_at, u16_at, u32_at, u64_at};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek};

/// Stored, Deflate, Deflate64 and bzip2: the methods whose content ClamAV 1.5.5 was observed to
/// examine. LZMA (14) was observed to be skipped silently, so it is deliberately absent.
pub const DEFAULT_ALLOWED_METHODS: [u16; 4] = [0, 8, 9, 12];

const LOCAL_SIGNATURE: &[u8; 4] = b"PK\x03\x04";
const CENTRAL_SIGNATURE: &[u8; 4] = b"PK\x01\x02";
const END_SIGNATURE: &[u8; 4] = b"PK\x05\x06";
const ZIP64_END_SIGNATURE: &[u8; 4] = b"PK\x06\x06";
const ZIP64_LOCATOR_SIGNATURE: &[u8; 4] = b"PK\x06\x07";

const LOCAL_BYTES: u64 = 30;
const CENTRAL_BYTES: usize = 46;
const END_BYTES: usize = 22;
const ZIP64_END_BYTES: u64 = 56;
const ZIP64_LOCATOR_BYTES: usize = 20;
/// Longest possible end record with its comment, plus the ZIP64 locator in front of it.
pub(crate) const TAIL_BYTES: u64 = 22 + 65_535 + 20;

const FLAG_ENCRYPTED: u16 = 1;
const FLAG_DATA_DESCRIPTOR: u16 = 1 << 3;
const FLAG_STRONG_ENCRYPTION: u16 = 1 << 6;
const FLAG_ENCRYPTED_DIRECTORY: u16 = 1 << 13;
/// Checksum and two sizes of 4 or 8 bytes, with or without a signature in front.
const DATA_DESCRIPTOR_BYTES: [u64; 4] = [12, 16, 20, 24];
/// Closes the block with the signatures of an Android package, in front of the central directory.
const APK_SIGNATURE_MAGIC: &[u8; 16] = b"APK Sig Block 42";
/// Longest hole that is read to see whether it is only padding.
const MAX_PADDING_BYTES: u64 = 64 * 1024;
const METHOD_AES: u16 = 99;
const EXTRA_ZIP64: u16 = 0x0001;
const EXTRA_AES: u16 = 0x9901;

/// Limits of the scan engine, compared with what the archive declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineLimits {
    /// Largest single file, applied to each entry and to the archive itself.
    pub max_file_size: u64,
    /// Archive size plus all declared uncompressed sizes; ClamAV counts both.
    pub max_total_size: u64,
    /// Entries plus one for the archive itself; ClamAV counts both.
    pub max_files: u64,
}

impl Default for EngineLimits {
    /// ClamAV 1.5.5 defaults.
    fn default() -> Self {
        Self {
            max_file_size: 100 * 1024 * 1024,
            max_total_size: 400 * 1024 * 1024,
            max_files: 10_000,
        }
    }
}

/// Upper bounds for the inspection itself. Exceeding one means "could not inspect".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipBudget {
    pub max_central_directory_bytes: u64,
    pub max_entries: u64,
    pub max_name_bytes: u16,
    pub max_extra_bytes: u16,
    pub max_entry_comment_bytes: u16,
    pub max_archive_comment_bytes: u16,
    /// Seek calls and read calls together; an entry normally costs one of each.
    pub max_io_operations: u64,
}

impl Default for ZipBudget {
    fn default() -> Self {
        Self {
            max_central_directory_bytes: 16 * 1024 * 1024,
            max_entries: 100_000,
            max_name_bytes: 4_096,
            max_extra_bytes: 8_192,
            max_entry_comment_bytes: 4_096,
            max_archive_comment_bytes: u16::MAX,
            max_io_operations: 250_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipOptions {
    /// Compression methods the engine is known to examine.
    pub allowed_methods: BTreeSet<u16>,
    pub limits: EngineLimits,
    pub budget: ZipBudget,
}

impl Default for ZipOptions {
    fn default() -> Self {
        Self {
            allowed_methods: BTreeSet::from(DEFAULT_ALLOWED_METHODS),
            limits: EngineLimits::default(),
            budget: ZipBudget::default(),
        }
    }
}

/// Overall result. `CouldNotInspect` must never be shown as `NoStructuralGap`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum ZipCoverage {
    /// The whole directory was read and nothing in the structure hides content from the engine.
    /// Entry data was not checked.
    NoStructuralGap(ZipSummary),
    /// The whole directory was read; `gaps` is never empty and holds each reason at most once.
    Gaps {
        summary: ZipSummary,
        gaps: Vec<Gap>,
    },
    CouldNotInspect(InspectError),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZipSummary {
    pub declared_entries: u64,
    pub parsed_entries: u64,
    pub directories: u64,
    /// Entries per compression method. An entry whose local header names another method than the
    /// central directory is counted under both.
    pub methods: BTreeMap<u16, u64>,
    pub total_compressed: u64,
    /// Sum of the declared sizes; an archive can lie about them.
    pub total_uncompressed: u64,
    pub largest_uncompressed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    pub reason: GapReason,
    /// Number of affected entries; 1 for conditions of the archive as a whole.
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GapReason {
    // Entries.
    EncryptedEntry,
    Zip64Entry,
    UnsupportedMethod,
    /// Local header missing, or contradicting the central directory on method, encryption or sizes.
    LocalHeaderMismatch,
    /// Header or data reaches past the space in front of the central directory.
    EntryOutOfBounds,
    OverlappingEntry,
    /// Bytes between two entries, or between the last one and the central directory, that belong to
    /// nothing. A program that reads the archive never shows them.
    UnaccountedData,
    MalformedExtraField,
    EntrySizeLimitExceeded,
    // Archive as a whole.
    EncryptedCentralDirectory,
    Zip64EndRecord,
    MultiDisk,
    EntryCountMismatch,
    CentralDirectoryOffsetMismatch,
    /// More than one possible end record, so programs may disagree about the content.
    AmbiguousEndRecord,
    DataBeforeFirstEntry,
    DataAfterEndRecord,
    ArchiveSizeLimitExceeded,
    TotalSizeLimitExceeded,
    FileCountLimitExceeded,
}

/// Reads the end records, the central directory and the fixed part of each local header.
pub fn inspect_zip<R: Read + Seek>(
    source: &mut R,
    length: u64,
    options: &ZipOptions,
) -> ZipCoverage {
    match inspect(source, length, options) {
        Err(error) => ZipCoverage::CouldNotInspect(error),
        Ok((summary, gaps)) if gaps.is_empty() => ZipCoverage::NoStructuralGap(summary),
        Ok((summary, gaps)) => ZipCoverage::Gaps {
            summary,
            gaps: gaps
                .into_iter()
                .map(|(reason, count)| Gap { reason, count })
                .collect(),
        },
    }
}

type GapCounts = BTreeMap<GapReason, u64>;

fn note(gaps: &mut GapCounts, reason: GapReason, affected: bool) {
    if affected {
        let count = gaps.entry(reason).or_default();
        *count = count.saturating_add(1);
    }
}

struct Entry {
    offset: u64,
    flags: u16,
    compressed: u64,
    uncompressed: u64,
    method: u16,
    encrypted: bool,
    zip64: bool,
}

struct Directory {
    start: u64,
    size: u64,
    /// Added to every declared offset when data was put in front without adjusting them.
    shift: u64,
    declared_entries: u64,
}

fn inspect<R: Read + Seek>(
    source: &mut R,
    length: u64,
    options: &ZipOptions,
) -> Result<(ZipSummary, GapCounts), InspectError> {
    let mut source = Source::new(source, length, options.budget.max_io_operations);
    let mut gaps = GapCounts::new();

    let directory = locate_directory(&mut source, length, &options.budget, &mut gaps)?;
    if directory.size > options.budget.max_central_directory_bytes {
        return Err(InspectError::BudgetExceeded(Budget::CentralDirectoryBytes));
    }
    let bytes = source.read_vec(directory.start, directory.size)?;

    let mut summary = ZipSummary {
        declared_entries: directory.declared_entries,
        ..ZipSummary::default()
    };
    let mut entries = parse_directory(&bytes, &options.budget, &mut summary, &mut gaps)?;
    drop(bytes);
    note(
        &mut gaps,
        GapReason::EntryCountMismatch,
        summary.declared_entries != summary.parsed_entries,
    );

    entries.sort_unstable_by_key(|entry| entry.offset);
    check_entries(
        &mut source,
        &directory,
        &entries,
        options,
        &mut summary,
        &mut gaps,
    )?;

    let limits = &options.limits;
    note(
        &mut gaps,
        GapReason::ArchiveSizeLimitExceeded,
        length > limits.max_file_size,
    );
    note(
        &mut gaps,
        GapReason::TotalSizeLimitExceeded,
        summary.total_uncompressed.saturating_add(length) > limits.max_total_size,
    );
    note(
        &mut gaps,
        GapReason::FileCountLimitExceeded,
        summary.parsed_entries.saturating_add(1) > limits.max_files,
    );
    Ok((summary, gaps))
}

fn end_record_positions(tail: &[u8]) -> impl DoubleEndedIterator<Item = usize> + '_ {
    tail.windows(END_SIGNATURE.len())
        .enumerate()
        .filter(|(_, bytes)| bytes == END_SIGNATURE)
        .map(|(position, _)| position)
}

/// Used for files that do not start like a ZIP; deliberately lenient, as many ZIP readers are.
pub(crate) fn has_plausible_end_record(tail: &[u8], tail_start: u64) -> bool {
    end_record_positions(tail).any(|position| {
        let complete = position
            .checked_add(END_BYTES)
            .is_some_and(|end| end <= tail.len());
        let available = tail_start.saturating_add(position as u64);
        complete
            && u32_at(tail, position.saturating_add(12))
                .is_some_and(|size| size == u32::MAX || u64::from(size) <= available)
    })
}

/// Finds the end record: the last one whose comment ends exactly at the end of the file, otherwise
/// the last one that fits at all. Returns its position and the end of its comment.
fn find_end_record(tail: &[u8]) -> Result<(usize, usize), InspectError> {
    let mut seen = false;
    let mut fitting = None;
    for position in end_record_positions(tail).rev() {
        seen = true;
        let end = position
            .checked_add(20)
            .and_then(|offset| u16_at(tail, offset))
            .and_then(|comment| {
                position
                    .checked_add(END_BYTES)?
                    .checked_add(usize::from(comment))
            });
        match end {
            Some(end) if end == tail.len() => return Ok((position, end)),
            Some(end) if end < tail.len() && fitting.is_none() => fitting = Some((position, end)),
            _ => {}
        }
    }
    fitting.ok_or(InspectError::Damaged(if seen {
        Damage::TruncatedEndRecord
    } else {
        Damage::MissingEndRecord
    }))
}

fn locate_directory<R: Read + Seek>(
    source: &mut Source<'_, R>,
    length: u64,
    budget: &ZipBudget,
    gaps: &mut GapCounts,
) -> Result<Directory, InspectError> {
    const CUT: InspectError = InspectError::Damaged(Damage::TruncatedEndRecord);
    const OUTSIDE: InspectError = InspectError::Damaged(Damage::CentralDirectoryOutOfBounds);

    let tail_size = length.min(TAIL_BYTES);
    let tail_start = length.saturating_sub(tail_size);
    let tail = source.read_vec(tail_start, tail_size)?;
    let (position, record_end) = find_end_record(&tail)?;
    let record = tail.get(position..).ok_or(CUT)?;
    if u16_at(record, 20).ok_or(CUT)? > budget.max_archive_comment_bytes {
        return Err(InspectError::BudgetExceeded(Budget::ArchiveCommentLength));
    }
    note(
        gaps,
        GapReason::DataAfterEndRecord,
        record_end != tail.len(),
    );
    note(
        gaps,
        GapReason::AmbiguousEndRecord,
        end_record_positions(&tail).next_back() != Some(position),
    );

    let disk = u16_at(record, 4).ok_or(CUT)?;
    let directory_disk = u16_at(record, 6).ok_or(CUT)?;
    let disk_entries = u16_at(record, 8).ok_or(CUT)?;
    let entries = u16_at(record, 10).ok_or(CUT)?;
    let size = u32_at(record, 12).ok_or(CUT)?;
    let offset = u32_at(record, 16).ok_or(CUT)?;

    let mut multi_disk = false;
    let mut declared = (u64::from(entries), u64::from(size), u64::from(offset));
    let mut directory_end = tail_start.checked_add(position as u64).ok_or(OUTSIDE)?;

    let locator = position
        .checked_sub(ZIP64_LOCATOR_BYTES)
        .and_then(|start| tail.get(start..position))
        .filter(|bytes| bytes.starts_with(ZIP64_LOCATOR_SIGNATURE));
    if let Some(locator) = locator {
        note(gaps, GapReason::Zip64EndRecord, true);
        let zip64 = read_zip64_end(source, locator, directory_end)?;
        multi_disk |= zip64.multi_disk;
        directory_end = zip64.position;
        if entries == u16::MAX {
            declared.0 = zip64.entries;
        }
        if size == u32::MAX {
            declared.1 = zip64.size;
        }
        if offset == u32::MAX {
            declared.2 = zip64.offset;
        }
    }
    let saturated = |value: u16| locator.is_some() && value == u16::MAX;
    multi_disk |= (disk != 0 && !saturated(disk))
        || (directory_disk != 0 && !saturated(directory_disk))
        || (disk_entries != entries && !saturated(disk_entries) && !saturated(entries));
    note(gaps, GapReason::MultiDisk, multi_disk);

    // The directory is taken where its size says it is, directly in front of the end record(s).
    // A smaller declared offset means unaccounted data; a larger one cannot be true.
    let (declared_entries, size, offset) = declared;
    let start = directory_end.checked_sub(size).ok_or(OUTSIDE)?;
    let shift = start.checked_sub(offset).ok_or(OUTSIDE)?;
    note(gaps, GapReason::CentralDirectoryOffsetMismatch, shift != 0);
    Ok(Directory {
        start,
        size,
        shift,
        declared_entries,
    })
}

struct Zip64End {
    position: u64,
    entries: u64,
    size: u64,
    offset: u64,
    multi_disk: bool,
}

fn read_zip64_end<R: Read + Seek>(
    source: &mut Source<'_, R>,
    locator: &[u8],
    end_record: u64,
) -> Result<Zip64End, InspectError> {
    const INVALID: InspectError = InspectError::Damaged(Damage::InvalidZip64EndRecord);

    let latest = end_record
        .checked_sub(ZIP64_LOCATOR_BYTES as u64)
        .and_then(|end| end.checked_sub(ZIP64_END_BYTES))
        .ok_or(INVALID)?;
    let declared = u64_at(locator, 8).ok_or(INVALID)?;
    let disks = u32_at(locator, 16).ok_or(INVALID)?;

    // Data put in front of the archive moves the record; then it is directly before the locator.
    for position in [declared, latest] {
        if position > latest {
            continue;
        }
        let mut record = [0_u8; ZIP64_END_BYTES as usize];
        source.read_at(position, &mut record)?;
        if !record.starts_with(ZIP64_END_SIGNATURE) {
            continue;
        }
        let entries = u64_at(&record, 32).ok_or(INVALID)?;
        return Ok(Zip64End {
            position,
            entries,
            size: u64_at(&record, 40).ok_or(INVALID)?,
            offset: u64_at(&record, 48).ok_or(INVALID)?,
            multi_disk: disks > 1
                || u32_at(&record, 16) != Some(0)
                || u32_at(&record, 20) != Some(0)
                || u64_at(&record, 24) != Some(entries),
        });
    }
    Err(INVALID)
}

/// Parses the directory to its last byte; anything left over or cut short is an error.
fn parse_directory(
    bytes: &[u8],
    budget: &ZipBudget,
    summary: &mut ZipSummary,
    gaps: &mut GapCounts,
) -> Result<Vec<Entry>, InspectError> {
    const INVALID: InspectError = InspectError::Damaged(Damage::InvalidCentralDirectory);

    let mut entries = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        if summary.parsed_entries >= budget.max_entries {
            return Err(InspectError::BudgetExceeded(Budget::Entries));
        }
        let (header, after) = rest.split_at_checked(CENTRAL_BYTES).ok_or(INVALID)?;
        if !header.starts_with(CENTRAL_SIGNATURE) {
            return Err(INVALID);
        }
        let name_length = u16_at(header, 28).ok_or(INVALID)?;
        let extra_length = u16_at(header, 30).ok_or(INVALID)?;
        let comment_length = u16_at(header, 32).ok_or(INVALID)?;
        for (actual, limit, kind) in [
            (name_length, budget.max_name_bytes, Budget::NameLength),
            (extra_length, budget.max_extra_bytes, Budget::ExtraLength),
            (
                comment_length,
                budget.max_entry_comment_bytes,
                Budget::EntryCommentLength,
            ),
        ] {
            if actual > limit {
                return Err(InspectError::BudgetExceeded(kind));
            }
        }
        let (name, after) = after
            .split_at_checked(usize::from(name_length))
            .ok_or(INVALID)?;
        let (extra, after) = after
            .split_at_checked(usize::from(extra_length))
            .ok_or(INVALID)?;
        let (_, after) = after
            .split_at_checked(usize::from(comment_length))
            .ok_or(INVALID)?;
        rest = after;

        let entry = parse_entry(header, extra, gaps).ok_or(INVALID)?;
        summary.parsed_entries = summary.parsed_entries.saturating_add(1);
        if name.last() == Some(&b'/') {
            summary.directories = summary.directories.saturating_add(1);
        }
        let seen = summary.methods.entry(entry.method).or_default();
        *seen = seen.saturating_add(1);
        summary.total_compressed = summary.total_compressed.saturating_add(entry.compressed);
        summary.total_uncompressed = summary
            .total_uncompressed
            .saturating_add(entry.uncompressed);
        summary.largest_uncompressed = summary.largest_uncompressed.max(entry.uncompressed);
        entries.push(entry);
    }
    Ok(entries)
}

/// `None` only if `header` is shorter than the fixed part.
fn parse_entry(header: &[u8], extra: &[u8], gaps: &mut GapCounts) -> Option<Entry> {
    let flags = u16_at(header, 8)?;
    let method = u16_at(header, 10)?;
    let compressed = u32_at(header, 20)?;
    let uncompressed = u32_at(header, 24)?;
    let disk = u16_at(header, 34)?;
    let offset = u32_at(header, 42)?;
    let fields = parse_extra(extra);

    let saturated = compressed == u32::MAX || uncompressed == u32::MAX || offset == u32::MAX;
    let mut malformed = fields.malformed;
    let mut position = 0_usize;
    // ZIP64 values are present only for the saturated fields, in this fixed order.
    let mut resolve = |value: u32| {
        if value != u32::MAX {
            return u64::from(value);
        }
        let wide = fields.zip64.and_then(|data| u64_at(data, position));
        position = position.saturating_add(8);
        malformed |= wide.is_none();
        wide.unwrap_or(u64::from(value))
    };
    let uncompressed = resolve(uncompressed);
    let compressed = resolve(compressed);
    let offset = resolve(offset);
    let disk = if disk == u16::MAX {
        fields
            .zip64
            .and_then(|data| u32_at(data, position))
            .unwrap_or(u32::from(disk))
    } else {
        u32::from(disk)
    };

    note(gaps, GapReason::MalformedExtraField, malformed);
    if disk != 0 {
        gaps.insert(GapReason::MultiDisk, 1);
    }
    if flags & FLAG_ENCRYPTED_DIRECTORY != 0 {
        gaps.insert(GapReason::EncryptedCentralDirectory, 1);
    }
    Some(Entry {
        offset,
        flags,
        compressed,
        uncompressed,
        method,
        encrypted: is_encrypted(flags, method) || fields.aes,
        zip64: saturated || fields.zip64.is_some(),
    })
}

fn is_encrypted(flags: u16, method: u16) -> bool {
    flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION) != 0 || method == METHOD_AES
}

#[derive(Default)]
struct ExtraFields<'a> {
    zip64: Option<&'a [u8]>,
    aes: bool,
    malformed: bool,
}

fn parse_extra(mut extra: &[u8]) -> ExtraFields<'_> {
    let mut fields = ExtraFields::default();
    while let (Some(id), Some(size)) = (u16_at(extra, 0), u16_at(extra, 2)) {
        let Some((data, rest)) = extra
            .get(4..)
            .and_then(|bytes| bytes.split_at_checked(usize::from(size)))
        else {
            fields.malformed = true;
            return fields;
        };
        match id {
            EXTRA_ZIP64 if fields.zip64.is_some() => fields.malformed = true,
            EXTRA_ZIP64 => fields.zip64 = Some(data),
            EXTRA_AES => fields.aes = true,
            _ => {}
        }
        extra = rest;
    }
    // Up to three zero bytes are ordinary alignment padding.
    fields.malformed |= extra.iter().any(|byte| *byte != 0);
    fields
}

/// Compares every entry with its local header, because the engine follows the local one, and checks
/// that entries stay inside their space without overlapping. `entries` is sorted by offset.
fn check_entries<R: Read + Seek>(
    source: &mut Source<'_, R>,
    directory: &Directory,
    entries: &[Entry],
    options: &ZipOptions,
    summary: &mut ZipSummary,
    gaps: &mut GapCounts,
) -> Result<(), InspectError> {
    let first = entries.first().map_or(Some(directory.start), |entry| {
        entry.offset.checked_add(directory.shift)
    });
    note(gaps, GapReason::DataBeforeFirstEntry, first != Some(0));

    let mut occupied = first.unwrap_or(u64::MAX);
    // Whether a data descriptor follows the previous entry; `None` when its end is not known.
    let mut streamed = Some(false);
    for entry in entries {
        let mut encrypted = entry.encrypted;
        let mut zip64 = entry.zip64;
        let mut unsupported = !options.allowed_methods.contains(&entry.method);

        let start = entry.offset.checked_add(directory.shift);
        let header_end = start.and_then(|start| start.checked_add(LOCAL_BYTES));
        if let (Some(start), Some(header_end)) = (start, header_end)
            && header_end <= directory.start
        {
            let mut header = [0_u8; LOCAL_BYTES as usize];
            source.read_at(start, &mut header)?;
            let local = LocalHeader::parse(&header);
            note(
                gaps,
                GapReason::UnaccountedData,
                has_hole(source, streamed, occupied, start)?,
            );
            streamed = local
                .as_ref()
                .map(|local| (local.flags | entry.flags) & FLAG_DATA_DESCRIPTOR != 0);
            note(
                gaps,
                GapReason::LocalHeaderMismatch,
                local.as_ref().is_none_or(|local| !local.agrees_with(entry)),
            );
            let mut variable = 0;
            if let Some(local) = local {
                encrypted |= is_encrypted(local.flags, local.method);
                zip64 |= local.is_zip64();
                if local.flags & FLAG_ENCRYPTED_DIRECTORY != 0 {
                    gaps.insert(GapReason::EncryptedCentralDirectory, 1);
                }
                unsupported |= !options.allowed_methods.contains(&local.method);
                if local.method != entry.method {
                    let seen = summary.methods.entry(local.method).or_default();
                    *seen = seen.saturating_add(1);
                }
                variable = local.variable_bytes;
            }
            let end = header_end
                .checked_add(variable)
                .and_then(|end| end.checked_add(entry.compressed));
            note(
                gaps,
                GapReason::EntryOutOfBounds,
                end.is_none_or(|end| end > directory.start),
            );
            note(gaps, GapReason::OverlappingEntry, start < occupied);
            occupied = occupied.max(end.unwrap_or(u64::MAX));
        } else {
            note(gaps, GapReason::EntryOutOfBounds, true);
        }

        note(gaps, GapReason::EncryptedEntry, encrypted);
        note(gaps, GapReason::Zip64Entry, zip64);
        note(gaps, GapReason::UnsupportedMethod, unsupported);
        note(
            gaps,
            GapReason::EntrySizeLimitExceeded,
            entry.uncompressed > options.limits.max_file_size,
        );
    }
    let unaccounted = has_hole(source, streamed, occupied, directory.start)?
        && !is_apk_signature(source, streamed, occupied, directory.start)?;
    note(gaps, GapReason::UnaccountedData, unaccounted);
    Ok(())
}

/// Whether something lies between the end of the previous entry and `next`. A data descriptor
/// belongs to its entry, and zeros are padding that hides nothing.
fn has_hole<R: Read + Seek>(
    source: &mut Source<'_, R>,
    streamed: Option<bool>,
    occupied: u64,
    next: u64,
) -> Result<bool, InspectError> {
    let (Some(streamed), Some(size)) = (streamed, next.checked_sub(occupied)) else {
        return Ok(false);
    };
    if size == 0 || (streamed && DATA_DESCRIPTOR_BYTES.contains(&size)) {
        return Ok(false);
    }
    Ok(size > MAX_PADDING_BYTES
        || source
            .read_vec(occupied, size)?
            .iter()
            .any(|byte| *byte != 0))
}

/// The block states its size at both ends, without counting the first statement. The descriptor of
/// the last entry and zeros may stand in front of it.
fn is_apk_signature<R: Read + Seek>(
    source: &mut Source<'_, R>,
    streamed: Option<bool>,
    start: u64,
    end: u64,
) -> Result<bool, InspectError> {
    const FOOTER_BYTES: u64 = 24;
    const SIZE_BYTES: u64 = 8;
    let space = end.saturating_sub(start);
    if space < FOOTER_BYTES + SIZE_BYTES {
        return Ok(false);
    }
    let footer = source.read_vec(end.saturating_sub(FOOTER_BYTES), FOOTER_BYTES)?;
    if !footer.ends_with(APK_SIGNATURE_MAGIC) {
        return Ok(false);
    }
    let Some(padding) = u64_at(&footer, 0)
        .and_then(|size| size.checked_add(SIZE_BYTES))
        .filter(|total| *total >= FOOTER_BYTES + SIZE_BYTES)
        .and_then(|total| space.checked_sub(total))
        .filter(|padding| *padding <= MAX_PADDING_BYTES)
    else {
        return Ok(false);
    };
    let first = source.read_vec(start, padding.saturating_add(SIZE_BYTES))?;
    let (zeros, size) = first.split_at(first.len().saturating_sub(SIZE_BYTES as usize));
    let descriptor = if streamed == Some(true) { 24 } else { 0 };
    Ok(zeros.iter().skip(descriptor).all(|byte| *byte == 0)
        && size == footer.get(..8).unwrap_or_default())
}

struct LocalHeader {
    flags: u16,
    method: u16,
    compressed: u32,
    uncompressed: u32,
    variable_bytes: u64,
}

impl LocalHeader {
    fn parse(header: &[u8]) -> Option<Self> {
        if &array_at::<4>(header, 0)? != LOCAL_SIGNATURE {
            return None;
        }
        Some(Self {
            flags: u16_at(header, 6)?,
            method: u16_at(header, 8)?,
            compressed: u32_at(header, 18)?,
            uncompressed: u32_at(header, 22)?,
            variable_bytes: u64::from(u16_at(header, 26)?)
                .saturating_add(u64::from(u16_at(header, 28)?)),
        })
    }

    fn is_zip64(&self) -> bool {
        self.compressed == u32::MAX || self.uncompressed == u32::MAX
    }

    fn agrees_with(&self, entry: &Entry) -> bool {
        // Written as a stream: sizes follow the data and are zero here.
        let streamed = self.flags & FLAG_DATA_DESCRIPTOR != 0;
        let size_agrees = |local: u32, central: u64| {
            local == u32::MAX || u64::from(local) == central || (streamed && local == 0)
        };
        self.method == entry.method
            && is_encrypted(self.flags, self.method) == entry.encrypted
            && size_agrees(self.compressed, entry.compressed)
            && size_agrees(self.uncompressed, entry.uncompressed)
    }
}
