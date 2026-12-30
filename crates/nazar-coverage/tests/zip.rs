mod common;

use common::*;
use nazar_coverage::{
    Budget, Damage, EngineLimits, GapReason::*, InspectError, ZipBudget, ZipCoverage, ZipOptions,
    ZipSummary, inspect_zip,
};
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom};

fn two() -> Vec<Item> {
    vec![item("a.txt", b"first"), item("b.txt", b"second").method(8)]
}

#[track_caller]
fn summary(bytes: &[u8]) -> ZipSummary {
    match inspect(bytes) {
        ZipCoverage::NoStructuralGap(summary) => summary,
        other => panic!("expected no gap, got {other:?}"),
    }
}

#[track_caller]
fn assert_damaged(bytes: &[u8], damage: Damage) {
    assert_eq!(
        inspect(bytes),
        ZipCoverage::CouldNotInspect(InspectError::Damaged(damage))
    );
}

#[track_caller]
fn assert_budget(items: &[Item], budget: ZipBudget, kind: Budget) {
    let options = ZipOptions {
        budget,
        ..ZipOptions::default()
    };
    assert_eq!(
        inspect_with(&parts(items).finish(b"comment"), &options),
        ZipCoverage::CouldNotInspect(InspectError::BudgetExceeded(kind))
    );
}

#[test]
fn ordinary_archive_has_no_gap() {
    let mut items = two();
    items.push(item("dir/", b""));
    items.push(item("c", b"bz").method(12).declared_size(900));
    assert_eq!(
        summary(&zip(&items)),
        ZipSummary {
            declared_entries: 4,
            parsed_entries: 4,
            directories: 1,
            methods: BTreeMap::from([(0, 2), (8, 1), (12, 1)]),
            total_compressed: 13,
            total_uncompressed: 911,
            largest_uncompressed: 900,
        }
    );
}

#[test]
fn empty_archive_has_no_gap() {
    assert_eq!(summary(&zip(&[])), ZipSummary::default());
}

#[test]
fn streamed_entry_has_no_gap() {
    let mut entry = item("a", b"data").method(8).flags(1 << 3);
    entry.local_sizes = (0, 0);
    entry.data.extend([0; 16]);
    summary(&zip(&[entry]));
}

#[test]
fn long_comment_is_accepted_and_its_budget_is_enforced() {
    let bytes = parts(&two()).finish(&vec![b'c'; 65_535]);
    summary(&bytes);
    let mut options = ZipOptions::default();
    options.budget.max_archive_comment_bytes = 65_534;
    assert_eq!(
        inspect_with(&bytes, &options),
        ZipCoverage::CouldNotInspect(InspectError::BudgetExceeded(Budget::ArchiveCommentLength))
    );
}

#[test]
fn encrypted_entries_are_counted() {
    let aes = item("aes", b"x").method(99).flags(1).extra(0x9901, &[0; 7]);
    let coverage = inspect(&zip(&[
        item("open", b"x"),
        item("classic", b"x").method(8).flags(1),
        item("strong", b"x").flags(1 | 1 << 6),
        aes,
    ]));
    assert_eq!(
        gaps(&coverage),
        [(EncryptedEntry, 3), (UnsupportedMethod, 1)]
    );
}

#[test]
fn encryption_known_only_from_one_header_is_reported() {
    let mut local = item("a", b"x");
    local.local_flags = 1;
    let mut central = item("b", b"x");
    central.flags = 1;
    assert_eq!(
        gaps(&inspect(&zip(&[local, central]))),
        [(EncryptedEntry, 2), (LocalHeaderMismatch, 2)]
    );
}

#[test]
fn zip64_entry_is_found_by_size_by_extra_field_and_by_local_header() {
    let mut by_size = item("a", b"12345").extra(1, &qwords(&[5, 5]));
    by_size.declared_size = u32::MAX;
    by_size.declared_compressed = u32::MAX;
    let by_extra = item("b", b"x").extra(1, &[]);
    let mut by_local = item("c", b"x");
    by_local.local_sizes = (u32::MAX, u32::MAX);

    let coverage = inspect(&zip(&[by_size, by_extra, by_local]));
    assert_eq!(gaps(&coverage), [(Zip64Entry, 3)]);
    let ZipCoverage::Gaps { summary, .. } = coverage else {
        unreachable!()
    };
    assert_eq!(summary.total_uncompressed, 7);
}

#[test]
fn zip64_size_without_its_value_is_malformed() {
    let mut entry = item("a", b"x");
    entry.declared_size = u32::MAX;
    entry.local_sizes = (u32::MAX, u32::MAX);
    assert_eq!(
        gaps(&inspect(&zip(&[entry]))),
        [
            (Zip64Entry, 1),
            (MalformedExtraField, 1),
            (EntrySizeLimitExceeded, 1),
            (TotalSizeLimitExceeded, 1)
        ]
    );
}

#[test]
fn zip64_end_record_is_reported() {
    let bytes = parts(&two()).finish_zip64();
    assert_eq!(gaps(&inspect(&bytes)), [(Zip64EndRecord, 1)]);

    let mut shifted = b"stub".to_vec();
    shifted.extend(&bytes);
    assert_eq!(
        gaps(&inspect(&shifted)),
        [
            (Zip64EndRecord, 1),
            (CentralDirectoryOffsetMismatch, 1),
            (DataBeforeFirstEntry, 1)
        ]
    );

    let mut broken = bytes;
    let position = broken.len() - 22 - 20 - 56;
    broken[position] = b'X';
    assert_damaged(&broken, Damage::InvalidZip64EndRecord);
}

#[test]
fn unsupported_method_is_reported_from_either_header() {
    let lzma = item("a", b"x").method(14);
    let mut hidden = item("b", b"x").method(8);
    hidden.local_method = 95;
    let coverage = inspect(&zip(&[lzma, hidden, item("c", b"x")]));
    assert_eq!(
        gaps(&coverage),
        [(UnsupportedMethod, 2), (LocalHeaderMismatch, 1)]
    );
    let ZipCoverage::Gaps { summary, .. } = coverage else {
        unreachable!()
    };
    assert_eq!(
        summary.methods,
        BTreeMap::from([(0, 1), (8, 1), (14, 1), (95, 1)])
    );

    let mut options = ZipOptions::default();
    options.allowed_methods.insert(14);
    assert!(matches!(
        inspect_with(&zip(&[item("a", b"x").method(14)]), &options),
        ZipCoverage::NoStructuralGap(_)
    ));
}

#[test]
fn every_truncation_is_could_not_inspect() {
    let parts = parts(&two());
    let bytes = parts.finish(b"note");
    let end_record = parts.entries.len() + parts.directory.len();
    for length in 0..bytes.len() {
        let expected = if length < end_record + 4 {
            Damage::MissingEndRecord
        } else {
            Damage::TruncatedEndRecord
        };
        assert_damaged(&bytes[..length], expected);
    }
}

#[test]
fn directory_cut_or_padded_in_front_of_an_intact_end_record_is_damaged() {
    let mut parts = parts(&two());
    let full = parts.directory.clone();
    for length in 1..full.len() {
        parts.directory = full[..length].to_vec();
        parts.count = 1;
        // Cutting exactly between the two records leaves one complete entry.
        if length == full.len() / 2 {
            continue;
        }
        assert_damaged(&parts.finish(b""), Damage::InvalidCentralDirectory);
    }
    parts.directory = full;
    parts.directory.push(0);
    assert_damaged(&parts.finish(b""), Damage::InvalidCentralDirectory);
}

#[test]
fn wrong_count_is_reported() {
    for declared in [0, 1, 3, u16::MAX] {
        let coverage = inspect(&parts(&two()).finish_as(declared, b""));
        assert_eq!(gaps(&coverage), [(EntryCountMismatch, 1)]);
    }
}

#[test]
fn directory_outside_the_file_is_damaged() {
    let parts = parts(&two());
    let size = parts.directory.len() as u32;
    let offset = parts.entries.len() as u32;
    for (size, offset) in [
        (size, offset + 1),
        (size, u32::MAX),
        (u32::MAX, offset),
        (u32::MAX, u32::MAX),
        (size + 1, offset),
    ] {
        let mut bytes = parts.entries.clone();
        bytes.extend(&parts.directory);
        bytes.extend(end_record(2, size, offset, b""));
        assert_damaged(&bytes, Damage::CentralDirectoryOutOfBounds);
    }
}

#[test]
fn entry_outside_the_file_is_reported() {
    let mut far = item("far", b"x");
    far.offset = Some(0x7FFF_FFFF);
    assert_eq!(
        gaps(&inspect(&zip(&[item("a", b"x"), far]))),
        [(EntryOutOfBounds, 1), (UnaccountedData, 1)]
    );

    let mut long = item("long", b"x");
    long.declared_compressed = 1_000;
    long.local_sizes.0 = 1_000;
    assert_eq!(gaps(&inspect(&zip(&[long]))), [(EntryOutOfBounds, 1)]);
}

#[test]
fn overlapping_entries_are_reported() {
    let mut same = item("b", b"x");
    same.offset = Some(0);
    assert_eq!(
        gaps(&inspect(&zip(&[item("a", b"x"), same]))),
        [(OverlappingEntry, 1), (UnaccountedData, 1)]
    );

    // The first entry's data contains the second entry.
    let mut outer = item("a", b"");
    outer.declared_compressed = 32;
    outer.local_sizes.0 = 32;
    assert_eq!(
        gaps(&inspect(&zip(&[outer, item("b", b"x")]))),
        [(OverlappingEntry, 1)]
    );
}

/// An entry whose data is followed by bytes that no header accounts for.
fn followed_by(entry: Item, hidden: &[u8]) -> Item {
    let mut entry = entry;
    entry.data.extend(hidden);
    entry
}

#[test]
fn data_between_entries_or_before_the_directory_is_reported() {
    let hidden = zip(&[item("hidden", b"hidden")]);
    for size in [1, 11, 12, 16, 24, 25, hidden.len()] {
        let hole = followed_by(item("a", b"x"), &hidden[..size]);
        for items in [
            [hole.clone(), item("b", b"y")],
            [item("b", b"y"), hole.clone()],
        ] {
            assert_eq!(gaps(&inspect(&zip(&items))), [(UnaccountedData, 1)]);
        }
        assert_eq!(
            gaps(&inspect(&zip(&[hole.clone(), hole]))),
            [(UnaccountedData, 2)]
        );
    }
    // An entry that was removed from the directory only.
    let mut all = parts(&[item("a", b"x"), item("b", b"y")]);
    all.directory = parts(&[item("a", b"x")]).directory;
    all.count = 1;
    assert_eq!(gaps(&inspect(&all.finish(b""))), [(UnaccountedData, 1)]);
}

#[test]
fn a_data_descriptor_and_padding_are_no_hidden_data() {
    let streamed = |size: usize| {
        let mut entry = item("a", b"data").flags(1 << 3);
        entry.local_sizes = (0, 0);
        followed_by(entry, &vec![b'd'; size])
    };
    for size in [0, 12, 16, 20, 24] {
        summary(&zip(&[streamed(size), streamed(size)]));
    }
    for size in [1, 13, 28, 100] {
        assert_eq!(
            gaps(&inspect(&zip(&[streamed(size)]))),
            [(UnaccountedData, 1)]
        );
    }

    summary(&zip(&[
        followed_by(item("a", b"x"), &[0; 5_000]),
        item("b", b"y"),
    ]));
    // Too much to look at is not taken for padding.
    let long = followed_by(item("a", b"x"), &[0; 64 * 1024 + 1]);
    assert_eq!(gaps(&inspect(&zip(&[long]))), [(UnaccountedData, 1)]);
}

#[test]
fn the_signature_block_of_an_android_package_is_no_hidden_data() {
    let block = |stated: u64| {
        let mut block = qwords(&[stated]);
        block.extend([7; 100]);
        block.extend(qwords(&[124]));
        block.extend(b"APK Sig Block 42");
        block
    };
    let padded = [vec![0; 3_000], block(124)].concat();
    for bytes in [block(124), padded] {
        summary(&zip(&[followed_by(item("a", b"x"), &bytes)]));
    }
    let mut streamed = item("a", b"data").flags(1 << 3);
    streamed.local_sizes = (0, 0);
    let bytes = [vec![b'd'; 16], block(124)].concat();
    summary(&zip(&[followed_by(streamed, &bytes)]));

    for bytes in [block(123), [b"hidden".to_vec(), block(124)].concat()] {
        let entry = followed_by(item("a", b"x"), &bytes);
        assert_eq!(gaps(&inspect(&zip(&[entry]))), [(UnaccountedData, 1)]);
    }
}

#[test]
fn local_header_missing_or_contradicting_is_reported() {
    let mut bytes = zip(&two());
    bytes[0] = b'X';
    assert_eq!(gaps(&inspect(&bytes)), [(LocalHeaderMismatch, 1)]);

    // Zero sizes without the stream flag: the engine silently skips such an entry.
    let mut entry = item("a", b"data").method(8);
    entry.local_sizes = (0, 0);
    assert_eq!(gaps(&inspect(&zip(&[entry]))), [(LocalHeaderMismatch, 1)]);
}

#[test]
fn data_around_the_archive_is_reported() {
    let mut prefixed = b"stub".to_vec();
    prefixed.extend(zip(&two()));
    assert_eq!(
        gaps(&inspect(&prefixed)),
        [
            (CentralDirectoryOffsetMismatch, 1),
            (DataBeforeFirstEntry, 1)
        ]
    );

    let mut trailing = zip(&two());
    trailing.extend([0; 100]);
    assert_eq!(gaps(&inspect(&trailing)), [(DataAfterEndRecord, 1)]);

    let mut second_end = zip(&two());
    second_end.extend(b"PK\x05\x06");
    assert_eq!(
        gaps(&inspect(&second_end)),
        [(AmbiguousEndRecord, 1), (DataAfterEndRecord, 1)]
    );
}

#[test]
fn archive_inside_an_entry_is_one_entry() {
    let inner = zip(&two());
    assert_eq!(summary(&zip(&[item("x", &inner)])).parsed_entries, 1);
}

#[test]
fn multi_disk_and_encrypted_directory_are_reported() {
    let mut part = item("a", b"x");
    part.disk = 1;
    assert_eq!(gaps(&inspect(&zip(&[part]))), [(MultiDisk, 1)]);

    let mut bytes = zip(&two());
    let end = bytes.len() - 22;
    bytes[end + 4] = 1;
    assert_eq!(gaps(&inspect(&bytes)), [(MultiDisk, 1)]);

    let masked = item("a", b"x").flags(1 << 13);
    let mut masked_local = item("a", b"x");
    masked_local.local_flags = 1 << 13;
    for entry in [masked, masked_local] {
        assert_eq!(
            gaps(&inspect(&zip(&[entry]))),
            [(EncryptedCentralDirectory, 1)]
        );
    }
}

#[test]
fn malformed_extra_field_is_reported_and_zero_padding_is_not() {
    let mut padded = item("a", b"x").extra(0x5455, &[1; 5]);
    padded.extra.extend([0; 3]);
    summary(&zip(&[padded]));

    let mut overrun = item("a", b"x");
    overrun.extra = words(&[0x5455, 9, 0]);
    let mut rest = item("b", b"x");
    rest.extra = vec![1];
    let twice = item("c", b"x").extra(1, &[]).extra(1, &[]);
    assert_eq!(
        gaps(&inspect(&zip(&[overrun, rest, twice]))),
        [(Zip64Entry, 1), (MalformedExtraField, 3)]
    );
}

#[test]
fn engine_limits_count_the_archive_itself() {
    let bytes = zip(&two());
    let length = bytes.len() as u64;
    let with = |max_file_size, max_total_size, max_files| {
        inspect_with(
            &bytes,
            &ZipOptions {
                limits: EngineLimits {
                    max_file_size,
                    max_total_size,
                    max_files,
                },
                ..ZipOptions::default()
            },
        )
    };
    assert!(matches!(
        with(length, length + 11, 3),
        ZipCoverage::NoStructuralGap(_)
    ));
    assert_eq!(
        gaps(&with(length - 1, length + 10, 2)),
        [
            (ArchiveSizeLimitExceeded, 1),
            (TotalSizeLimitExceeded, 1),
            (FileCountLimitExceeded, 1)
        ]
    );

    let large = item("a", b"x")
        .method(8)
        .declared_size(100 * 1024 * 1024 + 1);
    assert_eq!(
        gaps(&inspect(&zip(&[large]))),
        [(EntrySizeLimitExceeded, 1)]
    );
}

#[test]
fn exceeded_budgets_are_could_not_inspect() {
    let default = ZipBudget::default;
    let mut long = item("name", b"x").extra(7, &[0; 6]);
    long.comment = b"note".to_vec();
    let items = [long.clone(), long];
    let cases = [
        (
            ZipBudget {
                max_entries: 1,
                ..default()
            },
            Budget::Entries,
        ),
        (
            ZipBudget {
                max_central_directory_bytes: 127,
                ..default()
            },
            Budget::CentralDirectoryBytes,
        ),
        (
            ZipBudget {
                max_name_bytes: 3,
                ..default()
            },
            Budget::NameLength,
        ),
        (
            ZipBudget {
                max_extra_bytes: 9,
                ..default()
            },
            Budget::ExtraLength,
        ),
        (
            ZipBudget {
                max_entry_comment_bytes: 3,
                ..default()
            },
            Budget::EntryCommentLength,
        ),
        (
            ZipBudget {
                max_archive_comment_bytes: 6,
                ..default()
            },
            Budget::ArchiveCommentLength,
        ),
        (
            ZipBudget {
                max_io_operations: 7,
                ..default()
            },
            Budget::IoOperations,
        ),
    ];
    for (budget, kind) in cases {
        assert_budget(&items, budget, kind);
    }

    // Exactly at every limit the same archive is inspected completely.
    let options = ZipOptions {
        budget: ZipBudget {
            max_central_directory_bytes: 128,
            max_entries: 2,
            max_name_bytes: 4,
            max_extra_bytes: 10,
            max_entry_comment_bytes: 4,
            max_archive_comment_bytes: 7,
            max_io_operations: 8,
        },
        ..ZipOptions::default()
    };
    assert!(matches!(
        inspect_with(&parts(&items).finish(b"comment"), &options),
        ZipCoverage::NoStructuralGap(_)
    ));
}

#[test]
fn entry_data_is_never_read() {
    let bytes = zip(&[item("a", &[7; 200_000]), item("b", &[7; 200_000])]);
    let mut reader = Metered::new(&bytes);
    let coverage = inspect_zip(&mut reader, bytes.len() as u64, &ZipOptions::default());
    assert!(matches!(coverage, ZipCoverage::NoStructuralGap(_)));
    // End-record search window, directory (2 * 47) and two local headers.
    assert_eq!(reader.bytes, 65_577 + 94 + 60);
}

#[test]
fn one_byte_reads_are_stopped_by_the_operation_budget() {
    let bytes = parts(&two()).finish(&[b'c'; 1_000]);
    let mut options = ZipOptions::default();
    let mut slow = Metered::new(&bytes);
    slow.step = 1;
    assert!(matches!(
        inspect_zip(&mut slow, bytes.len() as u64, &options),
        ZipCoverage::NoStructuralGap(_)
    ));

    options.budget.max_io_operations = 500;
    let mut slow = Metered::new(&bytes);
    slow.step = 1;
    assert_eq!(
        inspect_zip(&mut slow, bytes.len() as u64, &options),
        ZipCoverage::CouldNotInspect(InspectError::BudgetExceeded(Budget::IoOperations))
    );
    assert_eq!(slow.operations, 500);
}

struct Failing(io::ErrorKind);

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(self.0.into())
    }
}

impl Seek for Failing {
    fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
        Ok(0)
    }
}

#[test]
fn read_failures_are_could_not_inspect() {
    let options = ZipOptions::default();
    assert_eq!(
        inspect_zip(&mut Failing(io::ErrorKind::PermissionDenied), 100, &options),
        ZipCoverage::CouldNotInspect(InspectError::Io(io::ErrorKind::PermissionDenied))
    );
    // Endless interruptions end with the budget instead of looping.
    assert_eq!(
        inspect_zip(&mut Failing(io::ErrorKind::Interrupted), 100, &options),
        ZipCoverage::CouldNotInspect(InspectError::BudgetExceeded(Budget::IoOperations))
    );
    // Source shorter than the declared length.
    let bytes = zip(&two());
    assert_eq!(
        inspect_zip(
            &mut io::Cursor::new(&bytes),
            bytes.len() as u64 + 1,
            &options
        ),
        ZipCoverage::CouldNotInspect(InspectError::Io(io::ErrorKind::UnexpectedEof))
    );
}
