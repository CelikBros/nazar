//! Seeded damage to valid archives. A failure prints the seed that reproduces it.

mod common;

use common::*;
use nazar_coverage::{
    DEFAULT_ALLOWED_METHODS, InspectError, ZipBudget, ZipCoverage, ZipOptions, classify,
    inspect_zip,
};

const ROUNDS_PER_FIXTURE: u64 = 3_000;

/// SplitMix64.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit.max(1) as u64) as usize
    }
}

fn fixtures() -> Vec<Vec<u8>> {
    let plain = [
        item("a.txt", b"first"),
        item("dir/", b""),
        item("b.txt", b"second").method(8).extra(0x5455, &[1; 5]),
    ];
    let mut wide = item("w", b"12345").extra(1, &qwords(&[5, 5]));
    wide.declared_size = u32::MAX;
    wide.declared_compressed = u32::MAX;
    let mut prefixed = b"stub".to_vec();
    prefixed.extend(zip(&plain));
    vec![
        zip(&plain),
        parts(&plain).finish(b"an archive comment"),
        zip(&[]),
        parts(&plain).finish_zip64(),
        zip(&[wide, item("e", b"x").method(99).flags(1)]),
        prefixed,
    ]
}

fn mutate(bytes: &mut Vec<u8>, random: &mut Random) {
    // Values that sit on the edges of the format's fields.
    const EDGES: [&[u8]; 6] = [
        &[0; 4],
        &[0xFF; 4],
        &[0xFF, 0xFF],
        b"PK\x05\x06",
        b"PK\x01\x02",
        b"PK\x06\x07",
    ];
    for _ in 0..=random.below(4) {
        let position = random.below(bytes.len() + 1);
        match random.below(5) {
            0 => {
                if let Some(byte) = bytes.get_mut(position) {
                    *byte ^= 1 << random.below(8);
                }
            }
            1 => {
                if let Some(byte) = bytes.get_mut(position) {
                    *byte = random.next() as u8;
                }
            }
            2 => {
                for (offset, value) in EDGES[random.below(EDGES.len())].iter().enumerate() {
                    if let Some(byte) = bytes.get_mut(position + offset) {
                        *byte = *value;
                    }
                }
            }
            3 => {
                if random.below(2) == 0 {
                    bytes.truncate(position);
                } else {
                    let end = (position + random.below(8)).min(bytes.len());
                    bytes.drain(position..end);
                }
            }
            _ => {
                let extra: Vec<u8> = (0..random.below(40)).map(|_| random.next() as u8).collect();
                bytes.splice(position..position, extra);
            }
        }
    }
}

/// Independent, deliberately naive reading of a gap-free archive, written without the crate's
/// helpers: end record at the end, directory directly in front of it and consumed exactly, every
/// entry open, small and matched by a local header.
fn is_plainly_intact(bytes: &[u8]) -> bool {
    let short = |at: usize| usize::from(bytes[at]) | usize::from(bytes[at + 1]) << 8;
    let long = |at: usize| short(at) | short(at + 2) << 16;
    let Some(end) = (0..=bytes.len().saturating_sub(22)).rev().find(|&at| {
        bytes[at..].starts_with(b"PK\x05\x06") && at + 22 + short(at + 20) == bytes.len()
    }) else {
        return false;
    };
    let (size, start) = (long(end + 12), long(end + 16));
    if start + size != end || long(end + 4) != 0 || short(end + 8) != short(end + 10) {
        return false;
    }
    let mut at = start;
    let mut count = 0;
    while at < end {
        if at + 46 > end || !bytes[at..].starts_with(b"PK\x01\x02") {
            return false;
        }
        let local = long(at + 42);
        if local + 30 > start
            || !bytes[local..].starts_with(b"PK\x03\x04")
            || short(at + 8) & 0x2041 != 0
            || short(local + 6) & 0x2041 != 0
            || short(at + 10) != short(local + 8)
            || !DEFAULT_ALLOWED_METHODS.contains(&(short(at + 10) as u16))
            || long(at + 20) == 0xFFFF_FFFF
            || long(at + 24) == 0xFFFF_FFFF
            || local + 30 + short(local + 26) + short(local + 28) + long(at + 20) > start
        {
            return false;
        }
        at += 46 + short(at + 28) + short(at + 30) + short(at + 32);
        count += 1;
    }
    at == end && count == short(end + 10)
}

#[test]
fn damaged_archives_never_panic_overrun_or_pass_as_intact() {
    let options = ZipOptions {
        budget: ZipBudget {
            max_central_directory_bytes: 4_096,
            max_entries: 16,
            max_io_operations: 64,
            ..ZipBudget::default()
        },
        ..ZipOptions::default()
    };
    let max_bytes = 65_577 + 2 * 56 + 4_096 + 16 * 30;
    let (mut intact, mut with_gaps, mut failed, mut over_budget) = (0, 0, 0, 0);

    for (index, fixture) in fixtures().iter().enumerate() {
        for round in 0..ROUNDS_PER_FIXTURE {
            let seed = (index as u64) << 32 | round;
            let mut bytes = fixture.clone();
            mutate(&mut bytes, &mut Random(seed));

            let mut reader = Metered::new(&bytes);
            let coverage = inspect_zip(&mut reader, bytes.len() as u64, &options);
            assert!(reader.operations <= 64, "seed {seed:#x}: operations");
            assert!(reader.bytes <= max_bytes, "seed {seed:#x}: bytes");
            match &coverage {
                ZipCoverage::NoStructuralGap(_) => {
                    intact += 1;
                    assert!(is_plainly_intact(&bytes), "seed {seed:#x}: {coverage:?}");
                }
                ZipCoverage::Gaps { gaps, .. } => {
                    with_gaps += 1;
                    assert!(!gaps.is_empty(), "seed {seed:#x}: empty gap list");
                }
                ZipCoverage::CouldNotInspect(InspectError::BudgetExceeded(_)) => over_budget += 1,
                ZipCoverage::CouldNotInspect(_) => failed += 1,
            }
            classify(&mut Metered::new(&bytes), bytes.len() as u64)
                .unwrap_or_else(|error| panic!("seed {seed:#x}: {error}"));
        }
    }
    println!("intact {intact}, gaps {with_gaps}, failed {failed}, over budget {over_budget}");
    // Every outcome has to occur, otherwise the damage is too weak or too strong to mean anything.
    assert!(intact > 100 && with_gaps > 1_000 && failed > 1_000 && over_budget > 0);
}

#[test]
fn random_bytes_never_panic_or_pass_as_intact() {
    for seed in 0..2_000 {
        let mut random = Random(seed);
        let mut bytes: Vec<u8> = (0..random.below(300))
            .map(|_| random.next() as u8)
            .collect();
        bytes.extend(b"PK\x05\x06");
        bytes.extend((0..18).map(|_| random.next() as u8 & random.next() as u8));
        let coverage = inspect(&bytes);
        assert!(
            !matches!(coverage, ZipCoverage::NoStructuralGap(_)),
            "seed {seed}"
        );
    }
}
