use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};
use tauri::AppHandle;

use crate::database_runtime::development_fixture_cache_root;

pub const DATABASE_PACKAGE: &[u8] =
    include_bytes!("../../examples/development/development-sample-1.etdb");
pub const SAMPLE_FILE: &[u8] = include_bytes!("../../examples/development/sample-scan-file.txt");
pub const SAMPLE_FILE_SHA256: &str =
    "6ded1c6164e7a9e0e02f61475100602cfffb2a5b857f10f40f44469fb6dd709b";
const SAMPLE_FILE_PREFIX: &str = "harmless-scan-";
const SAMPLE_FILE_SUFFIX: &str = ".txt";
const MAX_CACHED_SAMPLES: usize = 8;

pub fn is_available() -> bool {
    env!("ERGENEKON_RELEASE_CHANNEL") == "development"
}

pub fn materialize_sample_file(app: &AppHandle) -> Result<PathBuf, String> {
    if !is_available() {
        return Err(
            "the harmless fixture is available only in development builds / zararsız örnek yalnız geliştirme build'lerinde kullanılabilir"
                .to_owned(),
        );
    }
    if hex::encode(Sha256::digest(SAMPLE_FILE)) != SAMPLE_FILE_SHA256 {
        return Err(
            "embedded harmless sample identity mismatch / gömülü zararsız örnek kimliği eşleşmiyor"
                .to_owned(),
        );
    }

    let cache_root = development_fixture_cache_root(app)?;
    let fixture_root = cache_root.join("development-fixture");
    ensure_fixture_directory(&fixture_root)?;
    prune_cached_samples(&fixture_root)?;

    for _ in 0..4 {
        let mut random = [0_u8; 12];
        getrandom::fill(&mut random).map_err(|error| {
            format!(
                "secure random generator failed / güvenli rastgele sayı üreteci başarısız: {error}"
            )
        })?;
        let path = fixture_root.join(format!(
            "{SAMPLE_FILE_PREFIX}{}{SAMPLE_FILE_SUFFIX}",
            hex::encode(random)
        ));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(SAMPLE_FILE).map_err(|error| {
                    format!(
                        "harmless sample could not be written / zararsız örnek yazılamadı: {error}"
                    )
                })?;
                file.sync_all().map_err(|error| {
                    format!(
                        "harmless sample could not be synchronized / zararsız örnek eşitlenemedi: {error}"
                    )
                })?;
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "harmless sample could not be created / zararsız örnek oluşturulamadı: {error}"
                ));
            }
        }
    }

    Err(
        "a unique harmless sample path could not be allocated / benzersiz zararsız örnek yolu ayrılamadı"
            .to_owned(),
    )
}

fn prune_cached_samples(fixture_root: &Path) -> Result<(), String> {
    let mut samples = Vec::new();
    for entry in fs::read_dir(fixture_root).map_err(|error| {
        format!("fixture directory could not be read / örnek dizini okunamadı: {error}")
    })? {
        let entry = entry.map_err(|error| {
            format!("fixture entry could not be read / örnek girdisi okunamadı: {error}")
        })?;
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        if !is_managed_sample_name(file_name) {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path()).map_err(|error| {
            format!(
                "fixture entry metadata is unavailable / örnek girdi metadata'sı kullanılamıyor: {error}"
            )
        })?;
        if !metadata.is_file() || is_link_or_reparse_point(&metadata) {
            continue;
        }
        samples.push((metadata.modified().unwrap_or(UNIX_EPOCH), entry.path()));
    }

    samples.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    let remove_count = samples
        .len()
        .saturating_sub(MAX_CACHED_SAMPLES.saturating_sub(1));
    for (_, path) in samples.into_iter().take(remove_count) {
        fs::remove_file(&path).map_err(|error| {
            format!(
                "old harmless sample could not be removed / eski zararsız örnek kaldırılamadı: {error}"
            )
        })?;
    }
    Ok(())
}

fn is_managed_sample_name(file_name: &str) -> bool {
    let Some(random_hex) = file_name
        .strip_prefix(SAMPLE_FILE_PREFIX)
        .and_then(|value| value.strip_suffix(SAMPLE_FILE_SUFFIX))
    else {
        return false;
    };
    random_hex.len() == 24
        && random_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn ensure_fixture_directory(path: &PathBuf) -> Result<(), String> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path).map_err(|error| {
                format!(
                    "fixture directory metadata is unavailable / örnek dizini metadata'sı kullanılamıyor: {error}"
                )
            })?;
            if metadata.is_dir() && !is_link_or_reparse_point(&metadata) {
                Ok(())
            } else {
                Err(
                    "fixture path is not a safe local directory / örnek yolu güvenli bir yerel dizin değil"
                        .to_owned(),
                )
            }
        }
        Err(error) => Err(format!(
            "fixture directory could not be created / örnek dizini oluşturulamadı: {error}"
        )),
    }
}

#[cfg(windows)]
fn is_link_or_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link_or_reparse_point(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use super::{
        DATABASE_PACKAGE, MAX_CACHED_SAMPLES, SAMPLE_FILE, SAMPLE_FILE_SHA256,
        is_managed_sample_name, prune_cached_samples,
    };
    use sha2::{Digest, Sha256};
    use std::{env, fs};

    struct TestDirectory(std::path::PathBuf);

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            if let Ok(entries) = fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    if fs::symlink_metadata(entry.path()).is_ok_and(|metadata| metadata.is_file()) {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn embedded_harmless_fixture_has_the_expected_identity() {
        assert!(!DATABASE_PACKAGE.is_empty());
        assert_eq!(hex::encode(Sha256::digest(SAMPLE_FILE)), SAMPLE_FILE_SHA256);
    }

    #[test]
    fn cache_cleanup_recognizes_only_our_random_sample_names() {
        assert!(is_managed_sample_name(
            "harmless-scan-0123456789abcdef01234567.txt"
        ));
        assert!(!is_managed_sample_name(
            "harmless-scan-0123456789ABCDEF01234567.txt"
        ));
        assert!(!is_managed_sample_name("harmless-scan-../victim.txt"));
        assert!(!is_managed_sample_name("sample-scan-file.txt"));
    }

    #[test]
    fn cache_cleanup_leaves_room_for_one_new_sample_and_preserves_other_files() {
        let mut random = [0_u8; 12];
        getrandom::fill(&mut random).expect("test directory identity should be random");
        let directory = TestDirectory(env::temp_dir().join(format!(
            "ergenekon-fixture-prune-test-{}",
            hex::encode(random)
        )));
        fs::create_dir(&directory.0).expect("test directory should be created");

        for index in 0..(MAX_CACHED_SAMPLES + 2) {
            fs::write(
                directory.0.join(format!("harmless-scan-{index:024x}.txt")),
                SAMPLE_FILE,
            )
            .expect("managed sample should be written");
        }
        let unrelated = directory.0.join("unrelated.txt");
        fs::write(&unrelated, b"do not remove").expect("unrelated file should be written");

        prune_cached_samples(directory.0.as_path()).expect("cache should be pruned");

        let managed_count = fs::read_dir(&directory.0)
            .expect("test directory should be readable")
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(is_managed_sample_name)
            })
            .count();
        assert_eq!(managed_count, MAX_CACHED_SAMPLES - 1);
        assert_eq!(
            fs::read(unrelated).expect("unrelated file should remain"),
            b"do not remove"
        );
    }
}
