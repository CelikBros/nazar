//! Pinned identity of the engine program files / Motor program dosyalarının sabitlenmiş kimliği

use super::Control;
use crate::{IncompleteReason, UnavailableCause};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineManifest {
    /// Exact version, for example `1.5.5`.
    pub version: String,
    /// File name of the scanner program inside the engine directory.
    pub program: String,
    pub files: Vec<ManifestFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestFile {
    /// Path relative to the engine directory, with `/` as separator.
    pub path: String,
    /// Lower-case hexadecimal SHA-256.
    pub sha256: String,
    /// An optional file may be absent; when present it must match.
    pub required: bool,
}

const CLAMAV_1_5_5_WINDOWS_X64: &[(&str, &str, bool)] = &[
    (
        "clamscan.exe",
        "0662897fc4a4bdc2e27edc0a2740b78b94a5e78588af5cc60f6d04fe02d96be0",
        true,
    ),
    (
        "json-c.dll",
        "f0483e7bdd1d0d53ade1ffa86786e989969ac3ccdc508436f025a5e6cb04158e",
        true,
    ),
    (
        "libbz2.dll",
        "52fcbab1be0523b7adb6f016f351da1f81e1f0f228fda54cbcd2da5d2429f2b3",
        true,
    ),
    (
        "libclamav.dll",
        "7626eed468c71aaa4ea275bdb44eb8e1ff8d82d55eafe014876d375812e09a64",
        true,
    ),
    (
        "libclammspack.dll",
        "4ae8de0eb79aa25c5a9a11b0b8f28245c9f1dafd674c5cf20bb28736ab0bc9fa",
        true,
    ),
    (
        "libcrypto-3-x64.dll",
        "e3c206d86d70f99b89048870429e310e5466d5ffbb4865709696f8f0685087ec",
        true,
    ),
    (
        "libssl-3-x64.dll",
        "d6015f8a2c2b01c7c5dfd81cfc9fc90566aa312c278671dd29a23916e208de65",
        true,
    ),
    (
        "libxml2.dll",
        "7a38ab4b6000444fb73baa27054f63893c66dff9734e8d18b7da78426fcc9116",
        true,
    ),
    (
        "pcre2-8.dll",
        "158e432bb60f5b954664ead53251afcecc9a9e366004169660ac9e5f5f1a5a32",
        true,
    ),
    (
        "pthreadVC3.dll",
        "b671e3d2f2ea28bd2630e59caf82c6356322c7dbae7b350733f936b92448bafc",
        true,
    ),
    (
        "vcruntime140.dll",
        "02c6aa0e6e624411a9f19b0360a7865ab15908e26024510e5c38a9c08362c35a",
        true,
    ),
    (
        "certs/clamav.crt",
        "60200e4b4b1b1b7257bb4550487aeb142034341f3300a8526e77a3134a940e9d",
        true,
    ),
    // Shipped in the same official package but not loaded by the scanner, or (UnRAR) restricted
    // by licence and therefore expected to be absent.
    // Aynı resmî pakette gelir; tarayıcı yüklemez ya da (UnRAR) lisans kısıtı nedeniyle bulunmaz.
    (
        "concrt140.dll",
        "4f500992a53c41a0ba44a11c33c481d8763505a7453be12d85107856ab8fb332",
        false,
    ),
    (
        "libclamunrar.dll",
        "7512d919ad04893fb26c13ff3d33ed6ecdc7d354793c07ac99677ade313e48eb",
        false,
    ),
    (
        "libclamunrar_iface.dll",
        "06b24fde7ad4a12fe0696d8e2df823fa9f334c97da16bf4ec2449acabc7ff430",
        false,
    ),
    (
        "libcurl.dll",
        "0dfd6176867261c37170e4d15b059c283dc6aee5aaa7df034200c4c3f8708ca4",
        false,
    ),
    (
        "libfreshclam.dll",
        "9027b594708752414456f624133ea3335754cc52dda6e2bc31818912930b0fb2",
        false,
    ),
    (
        "msvcp140.dll",
        "a4c2229bdc2a2a630acdc095b4d86008e5c3e3bc7773174354f3da4f5beb9cde",
        false,
    ),
    (
        "msvcp140_1.dll",
        "91cd05c16c61c39788c47434602a59c17f5b08dbb3eee04ce85f8d5b70e8e604",
        false,
    ),
    (
        "msvcp140_2.dll",
        "713f17b253d802d283d306ce75647e37d83a546aeb1a881e5d9e529e856c007e",
        false,
    ),
    (
        "msvcp140_atomic_wait.dll",
        "aede4ec454a82f146eb4a721e616e2086870107d88aabc6b0bd1eea0a505d935",
        false,
    ),
    (
        "msvcp140_codecvt_ids.dll",
        "d52d349fbbe6abc61965c07e04cc82d8ee0cea1de7faf90a838964e3f40acedd",
        false,
    ),
    (
        "nghttp2.dll",
        "eadc95dc640c8bfafceabd2c81423341956f3245803a244ef78f55c63fc9c18e",
        false,
    ),
    (
        "pdcurses.dll",
        "7c92a1cb87fca56545159e98eed15d576197f88edaa06d10a73812ea79a2db49",
        false,
    ),
    (
        "vcruntime140_1.dll",
        "7dd9aa02e271c68ca6d5f18d651d23a15d7259715af43326578f7dde27f37637",
        false,
    ),
];

/// The program that downloads signatures; the scanner neither needs nor expects it.
const UPDATER_PROGRAM: (&str, &str) = (
    "freshclam.exe",
    "63092fb85ab8dbc685d77448d50480f2b27af01a83e5b4c9da689c0f85eef5c1",
);

/// What the updater loads beside its program, with the hashes from the list above.
const UPDATER_FILES: &[&str] = &[
    "libfreshclam.dll",
    "libcurl.dll",
    "nghttp2.dll",
    "libclamav.dll",
    "libssl-3-x64.dll",
    "libcrypto-3-x64.dll",
    "libclammspack.dll",
    "libbz2.dll",
    "pcre2-8.dll",
    "libxml2.dll",
    "json-c.dll",
    "pthreadVC3.dll",
    // Without it Windows would load a copy of its own.
    "vcruntime140.dll",
    "certs/clamav.crt",
];

impl EngineManifest {
    /// The manifest pinned for this platform, if there is one yet.
    pub fn pinned() -> Option<Self> {
        if !cfg!(all(windows, target_arch = "x86_64")) {
            return None;
        }
        Some(Self {
            version: "1.5.5".to_owned(),
            program: "clamscan.exe".to_owned(),
            files: CLAMAV_1_5_5_WINDOWS_X64
                .iter()
                .map(|(path, sha256, required)| ManifestFile {
                    path: (*path).to_owned(),
                    sha256: (*sha256).to_owned(),
                    required: *required,
                })
                .collect(),
        })
    }

    /// The files of the updater for the same version. Those that only the scanner uses may be
    /// absent but not different, because the updater lies in the same directory.
    pub fn pinned_updater() -> Option<Self> {
        let mut manifest = Self::pinned()?;
        for file in &mut manifest.files {
            file.required = UPDATER_FILES.contains(&file.path.as_str());
        }
        let (program, sha256) = UPDATER_PROGRAM;
        manifest.program = program.to_owned();
        manifest.files.push(ManifestFile {
            path: program.to_owned(),
            sha256: sha256.to_owned(),
            required: true,
        });
        Some(manifest)
    }

    pub(super) fn lists_certificates(&self) -> bool {
        self.files
            .iter()
            .any(|file| file.path.starts_with("certs/"))
    }

    /// Checks every listed file and refuses libraries and certificates that are not listed.
    /// The returned handles keep the checked files from being replaced (Windows) until dropped.
    pub(super) fn verify(
        &self,
        engine_dir: &Path,
        control: &Control,
    ) -> Result<Vec<File>, IncompleteReason> {
        let unavailable = || IncompleteReason::EngineUnavailable(UnavailableCause::EngineDirectory);
        if !engine_dir.is_dir() {
            return Err(unavailable());
        }
        if !self
            .files
            .iter()
            .any(|file| file.required && file.path == self.program)
        {
            return Err(IncompleteReason::EngineFilesNotTrusted);
        }

        let mut guards = Vec::with_capacity(self.files.len());
        for listed in &self.files {
            let mut file = match open_guarded(&engine_dir.join(&listed.path)) {
                Ok(file) => file,
                Err(error) if !listed.required && error.kind() == std::io::ErrorKind::NotFound => {
                    continue;
                }
                Err(_) => return Err(IncompleteReason::EngineFilesNotTrusted),
            };
            let digest = sha256_of(&mut file, control)?
                .map_err(|_| IncompleteReason::EngineFilesNotTrusted)?;
            if digest != listed.sha256 {
                return Err(IncompleteReason::EngineFilesNotTrusted);
            }
            guards.push(file);
        }

        // Windows looks for libraries beside the program first, and every certificate in `certs`
        // is trusted for signature databases: an extra file there is as good as a changed one.
        for (directory, prefix, every_file) in [
            (engine_dir.to_path_buf(), "", false),
            (engine_dir.join("certs"), "certs/", true),
        ] {
            let entries = match fs::read_dir(&directory) {
                Ok(entries) => entries,
                Err(_) if every_file && !directory.exists() => continue,
                Err(_) => return Err(unavailable()),
            };
            for entry in entries {
                let name = entry.map_err(|_| unavailable())?.file_name();
                let name = name.to_string_lossy();
                let relevant = every_file || name.to_ascii_lowercase().ends_with(".dll");
                let listed = self
                    .files
                    .iter()
                    .any(|file| file.path.eq_ignore_ascii_case(&format!("{prefix}{name}")));
                if relevant && !listed {
                    return Err(IncompleteReason::EngineFilesNotTrusted);
                }
            }
        }
        Ok(guards)
    }
}

/// Others may read the file, but on Windows nobody can change, replace or delete it.
pub(super) fn open_guarded(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        options.share_mode(FILE_SHARE_READ);
    }
    options.open(path)
}

/// The outer error is a stop request, the inner one a read failure.
pub(super) fn sha256_of(
    file: &mut File,
    control: &Control,
) -> Result<std::io::Result<String>, IncompleteReason> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 128 * 1024];
    loop {
        control.check()?;
        match file.read(&mut buffer) {
            Ok(0) => return Ok(Ok(hex::encode(hasher.finalize()))),
            Ok(count) => hasher.update(&buffer[..count]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Ok(Err(error)),
        }
    }
}

#[cfg(all(test, windows, target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    fn the_updater_group_is_complete_and_changes_nothing_for_the_scanner() {
        let updater = EngineManifest::pinned_updater().unwrap();
        let required: Vec<_> = updater.files.iter().filter(|file| file.required).collect();
        assert_eq!(required.len(), 15);
        assert!(required.iter().any(|file| file.path == updater.program));
        let scanner = EngineManifest::pinned().unwrap();
        assert_eq!(updater.version, scanner.version);
        assert!(
            scanner
                .files
                .iter()
                .all(|file| file.path != updater.program)
        );
        assert_eq!(
            scanner.files.iter().filter(|file| file.required).count(),
            12
        );
    }
}
