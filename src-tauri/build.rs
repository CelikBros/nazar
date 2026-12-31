use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

const DEVELOPMENT_DATABASE_PUBLIC_KEY_HEX: &str =
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
const LEGACY_BUILD_ENVIRONMENT: [(&str, &str); 3] = [
    ("ERGENEKON_BUILD_ID", "NAZAR_BUILD_ID"),
    ("ERGENEKON_RELEASE_CHANNEL", "NAZAR_RELEASE_CHANNEL"),
    (
        "ERGENEKON_DATABASE_PUBLIC_KEY_HEX",
        "NAZAR_DATABASE_PUBLIC_KEY_HEX",
    ),
];

fn main() {
    reject_legacy_environment();
    for (legacy, _) in LEGACY_BUILD_ENVIRONMENT {
        println!("cargo:rerun-if-env-changed={legacy}");
    }
    println!("cargo:rerun-if-env-changed=NAZAR_BUILD_ID");
    println!("cargo:rerun-if-env-changed=NAZAR_RELEASE_CHANNEL");
    println!("cargo:rerun-if-env-changed=NAZAR_DATABASE_PUBLIC_KEY_HEX");
    println!("cargo:rerun-if-env-changed=NAZAR_LINK_WINDOWS_GNU_TEST_RESOURCES");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");

    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR")
            .expect("CARGO_MANIFEST_DIR is required / CARGO_MANIFEST_DIR gereklidir"),
    );
    let repository_root = manifest_dir.parent().unwrap_or(manifest_dir.as_path());
    register_git_reruns(repository_root);

    let build_id = resolve_build_id(repository_root);
    let release_channel = resolve_release_channel();
    assert!(
        env::var_os("CARGO_FEATURE_TRIAL").is_none() || release_channel == "development",
        "the trial build uses the development channel / deneme derlemesi geliştirme kanalını kullanır"
    );
    let database_public_key = resolve_database_public_key(&release_channel);
    println!("cargo:rustc-env=NAZAR_BUILD_ID={build_id}");
    println!("cargo:rustc-env=NAZAR_RELEASE_CHANNEL={release_channel}");
    println!("cargo:rustc-env=NAZAR_DATABASE_PUBLIC_KEY_HEX={database_public_key}");

    tauri_build::build();
    link_windows_gnu_test_resources();
}

// Tauri links the Windows resource archive to binaries; GNU test harnesses need the
// same Common Controls v6 manifest for TaskDialogIndirect.
// Tauri Windows kaynak arşivini binary'lere bağlar; GNU test çalıştırıcıları
// TaskDialogIndirect için aynı Common Controls v6 manifestine ihtiyaç duyar.
fn link_windows_gnu_test_resources() {
    if env::var("NAZAR_LINK_WINDOWS_GNU_TEST_RESOURCES").as_deref() != Ok("1")
        || env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("gnu")
    {
        return;
    }

    let out_dir =
        PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is required / OUT_DIR gereklidir"));
    let resource_archive = out_dir.join("libresource.a");
    assert!(
        resource_archive.is_file(),
        "Windows resource archive is missing / Windows kaynak arşivi eksik: {}",
        resource_archive.display()
    );
    println!("cargo:rustc-link-arg={}", resource_archive.display());
}

fn reject_legacy_environment() {
    let configured = LEGACY_BUILD_ENVIRONMENT
        .into_iter()
        .filter(|(legacy, _)| env::var_os(legacy).is_some())
        .map(|(legacy, replacement)| format!("{legacy} -> {replacement}"))
        .collect::<Vec<_>>();
    assert!(
        configured.is_empty(),
        "legacy build environment is not accepted; rename these variables / eski build ortam değişkenleri kabul edilmez; bu değişkenleri yeniden adlandırın: {}",
        configured.join(", ")
    );
}

fn resolve_build_id(repository_root: &Path) -> String {
    if let Ok(value) = env::var("NAZAR_BUILD_ID") {
        return validate_build_id("NAZAR_BUILD_ID", &value);
    }

    if let Ok(value) = env::var("GITHUB_SHA") {
        let full_sha = validate_build_id("GITHUB_SHA", &value);
        return full_sha.chars().take(12).collect();
    }

    git_build_id(repository_root).unwrap_or_else(|| "local".to_owned())
}

fn validate_build_id(source: &str, value: &str) -> String {
    let trimmed = value.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 40
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));

    assert!(
        valid,
        "invalid {source} build identifier / geçersiz {source} build kimliği"
    );
    trimmed.to_owned()
}

fn resolve_release_channel() -> String {
    let channel = env::var("NAZAR_RELEASE_CHANNEL").unwrap_or_else(|_| "development".to_owned());
    assert!(
        matches!(channel.as_str(), "development" | "preview" | "stable"),
        "invalid NAZAR_RELEASE_CHANNEL / geçersiz NAZAR_RELEASE_CHANNEL"
    );
    channel
}

fn resolve_database_public_key(release_channel: &str) -> String {
    let configured = env::var("NAZAR_DATABASE_PUBLIC_KEY_HEX")
        .ok()
        .map(|value| validate_database_public_key(&value));

    if release_channel == "development" {
        if let Some(configured) = configured {
            assert_eq!(
                configured, DEVELOPMENT_DATABASE_PUBLIC_KEY_HEX,
                "the development channel uses the pinned demo trust root / geliştirme kanalı sabitlenmiş demo güven kökünü kullanır"
            );
        }
        return DEVELOPMENT_DATABASE_PUBLIC_KEY_HEX.to_owned();
    }

    let configured = configured.unwrap_or_else(|| {
        panic!(
            "NAZAR_DATABASE_PUBLIC_KEY_HEX is required for preview and stable builds / preview ve stable build'ler için NAZAR_DATABASE_PUBLIC_KEY_HEX gereklidir"
        )
    });
    assert_ne!(
        configured, DEVELOPMENT_DATABASE_PUBLIC_KEY_HEX,
        "preview and stable builds cannot trust the development demo key / preview ve stable build'ler geliştirme demo anahtarına güvenemez"
    );
    configured
}

fn validate_database_public_key(value: &str) -> String {
    let trimmed = value.trim();
    assert!(
        trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid database public key / geçersiz veritabanı public key'i"
    );
    let mut bytes = [0_u8; 32];
    for (slot, pair) in bytes.iter_mut().zip(trimmed.as_bytes().chunks_exact(2)) {
        let pair = std::str::from_utf8(pair).expect("hex public key is ASCII");
        *slot = u8::from_str_radix(pair, 16).expect("validated public key contains only hex");
    }
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&bytes).unwrap_or_else(|_| {
        panic!(
            "database public key is not a valid Ed25519 point / veritabanı public key'i geçerli bir Ed25519 noktası değil"
        )
    });
    assert!(
        !verifying_key.is_weak(),
        "database public key is weak / veritabanı public key'i zayıf"
    );
    trimmed.to_ascii_lowercase()
}

fn git_build_id(repository_root: &Path) -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .current_dir(repository_root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }

    let value = String::from_utf8(output.stdout).ok()?;
    Some(validate_build_id("git", &value))
}

// Rebuild metadata when the checked-out commit changes.
// Kullanıma alınan commit değiştiğinde build bilgisini yeniden üret.
fn register_git_reruns(repository_root: &Path) {
    let git_dir = repository_root.join(".git");
    let head_path = git_dir.join("HEAD");
    if !head_path.is_file() {
        return;
    }

    println!("cargo:rerun-if-changed={}", head_path.display());
    if let Ok(head) = fs::read_to_string(&head_path)
        && let Some(reference) = head.trim().strip_prefix("ref: ")
    {
        println!(
            "cargo:rerun-if-changed={}",
            git_dir.join(reference).display()
        );
    }

    let packed_refs = git_dir.join("packed-refs");
    if packed_refs.is_file() {
        println!("cargo:rerun-if-changed={}", packed_refs.display());
    }
}
