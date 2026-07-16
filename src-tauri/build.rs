use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    println!("cargo:rerun-if-env-changed=ERGENEKON_BUILD_ID");
    println!("cargo:rerun-if-env-changed=ERGENEKON_RELEASE_CHANNEL");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");

    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR")
            .expect("CARGO_MANIFEST_DIR is required / CARGO_MANIFEST_DIR gereklidir"),
    );
    let repository_root = manifest_dir.parent().unwrap_or(manifest_dir.as_path());
    register_git_reruns(repository_root);

    let build_id = resolve_build_id(repository_root);
    let release_channel = resolve_release_channel();
    println!("cargo:rustc-env=ERGENEKON_BUILD_ID={build_id}");
    println!("cargo:rustc-env=ERGENEKON_RELEASE_CHANNEL={release_channel}");

    tauri_build::build()
}

fn resolve_build_id(repository_root: &Path) -> String {
    if let Ok(value) = env::var("ERGENEKON_BUILD_ID") {
        return validate_build_id("ERGENEKON_BUILD_ID", &value);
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
    let channel =
        env::var("ERGENEKON_RELEASE_CHANNEL").unwrap_or_else(|_| "development".to_owned());
    assert!(
        matches!(channel.as_str(), "development" | "preview" | "stable"),
        "invalid ERGENEKON_RELEASE_CHANNEL / geçersiz ERGENEKON_RELEASE_CHANNEL"
    );
    channel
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
