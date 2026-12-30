import { spawnSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(scriptDir, "..");
const action = process.argv[2];
// A chosen target directory is respected: some Windows tools cannot work below a path with spaces.
// Seçilen hedef dizine uyulur: bazı Windows araçları boşluk içeren yolun altında çalışamaz.
const environment = {
  ...process.env,
  CARGO_TARGET_DIR: process.env.CARGO_TARGET_DIR
    ? join(resolve(rootDir, process.env.CARGO_TARGET_DIR), "desktop-smoke")
    : join(rootDir, "target", "desktop-smoke"),
};

let command;
let args;

if (action === "build") {
  command = process.execPath;
  args = [
    join(rootDir, "node_modules", "@tauri-apps", "cli", "tauri.js"),
    "build",
    "--no-bundle",
    "--features",
    "desktop-smoke",
  ];
} else if (action === "test") {
  command = process.execPath;
  args = [join(scriptDir, "smoke-packaged-desktop.mjs")];
} else {
  throw new Error(
    "Expected desktop smoke action 'build' or 'test'. / Masaüstü smoke eylemi olarak 'build' veya 'test' bekleniyordu.",
  );
}

const result = spawnSync(command, args, {
  cwd: rootDir,
  env: environment,
  stdio: "inherit",
  windowsHide: true,
});

if (result.error) {
  throw result.error;
}

process.exit(result.status ?? 1);
