import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(scriptDir, "..");
const mode = process.argv[2] === "release" ? "release" : "dev";
const targetDirName = mode === "release" ? "release" : "debug";
const cargoTargetRoot = process.env.CARGO_TARGET_DIR
  ? resolve(rootDir, process.env.CARGO_TARGET_DIR)
  : join(rootDir, "target");
const cargoArgs = ["build", "-p", "ergenekon-agent"];

if (mode === "release") {
  cargoArgs.push("--release");
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: rootDir,
    stdio: "inherit",
    shell: process.platform === "win32",
    ...options,
  });

  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }

  return result;
}

function readOutput(command, args) {
  const result = spawnSync(command, args, {
    cwd: rootDir,
    encoding: "utf8",
    shell: process.platform === "win32",
  });

  if (result.status !== 0) {
    process.stderr.write(result.stderr ?? "");
    process.exit(result.status ?? 1);
  }

  return result.stdout;
}

run("cargo", cargoArgs);

const rustcVersion = readOutput("rustc", ["-vV"]);
const hostLine = rustcVersion
  .split(/\r?\n/)
  .find((line) => line.startsWith("host: "));

if (!hostLine) {
  throw new Error("Could not determine the Rust host target triple.");
}

const hostTriple = hostLine.slice("host: ".length).trim();
const executableName = process.platform === "win32" ? "ergenekon-agent.exe" : "ergenekon-agent";
const sourcePath = join(cargoTargetRoot, targetDirName, executableName);

if (!existsSync(sourcePath)) {
  throw new Error(`Agent binary was not produced at ${sourcePath}`);
}

const binaryDir = join(rootDir, "src-tauri", "binaries");
mkdirSync(binaryDir, { recursive: true });

const sidecarName =
  process.platform === "win32"
    ? `ergenekon-agent-sidecar-${hostTriple}.exe`
    : `ergenekon-agent-sidecar-${hostTriple}`;
const destinationPath = join(binaryDir, sidecarName);

copyFileSync(sourcePath, destinationPath);
console.log(`Prepared ${basename(destinationPath)} from ${sourcePath}`);
