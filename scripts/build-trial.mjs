/**
 * Makes the trial installer for Windows. It fetches nothing itself and publishes nothing; the
 * bundler of Tauri downloads NSIS once into the user's local data.
 *
 * Windows deneme kurulumunu yapar. Kendisi hiçbir şey indirmez ve yayımlamaz; Tauri'nin
 * paketleyicisi NSIS'i bir kez kullanıcının yerel verilerine indirir.
 *
 *   npm run desktop:trial                       engine from lab/clamav-stage1
 *   npm run desktop:trial -- --engine <folder>  the unpacked official ClamAV package
 */
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  cpSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { build } from "vite";
import { PACKAGE, checkFiles, fail, pinnedFiles, sha256 } from "./clamav-files.mjs";
import { writeNotices } from "./third-party-notices.mjs";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const { values: options } = parseArgs({ options: { engine: { type: "string" } } });
const engine = resolve(options.engine ?? join(rootDir, "lab", "clamav-stage1", "engine", PACKAGE));
if (process.platform !== "win32" || process.arch !== "x64") {
  fail("the trial installer is made on Windows x64 only", "deneme kurulumu yalnız Windows x64'te yapılır");
}

const targetDir = process.env.CARGO_TARGET_DIR
  ? join(resolve(rootDir, process.env.CARGO_TARGET_DIR), "trial")
  : join(rootDir, "target", "trial");
const stage = join(targetDir, "stage");
const output = join(targetDir, "installer");

function read(command, args) {
  const result = spawnSync(command, args, { cwd: rootDir, encoding: "utf8", windowsHide: true });
  if (result.error) throw result.error;
  if (result.status !== 0) fail(`${command} ${args.join(" ")} failed`, "komut başarısız");
  return result.stdout.trim();
}

/** An installer made from files that no commit holds says so in its build id. */
function buildId() {
  const commit = read("git", ["rev-parse", "--short=12", "HEAD"]);
  const shipped = ["Cargo.lock", "Cargo.toml", "LICENSE", "assets", "crates", "examples", "index.html",
    "package-lock.json", "package.json", "scripts", "src", "src-tauri", "vite.config.ts"];
  return read("git", ["status", "--porcelain", "--", ...shipped]) === "" ? commit : `${commit}-changed`;
}

const id = buildId();
const host = read("rustc", ["-vV"]).match(/^host: (.+)$/m)[1].trim();
const environment = {
  ...process.env,
  CARGO_TARGET_DIR: targetDir,
  NAZAR_BUILD_ID: id,
  NAZAR_RELEASE_CHANNEL: "development",
  // The programs go to other people: no folder of this computer stays in them.
  CARGO_ENCODED_RUSTFLAGS: [
    [join(homedir(), ".cargo"), "cargo"],
    [read("rustc", ["--print", "sysroot"]), "rust"],
    [rootDir, "nazar"],
    [targetDir, "target"],
  ].map(([folder, name]) => `--remap-path-prefix=${folder}=${name}`).join("\x1f"),
  CARGO_PROFILE_RELEASE_STRIP: "symbols",
};

function run(args) {
  const result = spawnSync(process.execPath, args, {
    cwd: rootDir,
    env: environment,
    stdio: "inherit",
    windowsHide: true,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}

const configPath = join(rootDir, "src-tauri", "tauri.trial.conf.json");
const config = JSON.parse(readFileSync(configPath, "utf8"));
const hooks = readFileSync(join(rootDir, "src-tauri", "trial", "hooks.nsh"), "utf8");
if (!hooks.includes(`!define NAZAR_WINDOW_TITLE "${config.app.windows[0].title}"`)) {
  fail("hooks.nsh looks for another window title", "hooks.nsh başka bir pencere başlığı arıyor");
}

const files = pinnedFiles();
await checkFiles(engine, files);
console.log(`${files.length} ClamAV files verified / ClamAV dosyası doğrulandı`);

run([join(rootDir, "scripts", "prepare-agent-sidecar.mjs"), "release"]);
run([join(rootDir, "node_modules", "typescript", "bin", "tsc")]);
const pages = [await build({ root: rootDir })].flat().flatMap((result) => result.output);
const modules = pages.filter((chunk) => chunk.type === "chunk").flatMap((chunk) =>
  Object.entries(chunk.modules)
    .filter(([, module]) => module.renderedLength > 0)
    .map(([name]) => name),
);

rmSync(stage, { force: true, recursive: true });
for (const file of files) {
  const destination = join(stage, "clamav", file.path);
  mkdirSync(dirname(destination), { recursive: true });
  copyFileSync(join(engine, file.path), destination);
}
await checkFiles(join(stage, "clamav"), files);
const unclear = writeNotices({
  buildId: id, engine, files, modules, out: join(stage, "licenses"), target: host,
});

const resources = Object.fromEntries(
  readdirSync(stage, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name))
    .map((path) => [path, path.slice(stage.length + 1).replaceAll("\\", "/")]),
);
const generated = join(targetDir, "resources.conf.json");
// The page is built already, from the modules the notices name.
writeFileSync(generated, JSON.stringify({ build: { beforeBuildCommand: null }, bundle: { resources } }));

const bundles = join(targetDir, host, "release", "bundle", "nsis");
rmSync(bundles, { force: true, recursive: true });
run([
  join(rootDir, "node_modules", "@tauri-apps", "cli", "tauri.js"), "build",
  // Named, or the bundler looks for the files of the toolchain it was built with itself.
  "--target", host, "--features", "trial", "--bundles", "nsis", "--config", configPath, "--config", generated,
]);

const made = readdirSync(bundles).filter((name) => name.endsWith(".exe"));
if (made.length !== 1) fail("expected exactly one installer", "tam bir kurulum dosyası bekleniyordu");
rmSync(output, { force: true, recursive: true });
mkdirSync(output, { recursive: true });
const { version } = JSON.parse(readFileSync(join(rootDir, "package.json"), "utf8"));
const name = `Nazar-Deneme-Kurulum-${version}.exe`;
const installer = join(output, name);
renameSync(join(bundles, made[0]), installer);
const digest = await sha256(installer);
writeFileSync(join(output, `${name}.sha256`), `${digest}  ${name}\n`);
cpSync(join(stage, "licenses", "THIRD-PARTY-NOTICES.txt"), join(output, "THIRD-PARTY-NOTICES.txt"));

console.log(`
Installer / Kurulum: ${installer}
Build: ${id}
Size / Boyut: ${statSync(installer).size}
SHA-256: ${digest}
Without a licence text / Lisans metni olmayanlar:
${unclear.map((line) => `  - ${line}`).join("\n")}`);
