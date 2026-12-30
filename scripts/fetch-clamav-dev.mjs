/**
 * Development only: downloads the pinned official ClamAV package, checks it, and unpacks the
 * program files Nazar trusts. It downloads no signatures and runs only when a person starts it.
 *
 * Yalnız geliştirme: sabitlenmiş resmî ClamAV paketini indirir, denetler ve Nazar'ın güvendiği
 * program dosyalarını açar. İmza indirmez; yalnız bir kişi başlattığında çalışır.
 *
 *   npm run fetch:clamav                            download, check, unpack
 *   npm run fetch:clamav -- --archive <zip>         use a package that is already here
 *   npm run fetch:clamav -- --archive <zip> --check check the digest only, write nothing
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  createReadStream,
  createWriteStream,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const VERSION = "1.5.5";
const PACKAGE = `clamav-${VERSION}.win.x64`;
const PACKAGE_URL =
  `https://github.com/Cisco-Talos/clamav/releases/download/clamav-${VERSION}/${PACKAGE}.zip`;
const PACKAGE_SHA256 = "90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4";
const PACKAGE_BYTES = 225_800_047;

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outputRoot = join(rootDir, ".nazar-dev");
const engineDir = join(outputRoot, `clamav-${VERSION}`);

function fail(english, turkish) {
  throw new Error(`${english} / ${turkish}`);
}

async function sha256(path) {
  const hash = createHash("sha256");
  await pipeline(createReadStream(path), hash);
  return hash.digest("hex");
}

/**
 * The list the Agent checks the engine against, read from its only source. The updater program
 * stands apart from the other files there. Whether the scanner can do without a file does not
 * matter here: the package is pinned, so each of them must be in it.
 *
 * Agent'ın motoru denetlediği liste, tek kaynağından okunur. Güncelleyici programı orada öteki
 * dosyalardan ayrı durur. Tarayıcının bir dosya olmadan çalışabilmesi burada önemli değildir:
 * paket sabittir, dolayısıyla hepsi içinde olmalıdır.
 */
function pinnedFiles() {
  const source = readFileSync(
    join(rootDir, "crates", "nazar-engine", "src", "clamav", "manifest.rs"),
    "utf8",
  );
  const files = Array.from(
    source.matchAll(/\(\s*"([^"]+)",\s*"([0-9a-f]{64})",\s*(?:(?:true|false),\s*)?\)/g),
    ([, path, digest]) => ({ path, digest }),
  );
  // Every digest of the source must have been read, or the pattern has missed a file.
  // Kaynaktaki her özet okunmuş olmalıdır; yoksa kalıp bir dosyayı kaçırmıştır.
  const digests = source.match(/"[0-9a-f]{64}"/g) ?? [];
  if (
    !source.includes(`version: "${VERSION}"`) ||
    files.length !== digests.length ||
    !["clamscan.exe", "freshclam.exe"].every((name) => files.some((f) => f.path === name))
  ) {
    fail(
      "the pinned engine manifest does not match this script",
      "sabitlenmiş motor listesi bu betikle uyuşmuyor",
    );
  }
  // The UnRAR parts have a restricted licence and are never unpacked.
  // UnRAR parçalarının lisansı kısıtlıdır; hiç açılmaz.
  return files.filter((file) => !file.path.startsWith("libclamunrar"));
}

async function download(destination) {
  console.log(`Downloading / İndiriliyor: ${PACKAGE_URL}`);
  const response = await fetch(PACKAGE_URL);
  if (!response.ok || !response.body) {
    fail(`the download failed (HTTP ${response.status})`, "indirme başarısız oldu");
  }
  let received = 0;
  await pipeline(
    Readable.fromWeb(response.body),
    async function* limited(chunks) {
      for await (const chunk of chunks) {
        received += chunk.length;
        if (received > PACKAGE_BYTES) {
          fail("the package is larger than expected", "paket beklenenden büyük");
        }
        yield chunk;
      }
    },
    createWriteStream(destination),
  );
}

async function checkPackage(path) {
  const digest = await sha256(path);
  if (digest !== PACKAGE_SHA256) {
    fail(
      `the package digest is ${digest}, expected ${PACKAGE_SHA256}; nothing was unpacked`,
      "paket özeti beklenen değer değil; hiçbir şey açılmadı",
    );
  }
  console.log(`Package digest verified / Paket özeti doğrulandı: ${digest}`);
}

async function unpack(archive, workDir) {
  const files = pinnedFiles();
  const unpacked = join(workDir, "unpacked");
  mkdirSync(unpacked);
  // The tar of Windows itself opens zip files; another tar on the PATH may not.
  // Windows'un kendi tar programı zip açar; PATH'teki başka bir tar açmayabilir.
  const tar = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe");
  const result = spawnSync(
    tar,
    ["-xf", archive, "-C", unpacked, ...files.map((file) => `${PACKAGE}/${file.path}`)],
    { stdio: "inherit", windowsHide: true },
  );
  if (result.error) throw result.error;
  if (result.status !== 0) fail("the package could not be unpacked", "paket açılamadı");

  const source = join(unpacked, PACKAGE);
  for (const file of files) {
    const path = join(source, file.path);
    if (!existsSync(path)) {
      fail(`${file.path} is missing`, "dosya eksik");
    } else if ((await sha256(path)) !== file.digest) {
      fail(`${file.path} differs from the pinned file`, "dosya sabitlenmiş dosyadan farklı");
    }
  }
  rmSync(engineDir, { force: true, recursive: true });
  renameSync(source, engineDir);
  console.log(
    `${files.length} program files verified / program dosyası doğrulandı: ${engineDir}`,
  );
}

const { values: options } = parseArgs({
  options: { archive: { type: "string" }, check: { type: "boolean", default: false } },
});
if (process.env.CI) {
  fail("this script never runs in continuous integration", "bu betik sürekli entegrasyonda çalışmaz");
}
if (options.check && !options.archive) {
  fail("--check needs --archive <zip>", "--check için --archive <zip> gerekir");
}
if (options.archive && options.check) {
  await checkPackage(resolve(options.archive));
} else {
  if (process.platform !== "win32" || process.arch !== "x64") {
    fail("only the Windows x64 engine is pinned", "yalnız Windows x64 motoru sabitlenmiş");
  }
  mkdirSync(outputRoot, { recursive: true });
  const workDir = mkdtempSync(join(outputRoot, "work-"));
  try {
    const archive = options.archive ? resolve(options.archive) : join(workDir, `${PACKAGE}.zip`);
    if (!options.archive) await download(archive);
    await checkPackage(archive);
    await unpack(archive, workDir);
  } finally {
    rmSync(workDir, { force: true, recursive: true });
  }
  console.log(`
Set these before starting Nazar / Nazar'ı başlatmadan önce ayarlayın:
  NAZAR_CLAMAV_ENGINE_DIR=${engineDir}
  NAZAR_CLAMAV_TEMP_DIR=${join(homedir(), "nazar-dev-temp")}

This script downloads no signatures; Nazar keeps its own and updates them once you agree. To use
a folder of your own instead, which turns updates off, also set NAZAR_CLAMAV_DB_DIR.
The temporary folder must exist below your user profile.

Bu betik imza indirmez; Nazar kendi imzalarını tutar ve siz onaylayınca günceller. Bunun yerine
kendi klasörünüzü kullanmak için NAZAR_CLAMAV_DB_DIR ayarını da verin; bu, güncellemeyi kapatır.
Geçici klasör, kullanıcı profilinizin altında var olmalıdır.`);
}
