/**
 * The ClamAV program files that Nazar trusts, read from their only source: the list the Agent
 * checks the engine against.
 *
 * Nazar'ın güvendiği ClamAV program dosyaları; tek kaynağından, Agent'ın motoru denetlediği
 * listeden okunur.
 */
import { createHash } from "node:crypto";
import { createReadStream, existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";

export const VERSION = "1.5.5";
export const PACKAGE = `clamav-${VERSION}.win.x64`;
const RELEASE_URL = `https://github.com/Cisco-Talos/clamav/releases/download/clamav-${VERSION}`;
export const PACKAGE_URL = `${RELEASE_URL}/${PACKAGE}.zip`;
export const PACKAGE_SHA256 = "90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4";
export const SOURCE_URL = `${RELEASE_URL}/clamav-${VERSION}.tar.gz`;

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export function fail(english, turkish) {
  throw new Error(`${english} / ${turkish}`);
}

export async function sha256(path) {
  const hash = createHash("sha256");
  await pipeline(createReadStream(path), hash);
  return hash.digest("hex");
}

/**
 * The updater program stands apart from the other files in that list. Whether the scanner can do
 * without a file does not matter here: the package is pinned, so each of them must be in it.
 *
 * Güncelleyici programı o listede öteki dosyalardan ayrı durur. Tarayıcının bir dosya olmadan
 * çalışabilmesi burada önemli değildir: paket sabittir, dolayısıyla hepsi içinde olmalıdır.
 */
export function pinnedFiles() {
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
  // The UnRAR parts have a restricted licence and are never taken.
  // UnRAR parçalarının lisansı kısıtlıdır; hiç alınmaz.
  return files.filter((file) => !file.path.startsWith("libclamunrar"));
}

/** Refuses a folder in which one of the files is missing or different. */
export async function checkFiles(folder, files) {
  for (const file of files) {
    const path = join(folder, file.path);
    if (!existsSync(path)) {
      fail(`${file.path} is missing`, "dosya eksik");
    } else if ((await sha256(path)) !== file.digest) {
      fail(`${file.path} differs from the pinned file`, "dosya sabitlenmiş dosyadan farklı");
    }
  }
}
