/**
 * Writes the notices for everything the trial installer carries. What is linked or bundled is
 * asked of cargo and of the bundler, and every text is read where the build read the code. A part
 * without a licence text stops the build unless it is named below; then the notices say so.
 *
 * Deneme kurulumunun taşıdığı her şeyin bildirimlerini yazar. Neyin bağlandığı cargo'dan ve
 * paketleyiciden öğrenilir; her metin, derlemenin kodu okuduğu yerden okunur. Lisans metni
 * bulunmayan bir parça, aşağıda adı yoksa derlemeyi durdurur; adı varsa bildirimde bu yazar.
 *
 * The way of asking the build instead of keeping a list follows the notices of celikdbmanager
 * (shared catalogue, entry S).
 */
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  PACKAGE,
  PACKAGE_SHA256,
  PACKAGE_URL,
  SOURCE_URL,
  VERSION as CLAMAV_VERSION,
  fail,
} from "./clamav-files.mjs";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const localTexts = join(rootDir, "src-tauri", "trial", "licenses");
const SOURCE_OF_NAZAR = "https://github.com/celikbros/nazar";
const LICENCE_FILE = /^(licen[cs]e|copying|unlicense|notice|copyright)/i;

/** Rust crates whose package holds no licence text, and what is known instead. */
const CRATES_WITHOUT_TEXT = {
  "alloc-stdlib": "Same authors and repository as alloc-no-stdlib, whose text is given there.",
  "unic-char-property": "Apache-2.0 is chosen; its text is given with openssl below.",
  "unic-char-range": "Apache-2.0 is chosen; its text is given with openssl below.",
  "unic-common": "Apache-2.0 is chosen; its text is given with openssl below.",
  "unic-ucd-ident": "Apache-2.0 is chosen; its text is given with openssl below.",
  "unic-ucd-version": "Apache-2.0 is chosen; its text is given with openssl below.",
  "webview2-com": "The package holds no text; it is taken from its repository.",
  "webview2-com-sys": "The package holds no text; it is taken from its repository.",
};
/** Texts for those of them that the notices do not have elsewhere, fetched on 31 December 2026. */
const CRATE_TEXTS = { "webview2-com": "webview2-rs.txt", "webview2-com-sys": "webview2-rs.txt" };

/** What the pinned official package brings beside ClamAV itself; versions as its files say. */
const CLAMAV_LIBRARIES = [
  ["OpenSSL 3.5.9", ["libcrypto-3-x64.dll", "libssl-3-x64.dll"], "Apache-2.0", "local:Apache-2.0.txt"],
  ["curl 8.23.0", ["libcurl.dll"], "curl", "COPYING.curl"],
  ["nghttp2 1.71.0", ["nghttp2.dll"], "MIT", "local:nghttp2.txt"],
  ["PCRE2 10.49", ["pcre2-8.dll"], "BSD-3-Clause", "COPYING.pcre"],
  ["bzip2 1.0.8", ["libbz2.dll"], "bzip2-1.0.6", "COPYING.bzip2"],
  ["libmspack (libclammspack)", ["libclammspack.dll"], "LGPL-2.1", "COPYING.LGPL"],
  ["zlib 1.3.2 (inside other files)", [], "Zlib", "COPYING.zlib"],
  ["pthreads4w 3.0.2", ["pthreadVC3.dll"], "Apache-2.0", "local:Apache-2.0.txt"],
  ["PDCurses 3.9", ["pdcurses.dll"], "public domain", "local:pdcurses.txt"],
  ["json-c 0.19", ["json-c.dll"], "MIT", "local:json-c.txt"],
  ["libxml2 2.15.4", ["libxml2.dll"], "MIT", "local:libxml2.txt"],
  [
    "Microsoft Visual C++ runtime 14.40.33810",
    [
      "concrt140.dll", "msvcp140.dll", "msvcp140_1.dll", "msvcp140_2.dll",
      "msvcp140_atomic_wait.dll", "msvcp140_codecvt_ids.dll", "vcruntime140.dll",
      "vcruntime140_1.dll",
    ],
    "Microsoft's terms for redistributable files: https://visualstudio.microsoft.com/license-terms/",
    null,
  ],
];
/** Named in the package but not carried here. */
const NOT_CARRIED = new Set(["COPYING.unrar"]);

function run(command, args) {
  const result = spawnSync(command, args, {
    cwd: rootDir,
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
    windowsHide: true,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) fail(`${command} ${args[0]} failed: ${result.stderr}`, "komut başarısız");
  return result.stdout;
}

const readText = (path) =>
  readFileSync(path, "utf8").replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").replace(/[ \t\f]+$/gm, "").trim();

const localText = (name) => ({ name, text: readText(join(localTexts, name)) });

function licenceFiles(folder) {
  return readdirSync(folder, { withFileTypes: true })
    .filter((entry) => LICENCE_FILE.test(entry.name))
    .flatMap((entry) =>
      entry.isDirectory()
        ? readdirSync(join(folder, entry.name), { withFileTypes: true })
            .filter((inner) => inner.isFile())
            .map((inner) => join(entry.name, inner.name))
        : [entry.name],
    )
    .sort()
    .map((name) => ({ name: name.replaceAll("\\", "/"), text: readText(join(folder, name)) }))
    .filter(({ text }) => text !== "");
}

/** Every crate linked into the two programs; macros and build scripts only run while building. */
function rustCrates(target) {
  const metadata = JSON.parse(
    run("cargo", ["metadata", "--format-version", "1", "--locked", "--offline"]),
  );
  const packages = new Map(metadata.packages.map((item) => [`${item.name} ${item.version}`, item]));
  const linked = new Set(
    run("cargo", [
      "tree", "--locked", "--offline", "-p", "nazar", "-p", "nazar-agent",
      "--features", "nazar/trial", "--target", target, "-e", "normal,no-proc-macro",
      "--prefix", "none", "--format", "{p}",
    ])
      .split("\n")
      .map((line) => line.match(/^(\S+) v(\S+)/))
      .filter(Boolean)
      .map(([, name, version]) => `${name} ${version}`),
  );
  return [...linked].sort().flatMap((id) => {
    const item = packages.get(id);
    if (!item) fail(`cargo names no package for ${id}`, "paket bulunamadı");
    // Our own crates: one line for the whole of Nazar stands at the top.
    if (item.source === null) return [];
    let texts = licenceFiles(dirname(item.manifest_path));
    if ((texts.length === 0) !== item.name in CRATES_WITHOUT_TEXT) {
      fail(`the licence text of ${id} is missing or has appeared`, "lisans metni eksik ya da eklenmiş");
    }
    if (item.name in CRATE_TEXTS) texts = [localText(CRATE_TEXTS[item.name])];
    return [{
      name: id,
      licence: item.license ?? fail(`${id} declares no licence`, "lisans bildirilmemiş"),
      source: `https://crates.io/crates/${item.name}/${item.version}`,
      note: CRATES_WITHOUT_TEXT[item.name],
      texts,
    }];
  });
}

/** `modules` are the ids the bundler has put into the page. */
function npmPackages(modules) {
  const names = new Set();
  for (const id of modules) {
    const path = id.replaceAll("\\", "/");
    const installed = path.match(/.*\/node_modules\/((?:@[^/]+\/)?[^/]+)\//)?.[1];
    if (installed) names.add(installed);
    // The bundler's own helpers are code in the page as well.
    else if (id.startsWith("\0")) names.add("vite");
    else if (!path.startsWith(`${rootDir.replaceAll("\\", "/")}/`)) {
      fail(`a module of unknown origin is in the page: ${id}`, "kaynağı bilinmeyen modül");
    }
  }
  return [...names].sort().map((name) => {
    const folder = join(rootDir, "node_modules", name);
    const manifest = JSON.parse(readFileSync(join(folder, "package.json"), "utf8"));
    let texts = licenceFiles(folder);
    if (texts.length === 0) fail(`${name} has no licence text`, "lisans metni yok");
    if (name === "vite") {
      // Its file also lists what only the build tool itself contains. The page has its core and
      // the helper of one plugin, which has a section of its own.
      const parts = texts[0].text.split(/^# Licenses of bundled dependencies$/m);
      const plugin = parts[1]?.split(/^## /m).find((part) => part.includes("@rollup/plugin-commonjs"));
      if (!plugin) fail("the licence file of vite has changed", "vite lisans dosyası değişmiş");
      texts = [{ name: "LICENSE.md", text: `${parts[0].trim()}\n\n${plugin.replace(/\n-{3,}\s*$/, "").trim()}` }];
    }
    return {
      name: `${name} ${manifest.version}`,
      licence: manifest.license,
      source: `https://www.npmjs.com/package/${name}/v/${manifest.version}`,
      texts,
    };
  });
}

function toolchainParts() {
  const documents = join(run("rustc", ["--print", "sysroot"]).trim(), "share", "doc");
  const version = run("rustc", ["--version"]).trim();
  const standardLibrary = join(documents, "rust", "COPYRIGHT-library.html");
  if (!existsSync(standardLibrary)) fail("the toolchain has no notices for its library", "araç zincirinin bildirimi yok");
  const parts = [{
    name: `Rust standard library (${version})`,
    licence: "MIT OR Apache-2.0, with parts under other licences",
    source: "https://github.com/rust-lang/rust",
    note: "All texts are in the file rust-standard-library.html beside this one.",
    texts: [],
  }];
  if (existsSync(join(documents, "COPYING.RUNTIME"))) {
    parts.push({
      name: "GCC runtime (libgcc)",
      licence: "GPL-3.0-or-later WITH GCC-exception-3.1",
      source: "https://gcc.gnu.org",
      note: "The exception allows its use in programs under any licence.",
      texts: [{ name: "COPYING.RUNTIME", text: readText(join(documents, "COPYING.RUNTIME")) }],
    });
    parts.push({
      name: "MinGW-w64 runtime",
      licence: "ZPL-2.1 and public domain, as the project says",
      source: "https://www.mingw-w64.org",
      texts: [localText("mingw-w64-runtime.txt")],
    });
  }
  return { parts, standardLibrary };
}

/**
 * Fills `out` with the notices and the licence files; `engine` is the unpacked official package.
 * Returns what could not be cleared up.
 */
export function writeNotices({ buildId, engine, files, modules, out, target }) {
  const copying = readdirSync(join(engine, "COPYING")).filter((name) => !NOT_CARRIED.has(name));
  const known = new Set(CLAMAV_LIBRARIES.flatMap(([, names]) => names));
  const own = ["clamscan.exe", "freshclam.exe", "libclamav.dll", "libfreshclam.dll", "certs/clamav.crt"];
  const unnamed = files.map(({ path }) => path).filter((path) => !known.has(path) && !own.includes(path));
  if (unnamed.length > 0) fail(`no licence is named for ${unnamed.join(", ")}`, "lisansı yazılmamış dosya");

  mkdirSync(join(out, "clamav"), { recursive: true });
  copyFileSync(join(rootDir, "LICENSE"), join(out, "Nazar-MPL-2.0.txt"));
  copyFileSync(join(engine, "COPYING.txt"), join(out, "clamav", "COPYING.txt"));
  for (const name of copying) {
    copyFileSync(join(engine, "COPYING", name), join(out, "clamav", `${name}.txt`));
  }
  const { parts, standardLibrary } = toolchainParts();
  copyFileSync(standardLibrary, join(out, "rust-standard-library.html"));

  const clamavTexts = CLAMAV_LIBRARIES.map(([name, names, licence, text]) => ({
    name,
    licence,
    source: names.length > 0 ? `files / dosyalar: ${names.join(", ")}` : "",
    note: text === null ? "The package gives no licence text for it." : undefined,
    texts: text === null
      ? []
      : text.startsWith("local:")
        ? [localText(text.slice(6))]
        : [{ name: text, text: readText(join(engine, "COPYING", text)) }],
  }));
  const usedCopying = new Set(CLAMAV_LIBRARIES.map(([, , , text]) => text));
  const insideClamav = copying
    .filter((name) => !usedCopying.has(name))
    .map((name) => ({ name, text: readText(join(engine, "COPYING", name)) }));

  const sections = [
    ["CLAMAV", [
      {
        name: `ClamAV ${CLAMAV_VERSION}`,
        licence: "GPL-2.0-only",
        source: "files / dosyalar: clamscan.exe, freshclam.exe, libclamav.dll, libfreshclam.dll, certs/clamav.crt",
        note: "Its libraries hold parts written in Rust, too; the package has no list of them. Its source names them.",
        texts: [
          { name: "COPYING.txt", text: readText(join(engine, "COPYING.txt")) },
          ...insideClamav,
        ],
      },
      ...clamavTexts,
    ]],
    ["NAZAR: RUST", [...rustCrates(target), ...parts]],
    ["NAZAR: WINDOW", [
      ...npmPackages(modules),
      {
        name: "Microsoft Edge WebView2 Loader (WebView2Loader.dll)",
        licence: "BSD-3-Clause, as the WebView2 SDK says",
        source: "https://www.nuget.org/packages/Microsoft.Web.WebView2",
        texts: [localText("webview2-sdk.txt")],
      },
    ]],
    ["INSTALLER", [
      {
        name: "NSIS (the installer itself and uninstall.exe)",
        licence: "Zlib, bzip2-1.0.6 and CPL-1.0",
        source: "https://nsis.sourceforge.io/License",
        texts: [localText("nsis.txt")],
      },
    ]],
  ];

  // The same text is printed once; every other part points to it.
  const texts = new Map();
  const list = [];
  for (const [title, items] of sections) {
    list.push("", "=".repeat(78), title, "=".repeat(78));
    for (const item of items) {
      const numbers = item.texts.map(({ name, text }) => {
        const key = text.replace(/\s+/g, " ");
        if (!texts.has(key)) texts.set(key, { number: texts.size + 1, name, text });
        return texts.get(key).number;
      });
      list.push("", item.name, `  Licence: ${item.licence}`);
      if (item.source) list.push(`  ${item.source}`);
      if (item.note) list.push(`  Note: ${item.note}`);
      if (numbers.length > 0) list.push(`  Text: ${numbers.map((number) => `[${number}]`).join(" ")}`);
    }
  }

  const head = `NAZAR - LICENCES AND THIRD-PARTY NOTICES / LİSANSLAR VE ÜÇÜNCÜ TARAF BİLDİRİMLERİ

Trial version / Deneme sürümü, build ${buildId}

Nazar is licensed under the Mozilla Public License 2.0 (Nazar-MPL-2.0.txt). Its source:
Nazar, Mozilla Public License 2.0 ile lisanslıdır. Kaynağı:
  ${SOURCE_OF_NAZAR}

ClamAV ${CLAMAV_VERSION} is a separate program under the GNU General Public License, version 2. Nazar only
starts it. Its files are those of the official package, unchanged; the parts for RAR archives were
left out. ClamAV is a trademark of Cisco Systems, Inc., which has nothing to do with Nazar.
ClamAV ${CLAMAV_VERSION}, GNU Genel Kamu Lisansı sürüm 2 altında ayrı bir programdır. Nazar onu yalnız başlatır.
Dosyaları resmî paketin değiştirilmemiş dosyalarıdır; RAR arşivi parçaları alınmamıştır.
  Official package / resmî paket: ${PACKAGE_URL}
  SHA-256 (${PACKAGE}.zip): ${PACKAGE_SHA256}
  Matching source / karşılık gelen kaynak kod: ${SOURCE_URL}

Below, each part is listed with its licence; the numbers point to the texts at the end.
Aşağıda her parça lisansıyla yazar; numaralar sondaki metinleri gösterir.`;

  const body = [...texts.values()].flatMap(({ number, name, text }) => [
    "", "-".repeat(78), `[${number}] ${name}`, "-".repeat(78), "", text,
  ]);
  const notices = [head, ...list, "", "=".repeat(78), "TEXTS / METİNLER", "=".repeat(78), ...body, ""].join("\n");
  for (const secret of [rootDir, process.env.USERPROFILE].filter(Boolean)) {
    if (notices.toLowerCase().includes(secret.toLowerCase())) {
      fail("the notices name a folder of the building computer", "bildirimlerde derleme bilgisayarının klasörü geçiyor");
    }
  }
  writeFileSync(join(out, "THIRD-PARTY-NOTICES.txt"), notices);
  return sections.flatMap(([, items]) =>
    items.filter((item) => item.texts.length === 0).map((item) => `${item.name}: ${item.note}`),
  );
}
