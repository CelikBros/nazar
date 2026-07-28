import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

const LEGACY_BRAND = ["erge", "nekon"].join("");
const legacy = (suffix = "") => LEGACY_BRAND + suffix;
const legacyTitle = LEGACY_BRAND[0].toUpperCase() + LEGACY_BRAND.slice(1);
const immutablePostgresMigration =
  "tools/nazar-db-builder/postgres/migrations/0001_acquisition_ledger.sql";
const frozenPostgresNamespaceFiles = [
  immutablePostgresMigration,
  "tools/nazar-db-builder/postgres/README.en.md",
  "tools/nazar-db-builder/postgres/README.tr.md",
  "tools/nazar-db-builder/postgres/tests/0001_acquisition_ledger_test.sql",
];
const appSource = readFileSync("src/App.tsx", "utf8");
const appStyles = readFileSync("src/App.css", "utf8");
const brandMark = readFileSync("assets/brand/nazar-mark.svg", "utf8");
const htmlSource = readFileSync("index.html", "utf8");
const packageJson = JSON.parse(readFileSync("package.json", "utf8"));

assert(
  appSource.includes('import nazarMarkUrl from "../assets/brand/nazar-mark.svg";'),
  "The React interface must consume the canonical Nazar SVG.",
);
assert(
  appSource.includes("src={nazarMarkUrl}"),
  "BrandMark must render the canonical Nazar SVG.",
);
const brandMarkComponent = appSource.slice(
  appSource.indexOf("function BrandMark"),
  appSource.indexOf("function App"),
);
assert(
  !brandMarkComponent.includes('name="shield"'),
  "The Nazar identity must not reuse the generic security shield icon.",
);
assert(
  appStyles.includes(".brand-mark__symbol"),
  "The canonical Nazar SVG must have an explicit interface style.",
);
assert(
  brandMark.includes('id="nazar-bead"') &&
    brandMark.includes('id="nazar-cobalt"') &&
    brandMark.includes('r="180"') &&
    brandMark.includes('r="112"') &&
    brandMark.includes('r="72"') &&
    brandMark.includes('r="34"') &&
    !brandMark.includes('id="nazar-eye"') &&
    !brandMark.includes('id="shield"'),
  "The canonical mark must retain the concentric Nazar bead identity and must not regress to an almond eye or shield.",
);
assert(
  htmlSource.includes('href="./assets/brand/nazar-mark.svg"'),
  "The application favicon must use the canonical Nazar SVG.",
);
assert.equal(
  packageJson.scripts["brand:icons"],
  "tauri icon assets/brand/nazar-mark.svg --output src-tauri/icons",
  "Desktop icons must be reproducible from the canonical Nazar SVG.",
);

const trackedPaths = execFileSync("git", ["ls-files", "-z"], {
  encoding: "utf8",
})
  .split("\0")
  .filter(Boolean);

const legacyPaths = trackedPaths.filter((path) =>
  path.toLowerCase().includes(LEGACY_BRAND),
);
assert.deepEqual(
  legacyPaths,
  [],
  "Tracked file and directory names must use Nazar: " + legacyPaths.join(", "),
);

const grep = spawnSync(
  "git",
  [
    "grep",
    "-n",
    "-i",
    LEGACY_BRAND,
    "--",
    ".",
    ...frozenPostgresNamespaceFiles.map((path) => `:(exclude)${path}`),
  ],
  { encoding: "utf8" },
);
assert(
  grep.status === 0 || grep.status === 1,
  "Could not inspect legacy brand references: " + (grep.stderr || "unknown git error"),
);

const allowedFragments = new Map([
  ["crates/nazar-threat-db/src/lib.rs", [legacy("-threat-database-v1")]],
  [
    "docs/acquisition-trust.en.md",
    [
      legacy("-collector-key-registry-v1"),
      legacy("-acquisition-envelope-v1"),
      legacy("-source-registry-v1"),
    ],
  ],
  [
    "docs/acquisition-trust.tr.md",
    [
      legacy("-collector-key-registry-v1"),
      legacy("-acquisition-envelope-v1"),
      legacy("-source-registry-v1"),
    ],
  ],
  [
    "docs/threat-database-format.en.md",
    [legacy("-threat-database-v1"), legacy("-database-build-v1")],
  ],
  [
    "docs/threat-database-format.tr.md",
    [legacy("-threat-database-v1"), legacy("-database-build-v1")],
  ],
  ["src/i18n.ts", [legacy(".language")]],
  [
    "src-tauri/build.rs",
    [
      legacy("_BUILD_ID").toUpperCase(),
      legacy("_RELEASE_CHANNEL").toUpperCase(),
      legacy("_DATABASE_PUBLIC_KEY_HEX").toUpperCase(),
    ],
  ],
  [
    "tools/nazar-db-builder/examples/acquisition/artifact.synthetic.txt",
    [`${legacyTitle} harmless acquisition fixture.`],
  ],
  [
    "tools/nazar-db-builder/src/acquisition.rs",
    [
      legacy("-collector-key-registry-v1"),
      legacy("-acquisition-envelope-v1"),
      legacy("-source-registry-v1"),
    ],
  ],
  ["tools/nazar-db-builder/src/compiler.rs", [legacy("-database-build-v1")]],
]);

const unexpected = [];
const observed = new Map();
for (const line of grep.stdout.split(/\r?\n/).filter(Boolean)) {
  const match = /^(.*?):(\d+):(.*)$/.exec(line);
  if (!match) {
    unexpected.push(line);
    continue;
  }
  const [, path, , text] = match;
  const fragments = allowedFragments.get(path) ?? [];
  const fragment = fragments.find((candidate) => text.includes(candidate));
  if (!fragment) {
    unexpected.push(line);
    continue;
  }
  observed.set(`${path}\0${fragment}`, (observed.get(`${path}\0${fragment}`) ?? 0) + 1);
}

assert.deepEqual(
  unexpected,
  [],
  "Unexpected legacy brand references:\n" + unexpected.join("\n"),
);

const expectedMigrationBlob = "cae28d6bfdbfa4473a93f051b47d220607f63f5d";
const actualMigrationBlob = execFileSync(
  "git",
  ["hash-object", "--path", immutablePostgresMigration, immutablePostgresMigration],
  { encoding: "utf8" },
).trim();
assert.equal(
  actualMigrationBlob,
  expectedMigrationBlob,
  "PostgreSQL migration 0001 is immutable; add a forward migration instead of rewriting it.",
);

for (const path of frozenPostgresNamespaceFiles.slice(1)) {
  const contentWithoutNamespace = readFileSync(path, "utf8").replaceAll(
    legacy("_acquisition"),
    "",
  );
  assert(
    !contentWithoutNamespace.toLowerCase().includes(LEGACY_BRAND),
    `Only the frozen PostgreSQL v1 namespace may retain the legacy identity in ${path}.`,
  );
}

for (const [path, fragments] of allowedFragments) {
  for (const fragment of fragments) {
    assert.equal(
      observed.get(`${path}\0${fragment}`),
      1,
      `Expected exactly one documented legacy identity ${fragment} in ${path}.`,
    );
  }
}

console.log(
  "Nazar brand contract verified; only documented legacy compatibility identities remain.",
);
