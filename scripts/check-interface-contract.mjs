import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const repositoryRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => readFileSync(join(repositoryRoot, path), "utf8");
const roadmap = read("src/productRoadmap.ts");
const app = read("src/App.tsx");
const css = read("src/App.css");
const i18n = read("src/i18n.ts");
const packageVersion = JSON.parse(read("package.json")).version;
const tauriVersion = JSON.parse(read("src-tauri/tauri.conf.json")).version;
const cargoVersion = read("Cargo.toml").match(/version\s*=\s*"([^"]+)"/)?.[1];

const expectedUserCapabilities = [
  "activity",
  "detection_depth",
  "firewall",
  "intelligence",
  "on_demand_scan",
  "quarantine",
  "realtime",
  "threat_database",
  "vpn",
];
const expectedProductAreas = ["activity", "intelligence", "network", "security"];

function assertContract(condition, english, turkish) {
  if (!condition) throw new Error(english + " / " + turkish);
}

assertContract(
  Boolean(cargoVersion) &&
    packageVersion === cargoVersion &&
    tauriVersion === cargoVersion,
  "Cargo, npm, and Tauri versions do not match.",
  "Cargo, npm ve Tauri sürümleri birbiriyle eşleşmiyor.",
);

const productAreaBlock = roadmap.match(
  /export const productAreas = \[([\s\S]*?)\] as const satisfies/,
);
assertContract(
  productAreaBlock,
  "The typed product-area catalog is missing.",
  "Tipli ürün alanı kataloğu eksik.",
);

const catalogCapabilities = Array.from(
  productAreaBlock[1].matchAll(/moduleIds:\s*\[([\s\S]*?)\]/g),
).flatMap((match) => Array.from(match[1].matchAll(/"([^"]+)"/g), (item) => item[1]));
const catalogProductAreas = Array.from(
  productAreaBlock[1].matchAll(/\bid:\s*"([^"]+)"/g),
  (match) => match[1],
);

assertContract(
  JSON.stringify(catalogProductAreas.slice().sort()) ===
    JSON.stringify(expectedProductAreas),
  "A product area disappeared, was duplicated, or was renamed without updating the contract.",
  "Bir ürün alanı kayboldu, yinelendi veya sözleşme güncellenmeden yeniden adlandırıldı.",
);

assertContract(
  JSON.stringify(catalogCapabilities.slice().sort()) ===
    JSON.stringify(expectedUserCapabilities),
  "A user-facing capability disappeared or was assigned more than once.",
  "Kullanıcıya dönük bir yetenek kayboldu veya birden fazla alana bağlandı.",
);
assertContract(
  roadmap.includes("productAreaCatalogIsComplete") &&
    roadmap.includes("productAreaIdCatalogIsComplete") &&
    roadmap.includes('ProductAreaDefinition<"security">') &&
    roadmap.includes('ProductAreaDefinition<"activity">'),
  "The TypeScript product-area completeness guards are missing.",
  "TypeScript ürün alanı tamlık korumaları eksik.",
);
assertContract(
  app.includes("productAreas.map") &&
    app.includes("selectedProductArea ?") &&
    app.includes('data-state={module.state}') &&
    app.includes("showAreaDatabaseFeedback"),
  "The interface no longer renders the complete typed catalog.",
  "Arayüz artık tipli kataloğun tamamını göstermiyor.",
);
assertContract(
  app.includes("snapshot.buildId") &&
    app.includes("snapshot.releaseChannel") &&
    app.includes("snapshot.buildProfile") &&
    app.includes('t("noActiveProtection")') &&
    app.includes('t("componentRunning")') &&
    i18n.includes('developmentPreview: "Geliştirme önizlemesi"') &&
    i18n.includes('noActiveProtection: "Etkin koruma yok"'),
  "Build identity or the no-active-protection disclosure disappeared.",
  "Build kimliği veya etkin koruma yok açıklaması kayboldu.",
);
assertContract(
  app.includes('selectedProductArea.id === "intelligence"') &&
    app.includes('t("roadmapModulePlanned")'),
  "The M7 intelligence boundary is no longer visibly marked as planned.",
  "M7 zekâ sınırı artık görünür biçimde planlandı olarak işaretlenmiyor.",
);
assertContract(
  /body\s*\{[^}]*overflow:\s*hidden/.test(css) &&
    css.includes("@media (max-height: 720px) and (min-width: 980px)") &&
    css.includes("(max-height: 579px)") &&
    !css.includes("(max-height: 679px)"),
  "The supported desktop shell can regress to document-level scrolling.",
  "Desteklenen masaüstü kabuğu belge düzeyinde kaydırmaya geri dönebilir.",
);
assertContract(
  css.includes(".page--area") &&
    css.includes(".area-module-grid") &&
    css.includes(".intelligence-boundary") &&
    css.includes(".preview-notice") &&
    css.includes(".build-metadata"),
  "Product-area layout styles are incomplete.",
  "Ürün alanı yerleşim stilleri eksik.",
);
assertContract(
  read("docs/interface-design.en.md").includes("AI-assisted") &&
    read("docs/interface-design.en.md").includes("build identifier") &&
    read("docs/interface-design.tr.md").includes("AI destekli") &&
    read("docs/interface-design.tr.md").includes("build kimliğini"),
  "The bilingual interface contract is incomplete.",
  "İki dilli arayüz sözleşmesi eksik.",
);

console.log(
  `Interface contract verified for v${packageVersion}: ` +
    `${expectedUserCapabilities.length} capabilities, ` +
    `${expectedProductAreas.length} areas, fixed desktop shell. ` +
    `/ v${packageVersion} arayüz sözleşmesi doğrulandı: ` +
    "9 yetenek, 4 alan, sabit masaüstü kabuğu.",
);
