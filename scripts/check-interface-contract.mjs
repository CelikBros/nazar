import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const repositoryRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => readFileSync(join(repositoryRoot, path), "utf8");
const roadmap = read("src/productRoadmap.ts");
// The result view is shared by the scan page and the history page; both files are the interface.
const app = read("src/App.tsx") + "\n" + read("src/ScanResultView.tsx");
const resultText = read("src/resultText.js");
const css = read("src/App.css");
const i18n = read("src/i18n.ts");
const packageManifest = JSON.parse(read("package.json"));
const packageVersion = packageManifest.version;
const packageLock = JSON.parse(read("package-lock.json"));
const tauriConfigText = read("src-tauri/tauri.conf.json");
const tauriVersion = JSON.parse(tauriConfigText).version;
const cargoVersion = read("Cargo.toml").match(/version\s*=\s*"([^"]+)"/)?.[1];
const databaseBuilderManifest = read("tools/nazar-db-builder/Cargo.toml");
const tauriLibrary = read("src-tauri/src/lib.rs");
const databaseRuntime = read("src-tauri/src/database_runtime.rs");
const agentRuntime = read("src-tauri/src/agent_runtime.rs");
const agentLibrary = read("crates/nazar-agent/src/lib.rs");
const ipcClientLibrary = read("crates/nazar-ipc-client/src/lib.rs");
const protocolLibrary = read("crates/nazar-protocol/src/lib.rs");
const tauriBuildScript = read("src-tauri/build.rs");
const tauriManifest = read("src-tauri/Cargo.toml");
const defaultCapability = read("src-tauri/capabilities/default.json");
const packagedDesktopSmoke = read("scripts/smoke-packaged-desktop.mjs");
const desktopSmokeTarget = read("scripts/desktop-smoke-target.mjs");
const ciWorkflow = read(".github/workflows/ci.yml");
const completedScanReport =
  app.match(/function CompletedScanReport\([\s\S]*?\n}\n\nfunction createResultPagination/)?.[0] ?? "";
const resultPager =
  app.match(/function ResultPager\([\s\S]*?\n}\n\nexport function SignatureSourceList/)?.[0] ?? "";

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
    tauriVersion === cargoVersion &&
    packageLock.version === cargoVersion &&
    packageLock.packages?.[""]?.version === cargoVersion &&
    databaseBuilderManifest.includes("version.workspace = true"),
  "Cargo, npm, npm lock, Tauri, and database-builder versions do not match.",
  "Cargo, npm, npm kilidi, Tauri ve veritabanı builder sürümleri birbiriyle eşleşmiyor.",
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
  app.includes('"start_development_fixture_scan"') &&
    app.includes('t("runHarmlessTestScan")') &&
    app.includes('t("developmentTestBoundary")') &&
    css.includes(".development-test-card") &&
    i18n.includes('runHarmlessTestScan: "Zararsız test taramasını çalıştır"') &&
    i18n.includes('runHarmlessTestScan: "Run harmless test scan"'),
  "The guided harmless scan flow or its safety disclosure disappeared.",
  "Yönlendirmeli zararsız tarama akışı veya güvenlik açıklaması kayboldu.",
);
assertContract(
  packageManifest.scripts?.["desktop:smoke"] ===
    "node scripts/desktop-smoke-target.mjs test" &&
    packageManifest.scripts?.["desktop:smoke:build"] ===
      "node scripts/desktop-smoke-target.mjs build" &&
    packageManifest.scripts?.["desktop:verify"] ===
      "npm run desktop:smoke:build && npm run desktop:smoke" &&
    desktopSmokeTarget.includes("CARGO_TARGET_DIR") &&
    desktopSmokeTarget.includes('join(rootDir, "target", "desktop-smoke")') &&
    desktopSmokeTarget.includes('"--features"') &&
    desktopSmokeTarget.includes('"desktop-smoke"') &&
    app.includes('data-testid="home-primary-action"') &&
    app.includes('data-testid="development-demo-scan"') &&
    app.includes('data-testid="development-result-boundary"') &&
    app.includes('data-testid="scan-result-provenance"') &&
    app.includes('data-testid="scan-result-database-version"') &&
    app.includes('data-testid="scan-result-release-sequence"') &&
    app.includes('data-testid="scan-result-signature-count"') &&
    app.includes('data-testid="scan-result-package-sha256"') &&
    packagedDesktopSmoke.includes("NAZAR_SMOKE_DATA_ROOT") &&
    packagedDesktopSmoke.includes("NAZAR_SMOKE_WEBVIEW2_DATA_ROOT") &&
    packagedDesktopSmoke.includes("NAZAR_SMOKE_WEBVIEW2_PORT") &&
    packagedDesktopSmoke.includes('delete environment[override]') &&
    packagedDesktopSmoke.includes('"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"') &&
    packagedDesktopSmoke.includes('"WEBVIEW2_USER_DATA_FOLDER"') &&
    tauriManifest.includes("desktop-smoke = []") &&
    tauriLibrary.includes('feature = "desktop-smoke"') &&
    tauriLibrary.includes("configure_desktop_smoke_context(&mut context)") &&
    tauriLibrary.includes("main_window.additional_browser_args") &&
    tauriLibrary.includes("main_window.create = false") &&
    tauriLibrary.includes(".data_directory(desktop_smoke_data_directory.clone())") &&
    tauriLibrary.includes("--remote-debugging-address=127.0.0.1") &&
    tauriLibrary.includes("--remote-debugging-port={port}") &&
    !tauriConfigText.includes("remote-debugging") &&
    packagedDesktopSmoke.includes('tauriInvoke(cdp, "get_dashboard_snapshot")') &&
    packagedDesktopSmoke.includes("visibleBuildMetadata.includes") &&
    packagedDesktopSmoke.includes("dashboard.buildId") &&
    packagedDesktopSmoke.includes("expected.buildId") &&
    packagedDesktopSmoke.includes("generalScanRejection") &&
    packagedDesktopSmoke.includes("result.databaseVersion") &&
    packagedDesktopSmoke.includes("result.releaseSequence") &&
    packagedDesktopSmoke.includes("result.signatureCount") &&
    packagedDesktopSmoke.includes("result.packageSha256") &&
    packagedDesktopSmoke.includes("Beklenen zararsız demo eşleşmesi bulundu") &&
    packagedDesktopSmoke.includes("Development.Sample.Detection"),
  "The packaged GUI smoke harness or its stable selectors disappeared.",
  "Paketlenmiş GUI smoke betiği veya kararlı seçicileri kayboldu.",
);
assertContract(
  ciWorkflow.includes("if: runner.os == 'Windows'") &&
    ciWorkflow.includes("run: npm run desktop:verify"),
  "The packaged Windows GUI smoke test disappeared from CI.",
  "Paketlenmiş Windows GUI smoke testi CI kapısından kayboldu.",
);
assertContract(
    tauriLibrary.includes("start_development_fixture_scan") &&
    tauriLibrary.includes("ensure_general_scan_allowed(") &&
    tauriLibrary.includes("agent.content_engine.as_ref().map(|engine| engine.state)") &&
    tauriLibrary.split("ensure_general_scan_runtime_ready(&app, &database_runtime, &agent_runtime)?")
      .length === 7 &&
    tauriLibrary.includes("start_quick_scan_with_verified_agent_after_database_update") &&
    tauriLibrary.includes("usb_sticks::present(&id)") &&
    agentRuntime.includes("fn content_engine_matches_report(") &&
    tauriLibrary.includes("start_scan_path_after_database_update") &&
    tauriLibrary.includes("ensure_general_scan_database_binding") &&
    tauriLibrary.includes("start_scan_path_with_verified_agent_after_database_update") &&
    tauriLibrary.includes("scan_error") &&
    tauriLibrary.includes("WindowEvent::CloseRequested") &&
    tauriLibrary.includes("shutdown_agent(app)") &&
    tauriLibrary.includes("app.exit(0)") &&
    defaultCapability.includes("core:window:allow-close") &&
    databaseRuntime.includes("DEVELOPMENT_FIXTURE_PACKAGE_SHA256") &&
    databaseRuntime.includes('join(database_store_namespace())') &&
    databaseRuntime.includes("verify_verified_trust_policy(&active)") &&
    databaseRuntime.includes("trusted_database_package_sha256") &&
    databaseRuntime.includes("NAZAR_SMOKE_DATA_ROOT") &&
    databaseRuntime.includes("development_fixture_cache_root") &&
    databaseRuntime.includes('DATABASE_TRUST_CHANNEL != "development"') &&
    agentRuntime.includes("trusted_database_package_sha256") &&
    agentRuntime.includes("start_scan_path_after_database_update") &&
    agentRuntime.includes("arguments.push(expected_package_sha256.to_owned())") &&
    agentRuntime.includes("database_trust_mode: Some(database_trust_mode())") &&
    agentLibrary.includes("UnexpectedDatabasePackage") &&
    agentLibrary.includes("expected_package_sha256") &&
    agentLibrary.includes("struct DatabaseIdentity") &&
    agentLibrary.includes("database_identity: &DatabaseIdentity") &&
    protocolLibrary.includes("PROTOCOL_VERSION: u16 = 8") &&
    protocolLibrary.includes("ScanTimedOut") &&
    agentRuntime.includes("ScanCommandState::TimedOut") &&
    agentRuntime.includes("AGENT_GENERATION_COUNTER") &&
    agentRuntime.includes("fn commit_terminal") &&
    agentRuntime.includes("ScanDeadlineEvent::Progress(Instant") &&
    agentRuntime.includes("recovery_block") &&
    agentRuntime.includes("cancel_ipc_in_flight") &&
    agentRuntime.includes("operation_closeout_pending") &&
    agentRuntime.includes("operation_dispatched") &&
    agentRuntime.includes("VerifiedAgentScanBinding") &&
    agentRuntime.includes("VerifiedDatabaseIdentity") &&
    agentRuntime.includes("matches_report") &&
    agentRuntime.includes("if stop_bound_agent") &&
    agentRuntime.includes("the Agent generation verified for this scan is no longer current") &&
    agentRuntime.includes("receiver.try_recv()") &&
    agentRuntime.includes("semantic_deadline") &&
    agentRuntime.includes("record_spawn_failure") &&
    ipcClientLibrary.includes("scan_path_with_progress_for") &&
    ipcClientLibrary.includes("GetOverlappedResultEx") &&
    ipcClientLibrary.includes("CancelIoEx") &&
    resultText.includes('timed_out: { title: "scanTimedOut", text: "scanTimedOutDescription" }') &&
    app.includes("endText(state, errorCode, t, scope)") &&
    i18n.includes("scanTimedOutDescription") &&
    protocolLibrary.includes("database_package_sha256: Option<String>") &&
    tauriBuildScript.includes("NAZAR_DATABASE_PUBLIC_KEY_HEX") &&
    tauriBuildScript.includes("preview and stable builds cannot trust") &&
    tauriBuildScript.includes("VerifyingKey::from_bytes") &&
    tauriBuildScript.includes("verifying_key.is_weak()") &&
    tauriManifest.includes("ed25519-dalek.workspace = true"),
  "Database trust profiles, the pinned demo identity, or the atomic activation-to-scan handoff regressed.",
  "Veritabanı güven profilleri artık ayrılmıyor veya demo paketi sabitlenmemiş.",
);
assertContract(
  tauriBuildScript.includes("link_windows_gnu_test_resources") &&
    tauriBuildScript.includes("NAZAR_LINK_WINDOWS_GNU_TEST_RESOURCES") &&
    tauriBuildScript.includes('env::var("CARGO_CFG_TARGET_OS")') &&
    tauriBuildScript.includes('env::var("CARGO_CFG_TARGET_ENV")') &&
    tauriBuildScript.includes('out_dir.join("libresource.a")') &&
    tauriBuildScript.includes('"cargo:rustc-link-arg={}"') &&
    packageManifest.scripts?.["test:rust"] ===
      "node scripts/test-rust-workspace.mjs" &&
    tauriManifest.includes('name = "nazar"') &&
    tauriManifest.includes('path = "src/main.rs"') &&
    tauriManifest.includes("test = false") &&
    ciWorkflow.includes("run: npm run test:rust"),
  "Windows GNU test harnesses can lose the Common Controls v6 manifest.",
  "Windows GNU test çalıştırıcıları Common Controls v6 manifestini kaybedebilir.",
);
assertContract(
  app.includes("developmentDemoActive") &&
    app.includes("scanIsDevelopmentDemo") &&
    app.includes("result.databaseTrustMode") &&
    app.includes("report.databasePackageSha256") &&
    app.includes("manualScanAvailable") &&
    app.includes('t("developmentManualScanBoundary")') &&
    app.includes('t("developmentResultBoundary")') &&
    app.includes("result.scanError") &&
    i18n.includes("developmentScanCompletedDetectionOne") &&
    i18n.includes("developmentDemoNoMatchDescription"),
  "The harmless demo can again be mistaken for general malware protection.",
  "Zararsız demo dürüstlük sınırı geriledi.",
);
assertContract(
  app.includes('selectedProductArea.id === "intelligence"') &&
    app.includes('t("roadmapModulePlanned")'),
  "The M7 intelligence boundary is no longer visibly marked as planned.",
  "M7 zekâ sınırı artık görünür biçimde planlandı olarak işaretlenmiyor.",
);
assertContract(
  completedScanReport.includes("visibleDetections") &&
    completedScanReport.includes("visibleIssues") &&
    completedScanReport.includes("pagination.report !== report") &&
    completedScanReport.includes('kind="detections"') &&
    completedScanReport.includes('kind="issues"') &&
    completedScanReport.includes('aria-labelledby="scan-result-detections-heading"') &&
    completedScanReport.includes('aria-labelledby="scan-result-issues-heading"') &&
    completedScanReport.includes("statusTarget?.focus({ preventScroll: true })") &&
    completedScanReport.includes('scrollIntoView({ block: "nearest" })') &&
    completedScanReport.includes("actionRef={detectionActionRef}") &&
    completedScanReport.includes("actionRef={issueActionRef}") &&
    resultPager.includes('data-testid={`scan-${kind}-pagination-status`}') &&
    resultPager.includes('data-testid={`scan-${kind}-show-more`}') &&
    resultPager.includes('aria-live="polite"') &&
    resultPager.includes("aria-controls={listId}") &&
    resultPager.includes("ref={actionRef}") &&
    i18n.includes('resultListProgress: "{visible}/{total} kayıt gösteriliyor; {remaining} kayıt kaldı."') &&
    i18n.includes('resultListProgress: "Showing {visible} of {total} entries; {remaining} remaining."') &&
    i18n.includes('resultListComplete: "Döndürülen {count} kaydın tümü gösteriliyor."') &&
    i18n.includes('resultListComplete: "All {count} returned entries are shown."') &&
    css.includes(".result-pagination") &&
    css.includes(".result-list__entries") &&
    packageManifest.scripts?.["test:result-pagination"] ===
      "node --test scripts/result-pagination.test.mjs" &&
    ciWorkflow.includes("run: npm run test:result-pagination"),
  "Incremental scan results, independent list state, or pagination accessibility regressed.",
  "Kademeli tarama sonuçları, bağımsız liste durumu veya sayfalama erişilebilirliği geriledi.",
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

const reportTexts = read("src/scanReport.ts");
const snakeCase = (name) =>
  name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
const coverageCodes = Array.from(
  (protocolLibrary.match(/pub enum CoverageIssueCode \{([\s\S]*?)\n\}/)?.[1] ?? "").matchAll(
    /^ {4}([A-Z][A-Za-z0-9]*),$/gm,
  ),
  (match) => snakeCase(match[1]),
);
const mappedCodes = Array.from(
  (reportTexts.match(/coverageIssueKeys[^=]*= \{([\s\S]*?)\n\};/)?.[1] ?? "").matchAll(
    /^ {2}([a-z0-9_]+): "/gm,
  ),
  (match) => match[1],
);
assertContract(
  coverageCodes.length > 0 &&
    JSON.stringify(coverageCodes.slice().sort()) === JSON.stringify(mappedCodes.slice().sort()),
  "A coverage code of the Agent protocol has no text in the interface.",
  "Agent protokolündeki bir kapsam kodunun arayüzde metni yok.",
);
const noteCodes = Array.from(
  (protocolLibrary.match(/pub enum ScanNoteCode \{([\s\S]*?)\n\}/)?.[1] ?? "").matchAll(
    /^ {4}([A-Z][A-Za-z0-9]*),$/gm,
  ),
  (match) => snakeCase(match[1]),
);
assertContract(
  noteCodes.length > 0 &&
    noteCodes.every(
      (code) =>
        reportTexts.includes(`| "${code}"`) &&
        (resultText.includes(`["${code}", "`) || resultText.includes(`  ${code}: {`)),
    ) &&
    app.includes("noteTexts(report, language, t)"),
  "A scan-wide note of the Agent protocol has no text in the interface.",
  "Agent protokolündeki taramanın bütününe ait bir bildirimin arayüzde metni yok.",
);
assertContract(
  app.includes('t("actionReportOnly")') &&
    app.includes('t("noKnownMatchDescription")') &&
    app.includes('data-testid="scan-coverage-summary"') &&
    i18n.includes("Bu sonuç dosyaların güvenli olduğunu garanti etmez") &&
    i18n.includes("This does not guarantee the files are safe"),
  "The result no longer states its limits or that nothing was done to the files.",
  "Sonuç artık sınırlarını veya dosyalara bir şey yapılmadığını söylemiyor.",
);

const catalogue = (source) =>
  new Map(
    Array.from(
      source.matchAll(/^ {2}([A-Za-z0-9]+):\s*"((?:[^"\\]|\\.)*)",$/gm),
      (match) => [match[1], (match[2].match(/\{[a-zA-Z]+\}/g) ?? []).sort().join()],
    ),
  );
const [turkishSource, englishSource] = i18n.split("\nconst en:");
const turkish = catalogue(turkishSource);
const english = catalogue(englishSource);
assertContract(
  turkish.size > 300 &&
    turkish.size === english.size &&
    [...turkish].every(([key, placeholders]) => english.get(key) === placeholders),
  "The Turkish and English texts differ in their keys or placeholders.",
  "Türkçe ve İngilizce metinlerin anahtarları veya yer tutucuları farklı.",
);

console.log(
  `Interface contract verified for v${packageVersion}: ` +
    `${expectedUserCapabilities.length} capabilities, ` +
    `${expectedProductAreas.length} areas, fixed desktop shell. ` +
    `/ v${packageVersion} arayüz sözleşmesi doğrulandı: ` +
    "9 yetenek, 4 alan, sabit masaüstü kabuğu.",
);
