import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(scriptDir, "..");
const expectedBuildId = (
  process.env.NAZAR_BUILD_ID ??
  process.env.GITHUB_SHA?.slice(0, 12) ??
  execFileSync("git", ["rev-parse", "--short=12", "HEAD"], {
    cwd: rootDir,
    encoding: "utf8",
  })
).trim();
const targetRoot = process.env.CARGO_TARGET_DIR
  ? resolve(rootDir, process.env.CARGO_TARGET_DIR)
  : join(rootDir, "target");
const releaseDir = join(targetRoot, "release");
const desktopPath = join(releaseDir, "nazar.exe");
const sidecarPath = join(releaseDir, "nazar-agent-sidecar.exe");

const expected = Object.freeze({
  appVersion: "0.1.0",
  buildId: expectedBuildId,
  databaseVersion: "development-sample-1",
  packageSha256: "ca95dd1b0d2bd7778ee44a8b5cb28f6ded8ac7a1cd4be8fe6ca7bff7ee0b312e",
  resultBoundary:
    "Bu sonuç beklenen zararsız demo kaydına aittir; gerçek bir malware tespiti veya koruma kanıtı değildir.",
  resultTitle: "Beklenen zararsız demo eşleşmesi bulundu",
  sampleSha256: "92e333f0e1039c7a8b08139b254a47c28d044bb0654d438dd3435c68d62a9ea7",
  threatName: "Development.Sample.Detection",
  trustMode: "development_demo",
});

const timeoutMs = Number(process.env.NAZAR_SMOKE_TIMEOUT_MS ?? 60_000);
assert(
  Number.isFinite(timeoutMs) && timeoutMs >= 10_000 && timeoutMs <= 180_000,
  "NAZAR_SMOKE_TIMEOUT_MS must be between 10000 and 180000.",
);
assert.equal(
  process.platform,
  "win32",
  "The packaged desktop smoke test currently supports Windows only.",
);
assert(existsSync(desktopPath), "Packaged desktop executable is missing: " + desktopPath);
assert(existsSync(sidecarPath), "Packaged Agent sidecar is missing: " + sidecarPath);
assert(
  typeof globalThis.WebSocket === "function",
  "Node.js 22 or newer is required for the built-in WebSocket client.",
);

const systemTempRoot = resolve(tmpdir());
const runRoot = mkdtempSync(join(systemTempRoot, "nazar-packaged-smoke-"));
const appDataRoot = join(runRoot, "appdata");
const processTempRoot = join(runRoot, "temp");
const runtimeDataRoot = join(runRoot, "runtime");
const webViewDataRoot = join(runRoot, "webview2");

let desktop = null;
let cdp = null;
let desktopOutput = "";
let primaryError = null;
let cleanupError = null;
const observedAgentProcessIds = new Set();

async function main() {
try {
  for (const directory of [
    appDataRoot,
    processTempRoot,
    runtimeDataRoot,
    webViewDataRoot,
  ]) {
    mkdirSync(directory, { recursive: true });
  }

  const debuggingPort = await reservePort();
  const environment = {
    ...process.env,
    APPDATA: appDataRoot,
    NAZAR_SMOKE_DATA_ROOT: runtimeDataRoot,
    NAZAR_SMOKE_WEBVIEW2_DATA_ROOT: webViewDataRoot,
    NAZAR_SMOKE_WEBVIEW2_PORT: String(debuggingPort),
    TEMP: processTempRoot,
    TMP: processTempRoot,
    // Keep LOCALAPPDATA unchanged: GitHub runners can install WebView2 per user there.
    // LOCALAPPDATA'yı koru: GitHub runner'ları WebView2'yi kullanıcı kapsamında buraya kurabilir.
  };
  for (const override of [
    // With a content engine the general scan is allowed and would open a file dialog here.
    // İçerik motoruyla genel tarama açılır ve burada bir dosya penceresi belirirdi.
    "NAZAR_CLAMAV_DB_DIR",
    "NAZAR_CLAMAV_ENGINE_DIR",
    "NAZAR_CLAMAV_TEMP_DIR",
    "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
    "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
    "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
    "WEBVIEW2_USER_DATA_FOLDER",
  ]) {
    delete environment[override];
  }

  desktop = spawn(desktopPath, [], {
    cwd: releaseDir,
    env: environment,
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: false,
  });
  collectProcessOutput(desktop);

  const target = await waitForWebViewTarget(debuggingPort, desktop, timeoutMs);
  cdp = await CdpClient.connect(target.webSocketDebuggerUrl, timeoutMs);
  await cdp.send("Runtime.enable");
  await waitFor(
    "Nazar UI",
    async () =>
      evaluate(
        cdp,
        "document.readyState === 'complete' && Boolean(document.querySelector('[data-testid=home-primary-action]'))",
      ),
    timeoutMs,
  );

  await forceTurkish(cdp);
  await assertFixedDesktopLayout(cdp, "initial dashboard");

  const dashboard = await tauriInvoke(cdp, "get_dashboard_snapshot");
  assert.equal(dashboard.appVersion, expected.appVersion);
  assert.equal(
    dashboard.buildId,
    expected.buildId,
    "The packaged desktop must expose the exact Git/build identity used for this run.",
  );
  assert.equal(dashboard.releaseChannel, "development");
  assert.equal(dashboard.buildProfile, "release");
  const visibleBuildMetadata = await evaluate(
    cdp,
    "document.querySelector('.build-metadata')?.textContent?.trim() ?? ''",
  );
  assert(
    visibleBuildMetadata.includes("v" + dashboard.appVersion) &&
      visibleBuildMetadata.includes(dashboard.buildId),
    "Version and build identifier must be visible in the desktop shell.",
  );
  const generalScanRejection = await evaluate(
    cdp,
    "(async () => {" +
      "try {" +
      "await window.__TAURI_INTERNALS__.invoke('pick_file_and_start_scan');" +
      "return null;" +
      "} catch (error) {" +
      "return String(error);" +
      "}" +
      "})()",
  );
  assert.match(
    generalScanRejection ?? "",
    /general file and folder scans are disabled/,
    "The native command boundary must reject general scans in development demo mode.",
  );

  const initialAgent = await tauriInvoke(cdp, "get_agent_status");
  rememberAgentProcessId(initialAgent, observedAgentProcessIds);
  const initialDatabase = await tauriInvoke(cdp, "get_database_status");
  assert.equal(
    initialDatabase.trustMode,
    expected.trustMode,
    "The packaged smoke test must run against the development demo trust profile.",
  );
  assert(
    initialDatabase.state === "not_installed" || initialDatabase.state === "active",
    "Unexpected initial database state: " + JSON.stringify(initialDatabase),
  );
  if (initialDatabase.state === "active") {
    assertDatabaseIdentity(initialDatabase);
  }

  await clickEnabledTestControl(cdp, "home-primary-action", timeoutMs);
  await waitFor(
    "scan workspace",
    async () => evaluate(cdp, "Boolean(document.querySelector('#scan-title'))"),
    timeoutMs,
  );

  if (initialDatabase.state === "active") {
    await clickEnabledTestControl(cdp, "development-demo-scan", timeoutMs);
  }

  const firstResult = await waitForDemoResult(cdp, null, timeoutMs);
  assertMaterializedSample(firstResult.selectedPath, runtimeDataRoot);
  const firstDatabase = await tauriInvoke(cdp, "get_database_status");
  const firstAgent = await tauriInvoke(cdp, "get_agent_status");
  assertDatabaseIdentity(firstDatabase);
  assertAgentIdentity(firstAgent);
  rememberAgentProcessId(firstAgent, observedAgentProcessIds);
  await assertFixedDesktopLayout(cdp, "first demo result");

  await clickEnabledTestControl(cdp, "development-demo-scan", timeoutMs);
  const secondResult = await waitForDemoResult(cdp, firstResult.selectedPath, timeoutMs);
  assert.notEqual(
    secondResult.selectedPath,
    firstResult.selectedPath,
    "Each demo run must materialize a different harmless sample path.",
  );
  assertMaterializedSample(secondResult.selectedPath, runtimeDataRoot);
  const secondDatabase = await tauriInvoke(cdp, "get_database_status");
  const secondAgent = await tauriInvoke(cdp, "get_agent_status");
  assertDatabaseIdentity(secondDatabase);
  assertAgentIdentity(secondAgent);
  assert.deepEqual(
    databaseIdentity(secondDatabase),
    databaseIdentity(firstDatabase),
    "The second harmless scan must keep the same verified database identity.",
  );
  rememberAgentProcessId(secondAgent, observedAgentProcessIds);
  await assertFixedDesktopLayout(cdp, "second demo result");
  assertActivePackageIdentity(runtimeDataRoot);

  const closeRequestError = await closeDesktopWindow(cdp);
  cdp = null;
  let desktopExit;
  try {
    desktopExit = await waitForChildExit(desktop, 15_000);
  } catch (error) {
    if (closeRequestError) {
      throw new Error(
        "The Tauri close request failed (" +
          String(closeRequestError) +
          ") and the desktop did not exit: " +
          String(error),
      );
    }
    throw error;
  }
  const [desktopExitCode, desktopSignal] = desktopExit;
  assert.equal(desktopSignal, null, "Nazar exited because of signal " + desktopSignal + ".");
  assert.equal(desktopExitCode, 0, "Nazar exited with code " + desktopExitCode + ".");
  desktop = null;
  for (const processId of observedAgentProcessIds) {
    await waitForProcessExit(processId, 15_000);
  }

  console.log("Packaged desktop smoke test passed.");
  console.log("First harmless sample:  " + firstResult.selectedPath);
  console.log("Second harmless sample: " + secondResult.selectedPath);
  console.log("Database package SHA-256: " + expected.packageSha256);
} catch (error) {
  primaryError = error;
  const output = desktopOutput.trim();
  if (output) {
    console.error("\nPackaged desktop process output:\n" + output);
  }
} finally {
  if (
    cdp &&
    desktop &&
    desktop.exitCode === null &&
    desktop.signalCode === null
  ) {
    await closeDesktopWindow(cdp);
    await waitForChildExit(desktop, 5_000).catch(() => {});
  }
  if (cdp) {
    cdp.close();
  }
  if (desktop && desktop.exitCode === null && desktop.signalCode === null) {
    desktop.kill();
    await waitForChildExit(desktop, 5_000).catch(() => {});
  }
  for (const processId of observedAgentProcessIds) {
    if (isProcessRunning(processId)) {
      await waitForProcessExit(processId, 3_000).catch(() => {});
      if (isProcessRunning(processId)) {
        console.error(
          "Agent PID " +
            processId +
            " is still present; refusing to terminate a PID whose ownership cannot be proven.",
        );
      }
    }
  }
  try {
    await removeRunRoot(runRoot, systemTempRoot);
  } catch (error) {
    cleanupError = error;
  }
}

if (primaryError) {
  if (cleanupError) {
    console.error("Smoke cleanup also failed: " + String(cleanupError));
  }
  throw primaryError;
}
if (cleanupError) {
  throw cleanupError;
}
}

function collectProcessOutput(child) {
  const append = (chunk) => {
    desktopOutput = (desktopOutput + chunk).slice(-32_768);
  };
  child.stdout?.setEncoding("utf8");
  child.stderr?.setEncoding("utf8");
  child.stdout?.on("data", append);
  child.stderr?.on("data", append);
}

async function reservePort() {
  const server = createServer();
  server.unref();
  await new Promise((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", resolveListen);
  });
  const address = server.address();
  assert(address && typeof address === "object", "Could not reserve a debugging port.");
  const port = address.port;
  await new Promise((resolveClose, rejectClose) => {
    server.close((error) => (error ? rejectClose(error) : resolveClose()));
  });
  return port;
}

async function waitForWebViewTarget(port, child, timeout) {
  return waitFor(
    "WebView2 debugging target",
    async () => {
      if (child.exitCode !== null || child.signalCode !== null) {
        throw new Error(
          "Nazar exited before WebView2 became available (code " +
            child.exitCode +
            ", signal " +
            child.signalCode +
            ").",
        );
      }
      try {
        const response = await fetch("http://127.0.0.1:" + port + "/json/list", {
          signal: AbortSignal.timeout(1_000),
        });
        if (!response.ok) return null;
        const targets = await response.json();
        return (
          targets.find(
            (target) =>
              target.type === "page" &&
              typeof target.webSocketDebuggerUrl === "string" &&
              (target.url === "http://tauri.localhost/" ||
                target.url?.startsWith("http://tauri.localhost/")),
          ) ?? null
        );
      } catch {
        return null;
      }
    },
    timeout,
  );
}

class CdpClient {
  constructor(socket) {
    this.socket = socket;
    this.nextId = 1;
    this.pending = new Map();
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(String(event.data));
      if (!message.id) return;
      const pending = this.pending.get(message.id);
      if (!pending) return;
      this.pending.delete(message.id);
      clearTimeout(pending.timer);
      if (message.error) {
        pending.reject(
          new Error(
            "CDP " +
              pending.method +
              " failed: " +
              (message.error.message ?? JSON.stringify(message.error)),
          ),
        );
      } else {
        pending.resolve(message.result);
      }
    });
    socket.addEventListener("close", () => {
      for (const pending of this.pending.values()) {
        clearTimeout(pending.timer);
        pending.reject(new Error("WebView2 debugging connection closed."));
      }
      this.pending.clear();
    });
  }

  static async connect(url, timeout) {
    const socket = new WebSocket(url);
    await new Promise((resolveOpen, rejectOpen) => {
      const timer = setTimeout(() => {
        socket.close();
        rejectOpen(new Error("Timed out while connecting to WebView2."));
      }, timeout);
      socket.addEventListener(
        "open",
        () => {
          clearTimeout(timer);
          resolveOpen();
        },
        { once: true },
      );
      socket.addEventListener(
        "error",
        () => {
          clearTimeout(timer);
          rejectOpen(new Error("Could not connect to the WebView2 debugging target."));
        },
        { once: true },
      );
    });
    return new CdpClient(socket);
  }

  send(method, params = {}) {
    assert.equal(this.socket.readyState, WebSocket.OPEN, "WebView2 connection is not open.");
    const id = this.nextId;
    this.nextId += 1;
    return new Promise((resolveRequest, rejectRequest) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        rejectRequest(new Error("Timed out waiting for CDP " + method + "."));
      }, 10_000);
      this.pending.set(id, {
        method: method,
        reject: rejectRequest,
        resolve: resolveRequest,
        timer: timer,
      });
      this.socket.send(JSON.stringify({ id: id, method: method, params: params }));
    });
  }

  close() {
    if (
      this.socket.readyState === WebSocket.OPEN ||
      this.socket.readyState === WebSocket.CONNECTING
    ) {
      this.socket.close();
    }
  }
}

async function evaluate(client, expression) {
  const response = await client.send("Runtime.evaluate", {
    awaitPromise: true,
    expression: expression,
    returnByValue: true,
    userGesture: true,
  });
  if (response.exceptionDetails) {
    const description =
      response.exceptionDetails.exception?.description ??
      response.exceptionDetails.text ??
      "unknown JavaScript exception";
    throw new Error("WebView evaluation failed: " + description);
  }
  return response.result?.value;
}

async function tauriInvoke(client, command, argumentsValue = {}) {
  const expression =
    "(async () => {" +
    "const internals = window.__TAURI_INTERNALS__;" +
    "if (!internals || typeof internals.invoke !== 'function') {" +
    "throw new Error('Tauri invoke bridge is unavailable');" +
    "}" +
    "return await internals.invoke(" +
    JSON.stringify(command) +
    ", " +
    JSON.stringify(argumentsValue) +
    ");" +
    "})()";
  return evaluate(client, expression);
}

async function forceTurkish(client) {
  await waitFor(
    "Turkish language control",
    async () =>
      evaluate(
        client,
        "(() => {" +
          "const button = document.querySelector('button[lang=tr]');" +
          "if (!(button instanceof HTMLButtonElement)) return false;" +
          "if (button.getAttribute('aria-pressed') !== 'true') button.click();" +
          "return true;" +
          "})()",
      ),
    10_000,
  );
  await waitFor(
    "Turkish interface",
    async () => evaluate(client, "document.documentElement.lang === 'tr'"),
    10_000,
  );
}

async function clickEnabledTestControl(client, testId, timeout) {
  await waitFor(
    "enabled " + testId + " control",
    async () =>
      evaluate(
        client,
        "(() => {" +
          "const control = document.querySelector('[data-testid=" +
          JSON.stringify(testId) +
          "]');" +
          "return control instanceof HTMLButtonElement && !control.disabled;" +
          "})()",
      ),
    timeout,
  );
  const clicked = await evaluate(
    client,
    "(() => {" +
      "const control = document.querySelector('[data-testid=" +
      JSON.stringify(testId) +
      "]');" +
      "if (!(control instanceof HTMLButtonElement) || control.disabled) return false;" +
      "control.click();" +
      "return true;" +
      "})()",
  );
  assert.equal(clicked, true, "Could not click " + testId + ".");
}

async function waitForDemoResult(client, previousPath, timeout) {
  const result = await waitFor(
    previousPath ? "second harmless demo result" : "first harmless demo result",
    async () =>
      evaluate(
        client,
        "(() => {" +
          "const title = document.querySelector('#scan-result-title')?.textContent?.trim() ?? '';" +
          "const boundary = document.querySelector('[data-testid=development-result-boundary]')?.textContent?.trim() ?? '';" +
          "const selectedPath = document.querySelector('.scan-result .path-row code')?.textContent?.trim() ?? '';" +
          "const provenance = document.querySelector('[data-testid=scan-result-provenance]');" +
          "const trustMode = provenance?.getAttribute('data-trust-mode') ?? '';" +
          "const databaseVersion = document.querySelector('[data-testid=scan-result-database-version]')?.textContent?.trim() ?? '';" +
          "const releaseSequence = document.querySelector('[data-testid=scan-result-release-sequence]')?.textContent?.trim() ?? '';" +
          "const signatureCount = document.querySelector('[data-testid=scan-result-signature-count]')?.textContent?.trim() ?? '';" +
          "const packageSha256 = document.querySelector('[data-testid=scan-result-package-sha256]')?.textContent?.trim() ?? '';" +
          "const detection = Array.from(document.querySelectorAll('.result-list--danger article')).find(" +
          "(article) => article.querySelector('span')?.textContent?.trim() === " +
          JSON.stringify(expected.threatName) +
          ");" +
          "const codes = detection ? Array.from(detection.querySelectorAll('code')).map((node) => node.textContent?.trim() ?? '') : [];" +
          "if (title !== " +
          JSON.stringify(expected.resultTitle) +
          ") return null;" +
          "if (boundary !== " +
          JSON.stringify(expected.resultBoundary) +
          ") return null;" +
          "if (!selectedPath || selectedPath === " +
          JSON.stringify(previousPath) +
          ") return null;" +
          "if (!detection || !codes.includes(" +
          JSON.stringify(expected.sampleSha256) +
          ")) return null;" +
          "if (trustMode !== " +
          JSON.stringify(expected.trustMode) +
          " || databaseVersion !== " +
          JSON.stringify(expected.databaseVersion) +
          " || releaseSequence !== '1' || signatureCount !== '1' || packageSha256 !== " +
          JSON.stringify(expected.packageSha256) +
          ") return null;" +
          "return { title, boundary, selectedPath, codes, trustMode, databaseVersion, releaseSequence, signatureCount, packageSha256 };" +
          "})()",
      ),
    timeout,
  );
  assert.equal(result.title, expected.resultTitle);
  assert.equal(result.boundary, expected.resultBoundary);
  assert(result.codes.includes(expected.sampleSha256));
  assert.equal(result.trustMode, expected.trustMode);
  assert.equal(result.databaseVersion, expected.databaseVersion);
  assert.equal(result.releaseSequence, "1");
  assert.equal(result.signatureCount, "1");
  assert.equal(result.packageSha256, expected.packageSha256);
  return result;
}

function assertDatabaseIdentity(status) {
  assert.equal(status.state, "active");
  assert.equal(status.version, expected.databaseVersion);
  assert.equal(status.releaseSequence, 1);
  assert.equal(status.packageSha256, expected.packageSha256);
  assert.equal(status.signatureCount, 1);
  assert.equal(status.trustMode, expected.trustMode);
  assert.equal(status.lastError, null);
}

function databaseIdentity(status) {
  return {
    packageSha256: status.packageSha256,
    releaseSequence: status.releaseSequence,
    signatureCount: status.signatureCount,
    trustMode: status.trustMode,
    version: status.version,
  };
}

function assertAgentIdentity(status) {
  assert.equal(status.state, "running");
  assert.equal(status.databaseVersion, expected.databaseVersion);
  assert.equal(status.databaseReleaseSequence, 1);
  assert.equal(status.databasePackageSha256, expected.packageSha256);
  assert.equal(status.signatureCount, 1);
  assert(Number.isInteger(status.processId) && status.processId > 0);
  assert.equal(status.lastError, null);
}

function assertMaterializedSample(samplePath, isolatedRoot) {
  const fixtureRoot = join(isolatedRoot, "cache", "development-fixture");
  assert.equal(typeof samplePath, "string");
  assert(
    isPathInside(fixtureRoot, samplePath),
    "Harmless sample escaped the isolated smoke root: " + samplePath,
  );
  assert(existsSync(samplePath), "Materialized harmless sample is missing: " + samplePath);
  assert.equal(sha256File(samplePath), expected.sampleSha256);
}

function assertActivePackageIdentity(isolatedRoot) {
  const expectedPackagePath = join(
    isolatedRoot,
    "data",
    "threat-database",
    "demo",
    "active.etdb",
  );
  const activePackages = findFiles(isolatedRoot, "active.etdb");
  assert.equal(
    activePackages.length,
    1,
    "Expected exactly one isolated active.etdb, found " + activePackages.length + ".",
  );
  assert.equal(resolve(activePackages[0]), resolve(expectedPackagePath));
  assert.equal(sha256File(activePackages[0]), expected.packageSha256);
}

function findFiles(root, expectedName) {
  const matches = [];
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const path = join(root, entry.name);
    if (entry.isDirectory()) {
      matches.push(...findFiles(path, expectedName));
    } else if (entry.isFile() && entry.name === expectedName) {
      matches.push(path);
    }
  }
  return matches;
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function isPathInside(root, candidate) {
  const relation = relative(resolve(root), resolve(candidate));
  return (
    relation !== "" &&
    !relation.startsWith(".." + sep) &&
    relation !== ".." &&
    !isAbsolute(relation)
  );
}

async function assertFixedDesktopLayout(client, label) {
  const layout = await evaluate(
    client,
    "(() => {" +
      "const scrollingElement = document.scrollingElement;" +
      "const dashboard = document.querySelector('.dashboard');" +
      "if (!scrollingElement || !(dashboard instanceof HTMLElement)) return null;" +
      "return {" +
      "documentHorizontalOverflow: scrollingElement.scrollWidth - scrollingElement.clientWidth," +
      "documentVerticalOverflow: scrollingElement.scrollHeight - scrollingElement.clientHeight," +
      "documentScrollLeft: scrollingElement.scrollLeft," +
      "documentScrollTop: scrollingElement.scrollTop," +
      "dashboardHorizontalOverflow: dashboard.scrollWidth - dashboard.clientWidth," +
      "dashboardVerticalOverflow: dashboard.scrollHeight - dashboard.clientHeight," +
      "dashboardScrollLeft: dashboard.scrollLeft," +
      "dashboardScrollTop: dashboard.scrollTop" +
      "};" +
      "})()",
  );
  assert(layout, "Could not inspect " + label + " layout.");
  assert(
    layout.documentHorizontalOverflow <= 1 && layout.documentVerticalOverflow <= 1,
    label + " overflowed the document: " + JSON.stringify(layout),
  );
  assert.equal(layout.documentScrollLeft, 0, label + " moved the document horizontally.");
  assert.equal(layout.documentScrollTop, 0, label + " moved the document vertically.");
  assert(
    layout.dashboardHorizontalOverflow <= 1 && layout.dashboardVerticalOverflow <= 1,
    label + " overflowed the fixed dashboard: " + JSON.stringify(layout),
  );
  assert.equal(layout.dashboardScrollLeft, 0, label + " moved the dashboard horizontally.");
  assert.equal(layout.dashboardScrollTop, 0, label + " moved the dashboard vertically.");
}

function rememberAgentProcessId(status, processIds) {
  if (Number.isInteger(status?.processId) && status.processId > 0) {
    processIds.add(status.processId);
  }
}

async function closeDesktopWindow(client) {
  try {
    await tauriInvoke(client, "plugin:window|close", { label: "main" });
    return null;
  } catch (error) {
    // Closing the only WebView can tear down CDP before the invoke response arrives.
    // The caller still requires a clean desktop exit and full Agent shutdown.
    return error;
  }
}

function waitForChildExit(child, timeout) {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve([child.exitCode, child.signalCode]);
  }
  return new Promise((resolveExit, rejectExit) => {
    const timer = setTimeout(() => {
      child.off("exit", onExit);
      child.off("error", onError);
      rejectExit(new Error("Timed out waiting for Nazar to exit."));
    }, timeout);
    const onExit = (code, signal) => {
      clearTimeout(timer);
      child.off("error", onError);
      resolveExit([code, signal]);
    };
    const onError = (error) => {
      clearTimeout(timer);
      child.off("exit", onExit);
      rejectExit(error);
    };
    child.once("exit", onExit);
    child.once("error", onError);
  });
}

async function waitForProcessExit(processId, timeout) {
  await waitFor(
    "Agent process " + processId + " to exit",
    async () => !isProcessRunning(processId),
    timeout,
  );
}

function isProcessRunning(processId) {
  try {
    process.kill(processId, 0);
    return true;
  } catch (error) {
    return error?.code !== "ESRCH";
  }
}

async function waitFor(label, probe, timeout, interval = 150) {
  const deadline = Date.now() + timeout;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const value = await probe();
      if (value) return value;
    } catch (error) {
      lastError = error;
    }
    await delay(interval);
  }
  const detail = lastError ? " Last error: " + String(lastError) : "";
  throw new Error("Timed out waiting for " + label + "." + detail);
}

async function removeRunRoot(candidate, expectedParent) {
  const resolvedCandidate = resolve(candidate);
  assert.equal(
    dirname(resolvedCandidate).toLocaleLowerCase("en-US"),
    resolve(expectedParent).toLocaleLowerCase("en-US"),
    "Refusing to remove a smoke path outside the system temp directory.",
  );
  assert(
    basename(resolvedCandidate).startsWith("nazar-packaged-smoke-"),
    "Refusing to remove a path without the smoke-test prefix.",
  );
  const deadline = Date.now() + 15_000;
  for (;;) {
    try {
      rmSync(resolvedCandidate, {
        force: true,
        maxRetries: 5,
        recursive: true,
        retryDelay: 100,
      });
      return;
    } catch (error) {
      const retryable =
        error?.code === "EPERM" ||
        error?.code === "EBUSY" ||
        error?.code === "ENOTEMPTY";
      if (!retryable || Date.now() >= deadline) throw error;
      await delay(250);
    }
  }
}

await main();
