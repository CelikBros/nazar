import { spawnSync } from "node:child_process";

// The trial build decides differently where the engine and the data lie; its tests only exist with
// its feature. Deneme derlemesinin testleri yalnız kendi özelliğiyle vardır.
const runs = [
  ["test", "--workspace", "--locked"],
  ["test", "-p", "nazar", "--features", "trial", "--locked"],
];

for (const args of runs) {
  const result = spawnSync("cargo", args, {
    env: {
      ...process.env,
      NAZAR_LINK_WINDOWS_GNU_TEST_RESOURCES: "1",
    },
    stdio: "inherit",
    windowsHide: true,
  });

  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}
