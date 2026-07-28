import { spawnSync } from "node:child_process";

const result = spawnSync("cargo", ["test", "--workspace", "--locked"], {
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

process.exit(result.status ?? 1);
