import assert from "node:assert/strict";
import test from "node:test";

import { groupCoverageIssues, scanHeadline } from "../src/scanHeadline.js";

const finding = { path: "a.txt", sha256: "00", engineId: "clamav", ruleName: "Test.Rule" };
const issue = { path: "a.zip", source: "nazar", code: "encrypted_content" };
const report = (changes = {}) => ({
  filesSeen: 3,
  findings: [],
  coverageIssues: [],
  overallCoverage: "no_known_gap",
  reportTruncated: false,
  ...changes,
});

test("each coverage judgement without a finding has its own headline", () => {
  assert.equal(scanHeadline(report()).kind, "no_known_gap");
  assert.equal(scanHeadline(report({ overallCoverage: "unverified" })).kind, "unverified");
  assert.equal(scanHeadline(report({ overallCoverage: "incomplete" })).kind, "incomplete");
});

test("a finding and a gap are both kept", () => {
  for (const overallCoverage of ["no_known_gap", "unverified", "incomplete"]) {
    const headline = scanHeadline(report({ findings: [finding], overallCoverage }));
    assert.equal(headline.kind, "finding");
    assert.equal(headline.coverage, overallCoverage);
  }
});

test("a contradicting or unknown judgement is never shown as better than incomplete", () => {
  assert.equal(scanHeadline(report({ coverageIssues: [issue] })).kind, "incomplete");
  assert.equal(scanHeadline(report({ reportTruncated: true })).kind, "incomplete");
  assert.equal(scanHeadline(report({ overallCoverage: "complete" })).kind, "incomplete");
});

test("matched files are counted once and a cut report says at least", () => {
  const second = { ...finding, engineId: "nazar-hash" };
  assert.equal(scanHeadline(report({ findings: [finding, second] })).matchedFiles, 1);
  assert.equal(
    scanHeadline(report({ findings: [finding], reportTruncated: true })).atLeast,
    true,
  );
});

test("an empty place is not a good result, and an unreadable one is a gap", () => {
  assert.equal(scanHeadline(report({ filesSeen: 0 })).kind, "no_files");
  assert.equal(
    scanHeadline(report({ filesSeen: 0, overallCoverage: "incomplete" })).kind,
    "incomplete",
  );
});

test("notes about the whole scan only make the headline worse", () => {
  const judge = (changes) => {
    const { kind, coverage } = scanHeadline(report(changes));
    return [kind, coverage];
  };
  const cloud = { code: "cloud_only_files", count: 74 };
  const limits = ["time_limit", "file_limit", "engine_stopped", "signatures_changed", "new_code"];
  for (const overallCoverage of ["no_known_gap", "unverified"]) {
    assert.deepEqual(judge({ overallCoverage, scanNotes: [cloud] }), ["unverified", "unverified"]);
    for (const code of limits) {
      const scanNotes = [cloud, { code, count: 0 }];
      assert.deepEqual(judge({ overallCoverage, scanNotes }), ["incomplete", "incomplete"], code);
    }
    assert.equal(judge({ overallCoverage, fileListComplete: false })[0], "incomplete");
  }
  assert.equal(judge({ overallCoverage: "incomplete", scanNotes: [cloud] })[0], "incomplete");
  assert.deepEqual(judge({ findings: [finding], scanNotes: [cloud] }), ["finding", "unverified"]);
});

test("a place whose files lie only in the cloud is not an empty one", () => {
  for (const code of ["cloud_only_files", "cloud_only_folders"]) {
    const only = { filesSeen: 0, overallCoverage: "unverified", scanNotes: [{ code, count: 1 }] };
    assert.equal(scanHeadline(report(only)).kind, "only_cloud");
    assert.equal(scanHeadline(report({ ...only, overallCoverage: "incomplete" })).kind, "incomplete");
  }
});

test("reasons are grouped per file and sources per reason", () => {
  assert.deepEqual(
    groupCoverageIssues([
      issue,
      { ...issue, source: "clamav" },
      { ...issue, code: "zip64_entry" },
      { ...issue, path: "b.zip" },
    ]),
    [
      {
        path: "a.zip",
        reasons: [
          { code: "encrypted_content", sources: ["nazar", "clamav"] },
          { code: "zip64_entry", sources: ["nazar"] },
        ],
      },
      { path: "b.zip", reasons: [{ code: "encrypted_content", sources: ["nazar"] }] },
    ],
  );
});
