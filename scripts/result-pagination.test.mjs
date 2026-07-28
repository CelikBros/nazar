import assert from "node:assert/strict";
import test from "node:test";

import {
  RESULT_INITIAL_COUNT,
  RESULT_MAX_REVEAL_COUNT,
  initialVisibleResultCount,
  nextVisibleResultCount,
  remainingResultCount,
} from "../src/resultPagination.js";

function pageSequence(totalCount) {
  const visible = [initialVisibleResultCount(totalCount)];
  const remaining = [remainingResultCount(visible[0], totalCount)];
  while (visible.at(-1) < totalCount) {
    assert.ok(visible.length <= 64, "page sequence must converge for report-sized inputs");
    visible.push(nextVisibleResultCount(visible.at(-1), totalCount));
    remaining.push(remainingResultCount(visible.at(-1), totalCount));
  }
  return { visible, remaining };
}

test("scan result pages cover boundary and large result counts", () => {
  assert.equal(RESULT_INITIAL_COUNT, 8);
  assert.equal(RESULT_MAX_REVEAL_COUNT, 512);
  assert.deepEqual(pageSequence(0), { visible: [0], remaining: [0] });
  assert.deepEqual(pageSequence(1), { visible: [1], remaining: [0] });
  assert.deepEqual(pageSequence(8), { visible: [8], remaining: [0] });
  assert.deepEqual(pageSequence(9), { visible: [8, 9], remaining: [1, 0] });
  assert.deepEqual(pageSequence(73), {
    visible: [8, 16, 32, 64, 73],
    remaining: [65, 57, 41, 9, 0],
  });
  const maximumReport = pageSequence(4096);
  assert.equal(maximumReport.visible.length, 14);
  assert.equal(maximumReport.visible.at(-1), 4096);
  assert.equal(maximumReport.remaining.at(-1), 0);
  assert.ok(
    maximumReport.visible
      .slice(1)
      .every((visible, index) => visible - maximumReport.visible[index] <= 512),
  );
});

test("detection and issue counters advance independently", () => {
  const totalDetections = 17;
  const totalIssues = 9;
  let visibleDetections = initialVisibleResultCount(totalDetections);
  let visibleIssues = initialVisibleResultCount(totalIssues);

  visibleDetections = nextVisibleResultCount(visibleDetections, totalDetections);
  assert.equal(visibleDetections, 16);
  assert.equal(visibleIssues, 8);

  visibleIssues = nextVisibleResultCount(visibleIssues, totalIssues);
  assert.equal(visibleDetections, 16);
  assert.equal(visibleIssues, 9);
});

test("scan result counts fail closed for invalid values", () => {
  for (const invalid of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, Number.NaN]) {
    assert.throws(() => initialVisibleResultCount(invalid), TypeError);
    assert.throws(() => nextVisibleResultCount(0, invalid), TypeError);
    assert.throws(() => remainingResultCount(0, invalid), TypeError);
    assert.throws(() => nextVisibleResultCount(invalid, 8), TypeError);
    assert.throws(() => remainingResultCount(invalid, 8), TypeError);
  }
});
