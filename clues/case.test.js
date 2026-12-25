import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { gunzipSync } from "node:zlib";
import { QUESTIONS, answers, clock, narrow, unpack } from "./case.js";

const page = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const data = JSON.parse(gunzipSync(Buffer.from(page.match(/const PACKED="([^"]+)"/)[1], "base64")));
const rows = unpack(data);

test("every question can be answered, and from only a few of the records", () => {
  const right = QUESTIONS.map((_, i) => rows.filter((r) => answers(r) === i));
  assert.deepEqual(right.map((r) => r.length > 0 && r.length <= 4), [true, true, true, true]);
  assert.equal(rows.length, 12278);
});

test("following each hint leads to the proof within one screen of records", () => {
  const paths = [{ kind: 3 }, { kind: 0, where: "Computer 6" }, { words: "backdoor" }, { kind: 3 }];
  paths.forEach((path, i) => {
    const left = narrow(rows, path);
    assert.ok(left.length <= 40, `question ${i + 1} leaves ${left.length}`);
    assert.ok(left.some((r) => answers(r) === i));
  });
});

test("the number on each button is how many records it would leave", () => {
  for (const where of data.wheres) {
    const pick = { kind: null, where, who: null, words: "" };
    const counted = narrow(rows, pick, "kind");
    data.kinds.forEach((_, kind) => assert.equal(counted.filter((r) => r.kind === kind).length, narrow(rows, { ...pick, kind }).length));
  }
});

test("times on the page are the times in the recording", () => {
  assert.equal(clock(data.start, rows[0].at), "12:05:46.455");
  assert.equal(clock(data.start, rows.find((r) => r.code === 4720).at), "12:06:03.907");
});
