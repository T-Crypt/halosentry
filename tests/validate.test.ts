import test from "node:test";
import assert from "node:assert/strict";
import { qEnum, qInt, qStr, vEnum, vId, vInt, vStr } from "../server/validate.js";
import { AppError } from "../server/errors.js";

function expect400(fn: () => unknown): void {
  assert.throws(fn, (err: unknown) => err instanceof AppError && err.status === 400);
}

test("vStr trims and enforces bounds", () => {
  assert.equal(vStr("  hello  "), "hello");
  expect400(() => vStr(42));
  expect400(() => vStr("ab", { min: 3 }));
  expect400(() => vStr("abcdef", { max: 3 }));
});

test("vEnum accepts only listed values", () => {
  assert.equal(vEnum("open", ["open", "closed"] as const), "open");
  expect400(() => vEnum("bogus", ["open", "closed"] as const));
  expect400(() => vEnum(undefined, ["open"] as const));
});

test("vInt honors fallback and bounds", () => {
  assert.equal(vInt(undefined, { fallback: 7 }), 7);
  assert.equal(vInt("12"), 12);
  expect400(() => vInt("1.5"));
  expect400(() => vInt(0, { min: 1 }));
  expect400(() => vInt(10, { max: 5 }));
});

test("vId requires a positive integer", () => {
  assert.equal(vId("42"), 42);
  expect400(() => vId("0"));
  expect400(() => vId("abc"));
});

test("qStr caps query length and treats empty as absent", () => {
  const sp = new URLSearchParams("a=&b=xyz");
  assert.equal(qStr(sp, "a"), undefined);
  assert.equal(qStr(sp, "b"), "xyz");
  assert.equal(qStr(sp, "missing"), undefined);
  expect400(() => qStr(new URLSearchParams(`b=${"x".repeat(50)}`), "b", 10));
});

test("qEnum parses allowed enums and leaves others absent", () => {
  const sp = new URLSearchParams("severity=high&page=2");
  assert.equal(qEnum(sp, "severity", ["critical", "high"] as const), "high");
  assert.equal(qEnum(sp, "status", ["critical", "high"] as const), undefined);
  expect400(() => qEnum(new URLSearchParams("severity=nope"), "severity", ["high"] as const));
});

test("qInt parses bounded integers with fallback", () => {
  const sp = new URLSearchParams("limit=25&offset=50");
  assert.equal(qInt(sp, "limit", { min: 1, max: 100, fallback: 20 }), 25);
  assert.equal(qInt(sp, "missing", { fallback: 20 }), 20);
  expect400(() => qInt(new URLSearchParams("limit=900"), "limit", { max: 100 }));
});