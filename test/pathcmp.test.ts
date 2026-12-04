import assert from "node:assert/strict";
import { test } from "node:test";
import { isExcluded } from "../src/config.ts";
import { isFsRoot, isWithin, lastSegment, samePath, segments, segmentsBelow } from "../src/pathcmp.ts";

test("POSIX: containment is exact and splits on / only", () => {
  const p = "linux";
  assert.equal(isWithin("/home/me/code/app", "/home/me", p), true);
  assert.equal(isWithin("/home/me", "/home/me", p), true);
  assert.equal(isWithin("/home/me/", "/home/me/", p), true);
  assert.equal(isWithin("/home/me/code", "/home/me/", p), true);
  assert.equal(isWithin("/home/meow", "/home/me", p), false);
  assert.equal(isWithin("/Home/me/code", "/home/me", p), false);
  assert.equal(isWithin("/home/me\\code", "/home/me", p), false);
  assert.deepEqual(segments("/home/me/a\\b", p), ["home", "me", "a\\b"]);
  assert.deepEqual(segmentsBelow("/home/me/code/app", "/home/me", p), ["code", "app"]);
  assert.equal(lastSegment("/home/me/app", p), "app");
  assert.equal(isFsRoot("/", p), true);
  assert.equal(isFsRoot("C:\\", p), false);
  assert.equal(samePath("/a", "/A", p), false);
});

test("Windows: both separators, case-insensitive, drive roots", () => {
  const p = "win32";
  assert.equal(isWithin("C:\\Users\\me\\code\\app", "C:\\Users\\me", p), true);
  assert.equal(isWithin("c:\\users\\ME\\code", "C:\\Users\\me", p), true);
  assert.equal(isWithin("C:/Users/me/code", "C:\\Users\\me", p), true);
  assert.equal(isWithin("C:\\Users\\me\\code", "C:\\Users\\me\\", p), true);
  assert.equal(isWithin("C:\\Users\\meow", "C:\\Users\\me", p), false);
  assert.equal(isWithin("D:\\Users\\me\\code", "C:\\Users\\me", p), false);
  assert.deepEqual(segmentsBelow("C:\\Users\\me\\code\\app", "C:\\Users\\me", p), ["code", "app"]);
  assert.equal(lastSegment("C:\\code\\app", p), "app");
  assert.equal(lastSegment("C:/code/app", p), "app");
  for (const r of ["C:\\", "C:", "c:/", "\\\\server\\share", "\\\\server\\share\\"]) assert.equal(isFsRoot(r, p), true, r);
  for (const r of ["C:\\code", "\\\\server\\share\\dir"]) assert.equal(isFsRoot(r, p), false, r);
  assert.equal(samePath("C:\\Code", "c:/code", p), true);
});

test("isExcluded follows the platform's path rules", () => {
  const sep = process.platform === "win32" ? "\\" : "/";
  const root = `${sep}code${sep}x`;
  assert.equal(isExcluded(`${root}${sep}app`, [root]), true);
  assert.equal(isExcluded(`${root}y${sep}app`, [root]), false);
});
