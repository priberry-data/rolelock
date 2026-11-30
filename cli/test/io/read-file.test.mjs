// readBoundedFile: the race-free reader used by the Action (ignore file) and the demo report (saved JSON).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { readBoundedFile } from "../../src/io/read-file.mjs";

const dir = () => fs.mkdtempSync(path.join(os.tmpdir(), "rolelock-read-"));

test("reads a small regular file", () => {
  const d = dir();
  fs.writeFileSync(path.join(d, "a.txt"), "hello\r\n");
  assert.equal(readBoundedFile(path.join(d, "a.txt"), 100), "hello\r\n");
});

test("refuses a missing file, a folder, a file over the cap and non-UTF-8 bytes", () => {
  const d = dir();
  fs.writeFileSync(path.join(d, "big.txt"), "x".repeat(101));
  fs.writeFileSync(path.join(d, "bad.txt"), Buffer.from([0xff, 0xfe, 0x00]));
  assert.equal(readBoundedFile(path.join(d, "nope.txt"), 100), null);
  assert.equal(readBoundedFile(d, 100), null);
  assert.equal(readBoundedFile(path.join(d, "big.txt"), 100), null);
  assert.equal(readBoundedFile(path.join(d, "bad.txt"), 100), null);
});

test("refuses a symlink, even one pointing at a readable file", (t) => {
  const d = dir();
  fs.writeFileSync(path.join(d, "real.txt"), "secret-ish");
  try {
    fs.symlinkSync(path.join(d, "real.txt"), path.join(d, "link.txt"));
  } catch {
    t.skip("symlinks need extra rights on this system");
    return;
  }
  assert.equal(readBoundedFile(path.join(d, "link.txt"), 100), null);
});
