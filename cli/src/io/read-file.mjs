// Read one small regular file without a check-then-use race (CodeQL js/file-system-race).
// The file is opened first (O_NOFOLLOW, O_NONBLOCK where the OS has them) and every check runs on the open
// descriptor. On systems without O_NOFOLLOW (Windows) a symlink is refused by an lstat made after opening,
// matched to the open file by device and inode. Returns the UTF-8 text, or null if the file is missing, not a
// regular file, a symlink, larger than maxBytes, or not valid UTF-8. readBoundedBytes is the same without decoding.
import fs from "node:fs";

export function readBoundedFile(file, maxBytes) {
  const buf = readBoundedBytes(file, maxBytes);
  if (!buf) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    return null;
  }
}

export function readBoundedBytes(file, maxBytes) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
  let fd;
  try {
    fd = fs.openSync(file, flags);
  } catch {
    return null;
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > maxBytes) return null;
    const lst = fs.lstatSync(file);
    if (lst.isSymbolicLink() || (lst.ino && st.ino && (lst.ino !== st.ino || lst.dev !== st.dev))) return null;
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const n = fs.readSync(fd, buf, off, st.size - off, off);
      if (n <= 0) break;
      off += n;
    }
    return buf.subarray(0, off);
  } catch {
    return null;
  } finally {
    fs.closeSync(fd);
  }
}
