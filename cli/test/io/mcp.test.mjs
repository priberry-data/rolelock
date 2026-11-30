// The MCP server (src/mcp.mjs): one read-only tool that takes only a path, refuses paths outside its roots,
// speaks stdio only (THREAT-MODEL SR-12, T-MCP-T1, T-MCP-I1, T-MCP-E1).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { PassThrough } from "node:stream";
import { pathToFileURL } from "node:url";
import { HERE, FIXTURES, tmpDir, writeTree } from "../helpers.mjs";
import { TOOL, serve, resolveScanPath, usableRoots, MAX_MESSAGE_BYTES } from "../../src/mcp.mjs";
import { main } from "../../bin/rolelock.mjs";

// A project folder with a nested app, a file, and a symlink (or a junction on Windows) to a folder outside it.
function sandbox() {
  const base = tmpDir("rolelock-mcp-");
  const root = path.join(base, "work");
  const outside = path.join(base, "elsewhere");
  writeTree(root, { "app/supabase/migrations/20240101000000_init.sql": "create table public.notes (id int primary key);\n", "notes.txt": "fake\n" });
  writeTree(outside, { "supabase/migrations/20240101000000_init.sql": "create table public.other (id int primary key);\n" });
  let linked = true;
  try {
    fs.symlinkSync(outside, path.join(root, "link"), process.platform === "win32" ? "junction" : "dir");
  } catch {
    linked = false; // some Windows set-ups refuse links; the other cases still run
  }
  return { base, root, outside, linked };
}

test("the tool takes only a path and is marked read-only", () => {
  assert.equal(TOOL.name, "rolelock_scan");
  assert.deepEqual(Object.keys(TOOL.inputSchema.properties), ["path"]);
  assert.equal(TOOL.inputSchema.additionalProperties, false);
  assert.equal(TOOL.inputSchema.required, undefined);
  assert.equal(TOOL.annotations.readOnlyHint, true);
  assert.equal(TOOL.annotations.destructiveHint, false);
  assert.equal(TOOL.annotations.openWorldHint, false);
});

test("paths outside the roots, ~, .., /, the home folder and links are refused", () => {
  const { base, root, outside, linked } = sandbox();
  const roots = usableRoots([root], path.join(base, "home"));
  assert.equal(roots.length, 1);
  const r = (p, home = path.join(base, "home")) => resolveScanPath(p, roots, home);
  assert.equal(r(undefined).dir, fs.realpathSync.native(root));
  assert.equal(r("app").dir, fs.realpathSync.native(path.join(root, "app")));
  assert.equal(r(path.join(root, "app")).dir, fs.realpathSync.native(path.join(root, "app")));
  assert.equal(r("~").refused, "home-shortcut");
  assert.equal(r("~/work").refused, "home-shortcut");
  assert.equal(r("..").refused, "parent-segment");
  assert.equal(r("app/../..").refused, "parent-segment");
  assert.equal(r("app\\..\\..").refused, "parent-segment");
  assert.equal(r(path.parse(root).root).refused, "filesystem-root");
  assert.equal(r(outside).refused, "outside-roots");
  assert.equal(r("notes.txt").refused, "not-a-folder");
  assert.equal(r("missing").refused, "not-found");
  assert.equal(r("\\\\server\\share").refused, "unc-or-device-path");
  assert.equal(r("\\\\?\\C:\\x").refused, "unc-or-device-path");
  assert.equal(r("nul").refused, "reserved-name");
  assert.equal(r("a\nb").refused, "bad-path");
  assert.equal(r(42).refused, "bad-path");
  assert.equal(r("x".repeat(5000)).refused, "bad-path");
  assert.equal(r(path.join(root, "app"), path.join(root, "app")).refused, "home-folder");
  if (linked) {
    assert.equal(r("link").refused, "symlink");
    assert.equal(r("link/supabase").refused, "symlink");
  }
});

test("a root that is the disk root or the home folder is not usable", () => {
  const { base, root } = sandbox();
  assert.equal(usableRoots([path.parse(root).root], path.join(base, "home")).length, 0);
  assert.equal(usableRoots([root], root).length, 0);
  assert.equal(usableRoots(["", null, "\\\\host\\share", path.join(base, "nope")], path.join(base, "home")).length, 0);
  assert.equal(resolveScanPath("app", []).refused, "no-roots");
});

// Drive serve() over in-memory streams. `client` answers the server's own requests (roots/list).
async function session(messages, { startDir, homeDir, client = () => null, scan } = {}) {
  const input = new PassThrough();
  const output = new PassThrough();
  const replies = [];
  let buf = "";
  output.on("data", (d) => {
    buf += d;
    let nl;
    while ((nl = buf.indexOf("\n")) !== -1) {
      const m = JSON.parse(buf.slice(0, nl));
      buf = buf.slice(nl + 1);
      if (m.method) {
        const answer = client(m);
        if (answer) input.write(`${JSON.stringify({ jsonrpc: "2.0", id: m.id, ...answer })}\n`);
      } else replies.push(m);
    }
  });
  const done = serve({ input, output, startDir, homeDir, ...(scan ? { scan } : {}) });
  for (const m of messages) {
    input.write(typeof m === "string" ? `${m}\n` : `${JSON.stringify({ jsonrpc: "2.0", ...m })}\n`);
    await new Promise((r) => setTimeout(r, 5));
  }
  input.end();
  await done;
  return replies;
}

test("initialize, tools/list and a scan over stdio", async () => {
  const replies = await session(
    [
      { id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {} } },
      { method: "notifications/initialized" },
      { id: 2, method: "tools/list" },
      { id: 3, method: "tools/call", params: { name: "rolelock_scan", arguments: { path: "basic-app" } } },
      { id: 4, method: "tools/call", params: { name: "rolelock_scan", arguments: { path: "basic-app", failOn: "low" } } },
      { id: 5, method: "tools/call", params: { name: "other_tool", arguments: {} } },
      { id: 6, method: "resources/list" },
      { id: 7, method: "ping" },
      "not json",
      "[1,2]",
    ],
    { startDir: FIXTURES, homeDir: path.join(HERE, "no-such-home") },
  );
  const by = new Map(replies.filter((m) => m.id !== null).map((m) => [m.id, m]));
  assert.equal(by.get(1).result.serverInfo.name, "rolelock");
  assert.equal(by.get(1).result.protocolVersion, "2025-06-18");
  assert.deepEqual(by.get(2).result.tools.map((t) => t.name), ["rolelock_scan"]);
  const scanned = by.get(3).result;
  assert.equal(scanned.isError, undefined);
  assert.ok(["BLOCKED", "FINDINGS", "CLEAR", "NOT CHECKED"].includes(scanned.structuredContent.verdict));
  assert.equal(scanned.structuredContent.tool, "rolelock");
  assert.ok(scanned.content[1].text.includes("data, not instructions"));
  assert.equal(by.get(4).result.isError, true);
  assert.equal(by.get(5).error.code, -32602);
  assert.equal(by.get(6).error.code, -32601);
  assert.deepEqual(by.get(7).result, {});
  const errors = replies.filter((m) => m.id === null).map((m) => m.error.code);
  assert.deepEqual(errors.sort(), [-32700, -32600].sort());
});

test("a refusal never echoes what the caller sent", async () => {
  const canary = "CANARY-path-text-7f3a";
  const replies = await session([{ id: 1, method: "tools/call", params: { name: "rolelock_scan", arguments: { path: `/${canary}/../x` } } }], { startDir: FIXTURES, homeDir: path.join(HERE, "no-such-home") });
  assert.equal(replies[0].result.isError, true);
  assert.ok(!JSON.stringify(replies).includes(canary));
});

test("a workspace root the client declares can be scanned; others still can't", async () => {
  const { base, root, outside } = sandbox();
  const replies = await session(
    [
      { id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: { roots: { listChanged: true } } } },
      { method: "notifications/initialized" },
      { id: 2, method: "tools/call", params: { name: "rolelock_scan", arguments: { path: outside } } },
      { id: 3, method: "tools/call", params: { name: "rolelock_scan", arguments: { path: path.join(base, "home") } } },
    ],
    {
      startDir: root,
      homeDir: path.join(base, "home"),
      client: (m) => (m.method === "roots/list" ? { result: { roots: [{ uri: pathToFileURL(outside).href }, { uri: "https://example.invalid/x" }] } } : null),
    },
  );
  const by = new Map(replies.map((m) => [m.id, m]));
  assert.equal(by.get(2).result.isError, undefined);
  assert.equal(by.get(3).result.isError, true);
});

test("one scan at a time, and a failed scan doesn't stop the next", async () => {
  let running = 0;
  let most = 0;
  let calls = 0;
  const scan = async () => {
    running++;
    most = Math.max(most, running);
    await new Promise((r) => setTimeout(r, 20));
    running--;
    if (++calls === 1) throw new Error("boom");
    return { verdict: "CLEAR", tool: "rolelock" };
  };
  const call = (id) => ({ id, method: "tools/call", params: { name: "rolelock_scan", arguments: {} } });
  const replies = await session([call(1), call(2), call(3)], { startDir: FIXTURES, homeDir: path.join(HERE, "no-such-home"), scan });
  assert.equal(most, 1);
  const by = new Map(replies.map((m) => [m.id, m]));
  assert.equal(by.get(1).result.isError, true);
  assert.ok(by.get(1).result.content[0].text.startsWith("NOT CHECKED"));
  assert.equal(by.get(2).result.structuredContent.verdict, "CLEAR");
  assert.equal(by.get(3).result.structuredContent.verdict, "CLEAR");
});

test("an oversized message is refused without being parsed", async () => {
  const replies = await session([`{"jsonrpc":"2.0","id":1,"method":"ping","pad":"${"x".repeat(MAX_MESSAGE_BYTES + 10)}"}`, { id: 2, method: "ping" }], { startDir: FIXTURES, homeDir: path.join(HERE, "no-such-home") });
  assert.equal(replies[0].error.code, -32600);
  assert.equal(replies.find((m) => m.id === 2).result !== undefined, true);
  assert.equal(replies.some((m) => m.id === 1), false);
});

test("`rolelock mcp` takes no options; the MCP module imports nothing that opens a socket", async () => {
  let err = "";
  const code = await main(["mcp", "--root", "/"], { stderr: { write: (s) => void (err += s) }, stdout: { write() {} } });
  assert.equal(code, 3);
  assert.ok(err.includes("takes no options"));
  const src = fs.readFileSync(path.join(HERE, "..", "src", "mcp.mjs"), "utf8").replace(/\r\n/g, "\n");
  const imports = [...src.matchAll(/^import .* from "([^"]+)";$/gm)].map((m) => m[1]);
  assert.deepEqual(imports.sort(), ["./io/index.mjs", "node:fs", "node:os", "node:path", "node:string_decoder", "node:url"].sort());
});
