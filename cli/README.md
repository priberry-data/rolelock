# Rolelock

Rolelock finds two holes in Supabase apps:

1. A signed-in user can raise their own role, admin flag, plan, credits or approval.
2. An edge function uses the secret key with an id taken from the request, not tied to the caller.

It reads your `supabase/` folder on your computer. It never runs your code, and it sends nothing anywhere.

```
rolelock [folder] [--json | --sarif] [--fail-on low|medium|high|critical] [--no-default-grants]
rolelock mcp      # stdio MCP server with one read-only tool, rolelock_scan
```

```
npx rolelock@0.1.0 /path/to/your-app
```

Always with the exact version, and from outside the project you scan. The package is one file plus the parser's
`.wasm`, with no dependencies.

| exit | verdict | meaning |
|---|---|---|
| 0 | CLEAR | no findings, every file was read, and nothing privileged to check |
| 0 | NOTHING FOUND | no findings, every file was read; the places that could have a hole are listed for review |
| 0 | FINDINGS | findings to review; none block |
| 1 | BLOCKED | a likely finding at or above `--fail-on` (default high) |
| 2 | NOT CHECKED | part of the project couldn't be read, so nothing is cleared |
| 3 | usage error | unknown flag or bad value |

Run it from outside the project. A copy installed inside the folder it scans could have been changed by that
project.

Checked a finding yourself and it's fine? Add its id and a reason to `.launch-blockers-ignore`:

```
rolelock:b:0123456789abcdef  the guard trigger in 2024_lock_role.sql blocks this
```

## Status

Each check has a `ready` flag in its rule file. Until a check sets it, Rolelock reports that check as NOT
CHECKED, never CLEAR. Rule authors: see [docs/CONTRACT.md](docs/CONTRACT.md).

## Layout

- `src/core/`: the pure engine. Files in, a result out. No disk, no network.
  - `sql/`: Postgres parsing (libpg-query WASM, hash-checked), the migration state model, PL/pgSQL, derived maps.
  - `ts/`: edge-function parsing (Babel), imports, scopes, per-value taint.
  - `rules/`: one file per check.
- `src/io/`: the safe folder walker, ignore file, parser loading, text, JSON and SARIF output.
- `src/mcp.mjs`: the stdio MCP server (one read-only tool, `rolelock_scan`, path only).
- `bin/rolelock.mjs`: the CLI (source).
- `dist/`: what the npm package ships, built from `bin/` and `src/` by `npm run build`: `rolelock.mjs` (one file, our
  code plus the three parsers), `libpg-query.wasm` (the parser, SHA-256 checked at load) and
  `THIRD-PARTY-NOTICES.txt`. It is kept in git so the GitHub Action runs with no install.
- `action.yml` and `scripts/action-run.mjs`: the GitHub Action (not in the npm package).
- `skill/rolelock/SKILL.md`: instructions for a coding agent (not in the npm package).
- `scripts/report-html.mjs`: a static HTML report from `--json` output, used by the demo (not in the npm package).
- `scripts/build.mjs` and `scripts/check-dist.mjs`: build `dist/`, and prove it matches a fresh build of `src/` and
  gives the same output on every fixture and demo when run from a folder with no `node_modules`.
- `scripts/check-pack.mjs`: CI check that the packed files match an allowlist, with no runtime dependencies and no
  install scripts.

## Dependencies

No runtime dependencies: installing the package resolves nothing from npm. Three parsers are bundled into
`dist/rolelock.mjs`; they are dev dependencies, pinned exactly, each at least two weeks old, none with install scripts:

- `libpg-query` 18.2.4: the real Postgres 18 parser, as WebAssembly. Its bytes are SHA-256 checked before loading.
- `@babel/parser` 8.1.2: parses TypeScript and JavaScript edge functions.
- `smol-toml` 1.9.1: reads `supabase/config.toml`.

Transitive versions are pinned with `overrides` and `package-lock.json`. The bundler, `esbuild` 0.28.2, is a pinned
dev dependency too. It has an install script, which `npm ci --ignore-scripts` skips; esbuild runs without it.

## Develop

```
npm ci --ignore-scripts
npm test
npm run build           # after changing bin/ or src/: rebuilds dist/ (commit it with the change)
npm run check:dist      # dist/ matches a fresh build and gives src/'s output on every fixture and demo
npm run coverage        # whole of src/
npm run coverage:core   # the CI gate: fails under 80% of lines in src/core
```

Node 22.18 or later, or 24.11 or later (the parser, Babel 8, requires it).

See the product docs one folder up: `../README.md`, `../QUICKSTART.md`, `../SECURITY.md`.

Apache-2.0. Copyright 2026 Priberry.
