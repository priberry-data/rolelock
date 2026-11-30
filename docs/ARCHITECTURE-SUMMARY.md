# Rolelock architecture, short version

The full design, the product rules and the threat model are internal documents for now. This page is the map.

## One engine, files in, result out

```
your folder ──> src/io (walk, read safely) ──> src/core (pure) ──> result ──> text | JSON | SARIF | MCP | Action
```

- **`src/core`** takes a list of `{path, text}` and returns a result. It never touches the disk or the network,
  and keeps no state between runs. The same engine could later run anywhere that can hand it files.
- **`src/io`** walks the folder: regular files only, symlinks and junctions never followed, caps on file count and
  size, UNC and device paths refused. It reads only `supabase/` files, deploy scripts next to them, and the ignore
  file. It renders text, JSON and SARIF, stripping control and bidirectional characters from repo text.
- **`bin/rolelock.mjs`** is the CLI. **`src/mcp.mjs`** is the stdio MCP server. **`action.yml`** with
  `scripts/action-run.mjs` is the GitHub Action.

## How the engine reads a project

1. **SQL** is parsed with the real Postgres 18 parser (`libpg-query`, WebAssembly, SHA-256 checked before it
   loads). No regex reads SQL.
2. **Migrations are replayed into a model**, in the order the Supabase CLI applies them: tables, columns, grants,
   policies, triggers, functions, views and execute grants. `DO` blocks and function bodies are parsed as
   PL/pgSQL. A statement whose effect can't be read makes the result NOT CHECKED. A migration that would fail live
   gets a "before" model, because Postgres rolls that file back.
3. **Edge functions** are parsed with Babel (no error recovery). Rolelock follows imports inside `supabase/`, finds
   clients made with the secret key, and tracks each request value to where it reaches the database.
4. **Rules** (`src/core/rules/`) turn the model into candidates. Check B looks for privileged columns a user can
   write and something trusts. Check C looks for secret-key database calls driven by request values with no tie to
   the caller. Each rule has a shape table that caps how sure it may claim to be.
5. **The verdict** is BLOCKED, FINDINGS, CLEAR or NOT CHECKED. Outside signals may only add or raise findings.
   Only a written ignore line can take one out of the verdict, and it is still listed.

## Rules that keep it honest

- CLEAR only with zero findings and a complete read. A check that isn't built is NOT CHECKED, never CLEAR.
- Nothing from a scanned project is run, imported or evaluated. No network at runtime, no telemetry.
- Output never carries code, comments or secret values. Names enter fix prompts only if they look like plain
  identifiers.
- No rule blocks until its shape is measured on a held-out set.

## What is not built yet

The `dist/` hash manifest (the bundle itself is built: `cli/dist/`), `rolelock verify-guard`, the Launch Blockers guard
integration, replay (`rolelock confirm`), the synthetic and hostile test corpora under `test/cases` and
`test/hostile`, and a time and memory budget per scan.
