# Rolelock quickstart

Five minutes, on Mac, Windows or Linux. You need Node 22.18 or later (or Node 24.11 or later).

## 1. Scan your project

Run it from outside your project, pointing at the folder that holds `supabase/`:

```bash
npx rolelock@0.1.0 /path/to/your-app
```

On Windows, the same in PowerShell:

```powershell
npx rolelock@0.1.0 C:\path\to\your-app
```

Always type the exact version. Running it from outside the project means a copy installed inside the folder you scan
can't stand in for it.

You get one of five verdicts:
- **CLEAR**: no findings, and nothing privileged to check in the files read. It doesn't mean no hole: check the list of what no file scan can see.
- **NOTHING FOUND**: no findings in the places that could have a hole. Rolelock lists them; review each one.
- **FINDINGS**: findings to review. None block yet.
- **NOT CHECKED**: part of the project couldn't be read, so nothing is cleared. Each item says which file and line.
- **BLOCKED**: a serious, likely finding. Fix it before you deploy.

If a check is switched off in the build you have, the scan ends NOT CHECKED with "This check isn't built yet".
That is on purpose: Rolelock never says CLEAR for a check it hasn't run.

## 2. Fix a finding

Each finding has a fix prompt. Paste it into your coding agent (Claude Code, Cursor, Codex). The prompt asks for
a new migration and never for switching Row Level Security off. Read the diff, run `supabase db push` yourself,
then scan again.

## 3. Try the demo

Three made-up apps live in [demo/](demo/README.md). From a clone of this repository:

```bash
npx rolelock@0.1.0 demo/clinic-booking
npx rolelock@0.1.0 demo/clinic-booking-fixed
npx rolelock@0.1.0 demo/loyalty-tricky
```

Or, with Docker, get an HTML report of all three:

```bash
docker compose up
```

Open http://127.0.0.1:8088/. The page is served on this computer only. Stop it with Ctrl+C.

## 4. Use it from your agent or CI

- **MCP:** add `{"command": "npx", "args": ["-y", "rolelock@0.1.0", "mcp"]}` to your agent's MCP
  servers, started from your project folder. The tool is `rolelock_scan`.
- **Agent skill:** copy `cli/skill/rolelock/` into your agent's skills folder.
- **GitHub Action:** see "GitHub Action" in [README.md](README.md). Pin it to a full commit hash.

## From a checkout

```bash
cd rolelock/cli
npm ci --ignore-scripts
node bin/rolelock.mjs /path/to/your-app
```

`--ignore-scripts` means nothing runs at install.
