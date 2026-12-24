# Rolelock

**Can your users raise their own role? Rolelock reads your Supabase project for two holes: users who can raise their own role, and edge functions that act on a user id the request picked.**

> **Version 0.1.3.** Checks B and C will keep improving. Each check has an on switch in its rule
> file; a check that is switched off is reported as NOT CHECKED, never CLEAR.

Rolelock reads the `supabase/` folder on your computer: migrations, database functions, edge functions and
config. It never runs your code, never connects to your database, and sends nothing anywhere. No account, no
Docker, no telemetry.

## What it finds

**B. A signed-in user can raise their own role, admin flag, plan, credits or approval.**
Example: `profiles.role` sits in a table users may update (their own row), and a policy or an `is_admin()`
function trusts it. Anyone who signs up can set `role = 'admin'` and read everything the admins can. Rolelock
follows every way a user can write that column: a direct update, sign-up metadata copied by a trigger, an
owner-rights function, an updatable view, delete-and-insert again, and an edge function that writes a request
value into it.

**C. An edge function uses the secret key with an id taken from the request.**
Example: a `refund-order` function creates a client with `SUPABASE_SERVICE_ROLE_KEY`, reads `orderId` from the
request body, and updates that order. The secret key skips every database rule, so anyone who can call the
function can refund anyone's order. Rolelock checks each value that reaches the database for a tie to the
caller: their id from the sign-in token, filtered in the same query, or an ownership check that stops first.

Check A (cross-user reads) is not in this version. For tables anyone can read on your live app, run Greenlit with
`--mine`.

## Why these two

Both holes come from code that looks fine one piece at a time. The update policy only lets users edit their own
row, but that row holds the column a policy or function trusts for their role. The edge function only changes the
row it was asked to change, but it uses the secret key, which skips every database rule, and the request chose
the row. Code generators write both patterns often, and both pass a quick review.

We found both in a study of public apps built with AI tools. The study is published separately, after the app
owners and Supabase have been told. Rolelock itself ships with rule names and fix prompts, and no study numbers.

## Run it

```bash
npx rolelock@0.1.3 /path/to/your-app
```

Always pin the exact version, and run it from outside the project you scan, so a copy installed inside that project
can't stand in for it. npm's `min-release-age` setting gives a bad release time to be pulled before it reaches you.

The package is one file plus the parser's `.wasm`, with no dependencies. To run from a checkout instead:
`node /path/to/rolelock/cli/dist/rolelock.mjs /path/to/your-app`, or from the source:
`cd rolelock/cli && npm ci --ignore-scripts`, then `node bin/rolelock.mjs /path/to/your-app`.

**See it on three fake apps** (needs Docker), from this folder:

```bash
docker compose up
```

Then open http://127.0.0.1:8088/. See [demo/README.md](demo/README.md) for what each app shows. More in
[QUICKSTART.md](QUICKSTART.md).

## Options

```
rolelock [folder] [--json | --sarif] [--fail-on low|medium|high|critical] [--no-default-grants]
rolelock mcp
```

- `--json`: the full result, including the fix prompts and what was read.
- `--sarif`: SARIF 2.1.0 for GitHub code scanning.
- `--fail-on <level>`: block at this severity or above (default high). It still needs a likely or confirmed
  finding, and no rule is likely yet.
- `--no-default-grants`: don't assume Supabase's old default table grants. Findings that depend on them stay at
  "possible" with a note. This flag never makes a result CLEAR.
- `rolelock mcp`: runs the MCP server (below).

## Verdicts and exit codes

| Verdict | When | Exit |
|---|---|---|
| **BLOCKED** | An unignored finding is high or critical and likely or confirmed | 1 |
| **NOT CHECKED** | Part of the project couldn't be read, whatever else was found | 2 |
| **FINDINGS** | At least one unignored finding, none blocking, and everything was read | 0 |
| **NOTHING FOUND** | No finding, everything was read, and there are places that could have a hole: Rolelock found none in them and lists them for you to review | 0 |
| **CLEAR** | No finding, everything was read, and nothing privileged to check: no edge function uses the secret key, and no privileged column is written by SQL, protected only by a guard, or open for users to set | 0 |
| usage error | Unknown option or bad value | 3 |

Rolelock is a finder, not a certifier. Neither quiet verdict says your app has no hole.

BLOCKED wins over NOT CHECKED: a known blocking hole is reported even when part of the read failed. NOT CHECKED
wins over FINDINGS, NOTHING FOUND and CLEAR. A CLEAR never rests on a guard: a privileged column that only a pin,
revoke or missing write policy protects is a place to review, so the verdict is NOTHING FOUND. NOTHING FOUND and
FINDINGS list the guards, revokes and pins they depend on, and ask you to confirm those migrations are applied
(`supabase migration list`).

**NOTHING FOUND** comes with a review list: every place that could have a hole (a privileged-column write, a call or
trigger that leads to one, a privileged column users may reach that only a guard protects, a call on the
secret-key client, the key handed on), with its file, line and what
Rolelock found there, in lines like these (from a real run):

```
  - supabase/functions/delete-account/index.ts:23  an edge function call with the secret key (delete-account: auth.admin.deleteUser): no hole found: the row is the caller's own
  - supabase/migrations/20250110120000_profiles.sql:53  a privileged column users may reach (public.profiles.role): no hole found: users may write other columns only
```

A place Rolelock read but couldn't prove reads "read, but Rolelock couldn't prove it (...)" with the reason and a fix
hint. "We found no hole here; we can't prove there is none." The JSON has the same list as `touchPoints`
with `touchPointCount`, and SARIF carries it as notes.

Rolelock says NOT CHECKED, instead of guessing, when part of the project couldn't be read:
- a `DO` block or `EXECUTE` whose effect it can't read (a loop that grants, creates policies or drops guards);
- a migration statement or file it can't parse, or a database function body it can't read (including other
  languages);
- invisible bidirectional text, or a name that mixes Latin with look-alike letters;
- an edge function that touches the secret key but goes past a reading limit (an import outside `supabase/`, a
  remote helper, a budget or depth cut);
- migrations whose order can't be known, or a table the files never create;
- a file over the size caps, a symlink, or no `supabase/` folder at all;
- a check that isn't built yet.

## Fix prompts

Every finding comes with a prompt written for your coding agent. Prompts always ask for a new migration, never an
edit to an applied one. They never suggest switching RLS off, putting the secret key in client code, or loosening a
policy. Names from your repo enter a prompt only if they look like plain identifiers; anything else becomes a
placeholder. Your agent should still treat every name as data.

## Ignoring a finding

Checked a finding yourself and it's fine? Add its id and your reason to `.launch-blockers-ignore` (the file
Launch Blockers already uses):

```
rolelock:b:0123456789abcdef  the guard trigger in 20250110_lock_role.sql blocks this
```

One id per line, with a written reason. Wildcards are refused. Ignored findings are still listed. An id stops
matching when the code shape changes, so a new hole in the same place isn't hidden. Only a person should add these
lines, never an agent.

## Where it runs

- **CLI, JSON, SARIF:** on your computer. Mac, Windows and Linux, Node 22.18 or later.
- **MCP server:** `rolelock mcp` speaks stdio and opens no network port. One read-only tool, `rolelock_scan`,
  which takes only a `path`. It refuses folders outside the folder it was started in (or the workspace roots your
  editor declares), plus `~`, `..`, the disk root, your home folder and symlinked folders.

  ```json
  { "mcpServers": { "rolelock": { "command": "npx", "args": ["-y", "rolelock@0.1.3", "mcp"] } } }
  ```
- **Agent skill:** [cli/skill/rolelock/SKILL.md](cli/skill/rolelock/SKILL.md) tells a coding agent how to run Rolelock,
  explain each verdict, and apply the fix prompts without breaking the house rules.
- **Claude Code plugin:** `/plugin marketplace add priberry-data/crumplelab`, then `/plugin install rolelock@priberry`.
  It adds the skill above. The same marketplace has Priberry's other tools and a `priberry` skill that picks the
  right one for your question.
- **GitHub Action:** [cli/action.yml](cli/action.yml), on your own runner.

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # only for the SARIF upload
jobs:
  rolelock:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@<full commit hash>
      - uses: priberry-data/rolelock/cli@<full commit hash>   # pin a commit, never a tag
```

- **Public repos stay quiet by default.** Anyone signed in to GitHub can read a public repo's logs and pull-request
  annotations. So on a public repo (or when visibility is unknown) the log shows counts and finding ids only, and
  pull-request runs upload no SARIF. Pushes to the default branch upload SARIF, whose alert list needs write
  access. `public-repo-details: true` turns this off.
- **NOT CHECKED fails the job** by default. `fail-on-not-checked: false` lets it pass, and the log says it's off.
- **On pull requests only the base branch's ignore file counts.** Lines the pull request adds are listed as
  "proposed suppressions" and suppress nothing. This holds for every pull-request event and for merge queues. If
  the base branch can't be found, no ignore lines apply.
- **A `workflow_run` started by a pull request counts as a pull request.** Such workflows often check out the pull
  request's code, so the same rule applies: only the base branch's ignore file, taken from the one pull request in
  the event. A `workflow_run` started by a push, a schedule or a manual run counts as a push.
- **Only pushes, schedules and manual runs trust the checked-out ignore file.** Every other event counts as a pull
  request, including `issue_comment` (chat-ops such as a "/rolelock" comment), `check_suite`, `check_run` and
  `repository_dispatch`, which often check out a pull request's code. The base branch comes from the one pull request
  in the event when there is one; otherwise no ignore lines apply.
- **On pushes, the pushed branch's own ignore file counts.** On a branch other than your default one, anyone who
  can push there controls that file. Make the required check the one that runs on pull requests.
- Never run it on `pull_request_target`; it refuses to. For forks, use GitHub's setting that asks a maintainer to
  approve fork runs, and make the required check the one from your default-branch workflow.
- The Action installs nothing. It runs the bundle that sits in the action's folder (`cli/dist/rolelock.mjs`, which
  CI rebuilds from source and compares byte for byte) and the parser's `.wasm` next to it, SHA-256 checked.

A place Rolelock read but couldn't prove (a value it can't follow at a privileged write or a secret-key call) goes
on the NOTHING FOUND review list, not on NOT CHECKED. `docs/CONTRACT.md` §9 has the full table.

## Limits

Read these before trusting a CLEAR or a NOTHING FOUND.
- **No file scan sees the dashboard.** Changes made in the Supabase dashboard, which schemas are exposed, whether
  sign-up is on, your client code and code outside `supabase/` are not checked. For open tables on your live app,
  run Greenlit with `--mine`.
- **Migrations describe what was written, not what is applied.** Confirm with `supabase migration list`.
- **Default grants are assumed** (anon and authenticated get every privilege on new public tables) unless a
  migration revokes them. Newer projects may differ; see `--no-default-grants`.
- **No rule blocks yet.** Every shape starts at "possible", medium. A shape may block only after it is measured at
  80% or better on at least 15 examples from a held-out set.
- **Not in this version:** Check A (cross-user reads), replay against a local database, `rolelock verify-guard`,
  and a time and memory budget per scan (today there are fixed caps on file count, file
  size, nesting depth and work done).
- **Platforms:** Supabase only.

## Known limits

Rolelock reads code a generated app plausibly writes. It does not hunt deliberate evasion:
- a secret key built at run time where no text test can see it: from character codes, base64, or a remote config,
  and sent to a URL built the same way;
- a service key under an innocent env name;
- a decision on a column name held in a constant (`p[col]`), or on a row turned into a string and searched;
- NULL let through under a negation in a guard (`not exists (... and col = 'v')`, `case ... else true`,
  `is not false`);
- a network call reached through a name built at run time or `eval`;
- the other residual risks listed in `docs/SECURITY-REVIEW.md` (round 10 and "Residual risks").

## The Priberry lineup

Rolelock is one of Priberry's free, open-source tools. Each checks a different thing:
- **[Launch Blockers](https://github.com/priberry-data/launch-blockers)** (`launch-blockers`): the 19 ways AI-built apps
  leak their users' data, checked before you deploy, with a deploy guard for your coding agent. Rolelock is planned
  to run inside its guard; that needs a Launch Blockers release.
- **[Greenlit](https://github.com/priberry-data/greenlitlab)** (`greenlitlab`): grades a deployed app A to F for what a
  stranger can use against it, and with `--mine` counts which tables anyone can read. It catches tables left open
  to everyone; Rolelock catches users who can raise their own role and functions that trust a request id.
- **[Crumple](https://github.com/priberry-data/crumplelab)** (`crumplelab`): crash-tests your AI coding agent and checks
  its setup for things a repo can make run without asking.
- **[Tare](https://github.com/priberry-data/tarelab)** (`tarelab`): reads your coding agent's logs and shows where the
  tokens and money went.
- **[MarkOS](https://markos.priberry.com)**: an AI exec team on your own computer. `git clone https://github.com/priberry-data/markos && cd markos && ./install.sh`

## Privacy

Rolelock reads files and prints a result. It has no telemetry and makes no network calls. Findings go wherever you
or your agent send them.

## License

Apache-2.0. Copyright 2026 Priberry. Security reports: [SECURITY.md](SECURITY.md). Contributing:
[CONTRIBUTING.md](CONTRIBUTING.md). How it works: [docs/ARCHITECTURE-SUMMARY.md](docs/ARCHITECTURE-SUMMARY.md).
