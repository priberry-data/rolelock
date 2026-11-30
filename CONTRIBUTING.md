# Contributing to Rolelock

Thanks for helping. Rolelock reads other people's code to find holes, so we hold it to a few strict rules.

## Ground rules

- **Never run anything from a scanned project.** No `child_process`, `eval`, `new Function`, dynamic `import()` or
  network calls in `src/`. `src/core` never touches the file system. A test (`test/static.test.mjs`) enforces this.
- **A gap must end NOT CHECKED, never CLEAR.** If your code can't read something, record it so the verdict becomes
  NOT CHECKED, naming the file and line. Never return "no findings" for something you didn't read.
- **Treat scanned text as hostile.** No regex with nested quantifiers on repo text. Cap sizes. Key repo-chosen names
  with `Map` or `Object.create(null)`. Never put code, comments or secret values in output.
- **Fake data only** in tests and fixtures: `example.invalid` emails, keys that are obviously fake and don't match
  real key formats. Build fake keys at run time (see `test/helpers.mjs`), never store them in files.
- **Plain English** in everything a user reads: short sentences, no jargon where a plain word works.
- **Dependencies:** exact versions, at least two weeks old, no install scripts. The package has no runtime
  dependencies: anything the engine uses is bundled into `cli/dist/`. A new bundled dependency needs a very good
  reason, written in the README.

## Layout

- `cli/src/core/`: the engine (pure). `sql/` for Postgres, `ts/` for edge functions, `rules/` for the checks.
- `cli/src/io/`: the folder walker and the outputs. `cli/src/mcp.mjs`: the MCP server.
- `cli/bin/rolelock.mjs`: the CLI. `cli/scripts/`: the Action step, the HTML report, the build, the dist and package
  checks.
- `cli/dist/`: the bundle the npm package and the Action run, generated from `bin/` and `src/` by `npm run build`.
  Never edit it by hand; rebuild it and commit it with the source change.
- `cli/test/`: tests, with fixtures under `test/fixtures/`. `demo/`: three fake apps.
- Rule authors: read [cli/docs/CONTRACT.md](cli/docs/CONTRACT.md). Each check's owner edits only its rule file and
  its own test file.

## Before you open a pull request

```bash
cd cli
npm ci --ignore-scripts
npm test
npm run build           # if you changed bin/ or src/; commit dist/ with it
npm run check:dist      # dist/ matches a fresh build and gives the same output as src/
npm run coverage:core   # fails under 80% of lines in src/core
```

You need Node 22.18 or later, or 24.11 or later, for both Rolelock and its tests. The parser (Babel 8) requires it.

CI runs the tests on Mac, Windows and Linux, plus Semgrep, CodeQL, gitleaks, npm audit, OSV-Scanner, Trivy,
Checkov and zizmor. Workflows pin every action to a full commit hash and every tool image by digest. Keep it that
way.

## Changing a rule

- New shapes start at "possible" and medium. A shape may claim "likely" (and so block) only after it is measured at
  80% or better on at least 15 examples from a held-out set. Don't raise a shape's confidence in a pull request
  without that measurement.
- Add at least three cases that should find something and three that shouldn't, for every shape.
- Fix prompts are fixed templates. They must never suggest switching RLS off, putting the secret key in client
  code, loosening a policy, or `verify_jwt = false` without user auth in the code.

## Security problems

Please don't open a public issue. See [SECURITY.md](SECURITY.md).

## License

By contributing you agree your work is licensed under Apache-2.0, like the rest of Rolelock.
