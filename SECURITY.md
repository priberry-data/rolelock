# Security policy

Rolelock is a security tool, so a bug that makes it say CLEAR when it shouldn't is a security bug. We want to hear
about it.

## How to report

Please report privately. Don't open a public issue for a security problem.

- Report through this repository's Security tab ("Report a vulnerability"), which uses GitHub private vulnerability
  reporting. See also [priberry.com/security](https://priberry.com/security/).

Please include what you ran (version, command, operating system), what happened, and what you expected. A small
made-up project that shows the problem helps most. Please don't send real customer data, real keys or someone
else's code.

## What's in scope

- **A false CLEAR or false FINDINGS:** a project with a real B or C hole, or a part Rolelock couldn't read, that
  Rolelock reports as CLEAR (or FINDINGS when it should be NOT CHECKED).
- **Hostile projects:** a scanned folder that makes Rolelock run code, read files outside the folder, follow a
  symlink, hang or crash, or put text from the scanned files into its output where it shouldn't (including secret
  values, code or instructions that reach a fix prompt).
- **The MCP server:** a way to make `rolelock_scan` read outside its allowed folders, open a network connection,
  or accept options other than `path`.
- **The GitHub Action:** a way for a pull request to hide findings, apply its own ignore lines, leak finding
  details on a public repo, or run with more permissions than it documents.
- **The package and release:** anything that would let a published version differ from the source, or run code at
  install time.

## What's out of scope

- Holes in apps that Rolelock finds. Please report those to the app's owner, not to us.
- Findings Rolelock misses because they live outside `supabase/`, in the Supabase dashboard, or in client code.
  Those are documented limits. A missed shape inside `supabase/` is welcome as an ordinary issue.
- Reports from automated scanners with no working example.
- Social engineering, physical attacks, and denial of service against Priberry's websites.

## Response times (targets, not promises)

We are a small team, so these are targets:
- First reply within **3 business days**.
- An assessment (confirmed or not, and how serious) within **10 business days**.
- A fix or a documented workaround for a confirmed serious issue within **30 days**, sooner for a false CLEAR.

We'll keep you posted, and credit you in the release notes if you'd like.

## Safe harbor

If you act in good faith under this policy, we won't pursue legal action against you, and we'll treat your
research as authorized. Good faith means:
- you test against your own projects, your own copies of Rolelock, or made-up projects;
- you don't access, change or keep anyone else's data, and you stop as soon as you've shown the problem;
- you give us a reasonable time to fix it before telling anyone else.

This covers Rolelock itself. It doesn't authorize testing anyone else's app or Priberry's hosted services.

## Bounty

There's no bug bounty yet. We say thank you and give credit.

## Supported versions

Only the latest published version is supported.
