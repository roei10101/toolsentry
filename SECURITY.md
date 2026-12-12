# Security policy

toolsentry is a security tool, so reports of ways to slip a malicious tool
definition past it are especially welcome.

## Supported versions

Only the latest release and the `main` branch receive fixes.

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability. Report it
privately through GitHub's
[private vulnerability reporting](https://github.com/roei10101/toolsentry/security/advisories/new)
("Report a vulnerability" on the Security tab).

Useful details:

- the toolsentry version (`toolsentry -version`) and the flags you ran it with;
- a minimal tool definition (JSON) that reproduces the problem;
- what you expected and what happened.

You can expect an acknowledgement within a week. Once a fix is released, the
advisory is published with credit to the reporter unless you prefer otherwise.

## What counts as a vulnerability

In scope:

- a crash, hang or unbounded memory use caused by an input file;
- output that can be abused downstream, such as SARIF or text output that
  injects terminal escape sequences or breaks out of its JSON structure;
- a bypass of a rule that the README says it covers, for example hidden
  Unicode in a field the README lists as scanned.

The rules are heuristics, and new phrasings that evade them are expected.
Those are welcome as regular issues with the example attached, unless the
evasion works against a whole class of input (for example, every nested
schema field), in which case please report it privately.
