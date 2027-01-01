# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- TS001 reports terminal escape sequences and control characters. They can
  hide or overwrite a description in a command-line client while the model
  still reads all of it.
- TS006 decodes base64 and hex in descriptions and reports text that a
  reviewer would only see as noise.
- Prompts are scanned as well: `-exec`, `-url` and `-servers` read
  `prompts/list` from servers that declare prompts, and files may hold a
  `prompts` array. They are pinned with `-write-pins`, so the first scan
  with an older pin file reports them as not pinned (medium), and waived with
  `"prompt"` in the config file.

### Fixed

- An escape sequence inside a word no longer keeps the other rules from
  recognizing it.

## [0.8.0] - 2026-12-29

### Added

- `-format markdown` writes the findings as a table for job summaries and
  pull request comments. Scanned text is kept in code spans, so it cannot
  add links, images or mentions.
- `-servers mcp.json` scans the servers an MCP client is configured with, in
  one run: stdio, HTTP and HTTP+SSE, with environment variables expanded. Server names
  after the file select some of them.
- `-url` falls back to the older HTTP+SSE transport when the server does
  not accept Streamable HTTP. The message URL such a server names must be on
  the origin of its event stream.

### Changed

- The GitHub Action lists the findings in the job summary, not only their
  number.

### Fixed

- `-exec` and `-url` accept a server that answers `tools/list` with "method
  not found": its instructions are scanned instead of being dropped with an
  error.

## [0.7.0] - 2026-12-24

### Added

- Server instructions, the text a server returns from `initialize` and
  clients add to the system prompt, are scanned with `-exec`, `-url` and
  in files that hold an `instructions` string. TS005 reports instructions
  that name another server's tool.
- `-write-pins` records server instructions and `-pins` reports a change
  as high. With an existing pin file, a server that has instructions gets
  a medium finding until the pins are updated.

### Fixed

- `toolsentry -version` prints the module version when installed with
  `go install`, instead of `dev`.

## [0.6.0] - 2026-12-23

### Added

- A composite GitHub Action (`action.yml`) that scans manifests, uploads
  the SARIF report to code scanning and fails the job on findings at or
  above `fail-on`.
- A pre-commit hook (`.pre-commit-hooks.yaml`) for saved tool lists.
- Findings in files carry a line number: `(line N)` in the text report,
  `line` in JSON and `region.startLine` in SARIF, so code scanning
  annotates the offending line instead of the top of the manifest.

## [0.5.0] - 2026-12-20

### Added

- `-url URL` scans a remote MCP server over the Streamable HTTP transport:
  JSON or SSE answers, `Mcp-Session-Id` and `MCP-Protocol-Version`
  headers, and a `DELETE` to end the session. `-header 'Name: value'`
  adds request headers such as an Authorization token. SARIF results for
  remote servers carry only a logical location, like `-exec` ones.
- TS008 `misleading-annotations` checks a tool's behaviour hints against
  its name and description: `readOnlyHint` on a tool that deletes or runs
  code is high, on one that writes or sends is medium, and
  `destructiveHint: false` on a destructive tool is medium.
- Tool annotations are parsed, and the annotation title is scanned by the
  text rules like the tool's own title.

### Changed

- `-list-rules` prints the rules in ID order with aligned columns.
- Pin fingerprints now include tool annotations, so changing only a
  behaviour hint is reported by TS007. Tools without annotations hash as
  before; pins for tools that have annotations need to be written again
  once with `-write-pins`.

## [0.4.0] - 2026-12-18

### Added

- `-write-pins FILE` records a SHA-256 fingerprint of every scanned tool
  (name, title, description, input schema), and `-pins FILE` enables
  TS007 `definition-drift`, which reports tools that changed since they
  were pinned (high) and tools that were never pinned (medium). This
  catches a server that swaps a reviewed tool for a poisoned one even
  when the new text trips no content rule.

## [0.3.0] - 2026-12-17

### Added

- `-exec -- <command>` starts an MCP server over stdio, lists its tools
  (following `nextCursor` pages) and scans them, so a server no longer has
  to be captured to a file first. `-timeout` bounds the exchange (default
  30s); the server is stopped afterwards and its stderr is shown when
  listing fails (#14).
- The text summary says "server(s)" for live scans, and SARIF results for
  live scans carry only a logical location, since a command line is not a
  file that code scanning can resolve.

## [0.2.0] - 2026-12-16

### Added

- Prebuilt binaries for Linux, macOS and Windows (amd64 and arm64) with
  SHA-256 checksums, attached to each GitHub release by GoReleaser (#17).
- TS005 reports look-alike tool names: names that match another tool's
  once Cyrillic and Greek homoglyphs, fullwidth forms, case and the
  separators `-` `.` `_` are folded, and names that mix Latin with
  look-alike Cyrillic or Greek letters (#15).
- `.toolsentry.json` config file, found in the working directory or
  passed with `-config`: URL allowlist for TS004, per-rule severity
  overrides and suppressions per tool and rule. Suppressed findings stay
  in JSON (`"suppressed": true`) and SARIF output and no longer fail the
  run (#13).

### Changed

- The playground moved to <https://toolsentry.roeiduenyas.dev>.
- The tool-shadowing rule (TS005) no longer slows down quadratically on
  large inputs: 500 tools now scan in about 25ms instead of 5s (#16).

## [0.1.0] - 2026-12-13

### Added

- Rules TS001-TS006: hidden Unicode, model directives, sensitive paths,
  exfiltration hints, tool shadowing and obfuscated text.
- Parsing of plain tool arrays, `tools/list` results and full JSON-RPC
  responses, including every `title` and `description` in input schemas.
- Text, JSON and SARIF 2.1.0 output; `-fail-on`, `-min-severity` and
  `-disable` flags.
- In-browser playground at <https://toolsentry.vercel.app>, running the same
  rules compiled to WebAssembly.

### Fixed

- Text reports escape control and bidi characters taken from scanned files,
  so a tool description cannot inject terminal escape sequences.
- A report file that cannot be written (`-o`) now exits with status 2
  instead of passing silently.

[Unreleased]: https://github.com/roei10101/toolsentry/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/roei10101/toolsentry/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/roei10101/toolsentry/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/roei10101/toolsentry/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/roei10101/toolsentry/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/roei10101/toolsentry/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/roei10101/toolsentry/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/roei10101/toolsentry/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/roei10101/toolsentry/releases/tag/v0.1.0
