# Contributing

New rules, false-positive reports and real-world poisoned tool definitions
are the most useful contributions. For a security problem in toolsentry
itself, please follow [SECURITY.md](SECURITY.md) instead.

## Development setup

You need Go 1.22 or newer and
[golangci-lint v2](https://golangci-lint.run/welcome/install/).

```bash
make lint    # gofmt, go vet and golangci-lint
make test    # race-enabled tests
make cover   # coverage summary
make web     # the WebAssembly playground, in web/dist
```

CI runs the same checks on Go 1.22 and the latest stable release.

## Adding or changing a rule

1. Implement `scan.Rule`, or add patterns to an existing `patternRule`, and
   register it in `internal/scan/rules.go`.
2. Add positive cases *and* negative cases: ordinary tool descriptions that
   must stay quiet. A rule that fires on normal tools gets disabled, which is
   worse than a rule that misses an edge case.
3. Write invisible characters in tests as escapes (`"​"`), never as raw
   characters; reviewers cannot see them.
4. Update the rules table in the README.

## Reporting a false positive or a miss

Open an issue with the smallest tool definition that shows the problem and
the output of `toolsentry -format json <file>`.

## Pull requests

- One change per pull request, one logical step per commit.
- Commit subjects are short and imperative ("Flag webhook URLs in parameter
  descriptions"); explain the why in the body when it is not obvious.
- Add a line to the *Unreleased* section of [CHANGELOG.md](CHANGELOG.md) for
  anything a user would notice.
