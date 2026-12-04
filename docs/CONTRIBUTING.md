# Contributing

Thanks for helping. lockswap is a small, dependency-free project and wants to stay that way.

## Ground rules

- Standard library only. No third-party modules in the library or CLI.
- Anything that touches the file format, key handling or migration needs a test, including a failure-path test.
- Never log or print secrets. Passphrases come from environment variables, not flags.
- Keep migrations safe by default: atomic writes, verify before delete, nothing destructive without an explicit flag.

## Development

    git clone https://github.com/Mohamed2007Sarhan/lockswap
    cd lockswap
    go vet ./...
    go test -race ./...
    go test -run xxx -fuzz FuzzReadHeader -fuzztime 20s .
    go test -run xxx -fuzz FuzzDecrypt -fuzztime 20s .
    gofmt -l .      # must print nothing

Go 1.24 or newer.

## Pull requests

1. Open an issue first for anything large or format-related.
2. Branch, make the change, add tests, update `CHANGELOG.md` under `[Unreleased]`.
3. CI must pass on Linux, macOS and Windows.
4. Format changes that break old files need a new format version and a migration path.

## Releases (maintainers)

1. Update `Version` in `engine.go` and move the `[Unreleased]` notes to a new version in `CHANGELOG.md`.
2. Create a GitHub Release with tag `vX.Y.Z`. The `release` workflow checks that the tag matches `Version`,
   builds binaries, writes `SHA256SUMS`, attaches build provenance and uploads everything to the release.

## Security issues

See [SECURITY.md](SECURITY.md). Do not file them as public issues.
