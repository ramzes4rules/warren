# Contributing

## Requirements

- Go 1.27.5+ (the latest two Go releases are supported)
- `CGO_ENABLED=0`: no cgo, anywhere
- Dependencies: MIT, BSD or Apache-2.0 only. AGPL projects (SFTPGo, Teleport)
  may be read for ideas, never copied.

## Before a pull request

```sh
make check
```

It runs build, `go vet`, staticcheck, tests with `-race`, and
`scripts/xssh-sync.sh --verify`.

## API rules

See [docs/api.md](docs/api.md). In short: `context.Context` on
every blocking call, `io.Reader`/`io.Writer`, functional options, no global
state, typed errors. Experimental APIs go into `x/` packages.

## Changing the x/crypto fork

`internal/xssh` is generated: upstream golang.org/x/crypto/ssh plus the
patches in `patches/xssh`. Do not edit it without a patch:

1. Edit files in `internal/xssh`.
2. `git diff -- internal/xssh > patches/xssh/NNNN-short-name.patch`
3. `scripts/xssh-sync.sh --verify`
4. Send the change upstream (https://go.dev/doc/contribute) and link the CL
   in the patch header. Keep the number of patches minimal.

To update upstream: `scripts/xssh-sync.sh vX.Y.Z`. A weekly CI job does this
automatically and opens a pull request.

## Commits

One logical change per commit; the message explains why.
