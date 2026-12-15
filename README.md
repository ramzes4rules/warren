# warren

SSH library for Go: client, SFTP, SCP, port forwarding (-L/-R/-D), SSH agent
and interactive PTY sessions that keep full-screen TUI programs (htop, mc,
vim, tmux) working on Linux, Windows and macOS.

> Status: early development. Stages 2 (client core), 3 (terminal), 4
> (tunnels) and 5 (SFTP, SCP) are done: connections, authentication
> (including GSSAPI), host keys, agent, ssh_config, jump hosts, reconnecting
> pool, FIPS 140-3 mode, PTY sessions for GUI emulators and the local
> console, asciicast recording, a headless VT emulator, -L/-R/-D forwarding
> over TCP and Unix sockets, OpenTelemetry metrics, an SFTP client with the
> OpenSSH extensions, resumable verified transfers and Windows paths, and a
> hardened SCP client. The API is not stable yet.

- Go 1.27.5 or later, `CGO_ENABLED=0`
- Linux, Windows 10 1809+ / Server 2019+, macOS 13+; amd64 and arm64
- Algorithm profiles: modern (post-quantum mlkem768x25519-sha256 by default),
  compat, FIPS 140-3
- Authentication: password, keyboard-interactive, public keys, OpenSSH
  certificates, agent, FIDO/sk keys, GSSAPI/Kerberos

## Install

```sh
go get github.com/ramzes4rules/warren@latest
```

Start with the [user guide](docs/guide.md): connecting, host keys,
authentication, commands, terminals, tunnels, SFTP/SCP, reconnecting
connections, FIPS, errors and troubleshooting, compatibility. Every package
is documented in godoc with examples.

## Layout

| Path | Purpose |
| --- | --- |
| `ssh` | Public facade: `Dial`, `Client`, `Session`, options, errors |
| `ssh/algo` | Algorithm profiles: modern, compat, FIPS |
| `ssh/keys` | Public keys, signers, certificates |
| `ssh/auth`, `ssh/auth/gssapi` | Authentication methods |
| `ssh/hostkey` | known_hosts, TOFU, pinning |
| `ssh/config` | `~/.ssh/config` parser |
| `ssh/terminal` | PTY sessions: `Open` for GUI emulators, `Run` for the local console |
| `ssh/forward` | -L, -R, -D (SOCKS5), Unix sockets; limits, idle timeouts, stats |
| `ssh/sftp` | SFTP v3 client, OpenSSH extensions; pipelined, resumable, verified transfers; `fs.FS` |
| `ssh/scp` | SCP for hosts without SFTP; names from the server are checked |
| `ssh/agent` | SSH agent on all three OSes |
| `ssh/pool` | Shared connections, keepalive, reconnect |
| `ssh/observe` | slog, OpenTelemetry, audit events, session recording |
| `vt` | Separate module: headless VT emulator (previews, recordings, tests) |
| `otel` | Separate module: OpenTelemetry metrics from `ssh/observe` events |
| `tuitest` | Separate module: TUI acceptance tests (htop, mc, vim, tmux, less, nano) |
| `cmd/wssh` | Interactive test client: shell, mc, htop over the library |
| `internal/xssh` | Fork of golang.org/x/crypto/ssh (upstream + `patches/xssh`) |
| `internal/testserver` | In-process SSH server for unit tests |
| `internal/interop` | Tests against the `testenv` servers |
| `testenv` | Interoperability test servers (OpenSSH 9/10, Fedora, Dropbear, legacy, MIT Kerberos, Active Directory) |
| `docs` | User guide, API overview, migration guide |

## Development

```sh
make check          # build, vet, staticcheck, tests, fork verification
make fips           # tests in FIPS 140-3 mode
make interop-up     # start test servers (podman or docker)
make interop        # run interoperability tests
make interop-fips    # the same in FIPS 140-only mode
make interop-bench   # SFTP throughput vs OpenSSH sftp, 1 Gbit/s, 10 ms RTT
make tui             # full-screen programs over ssh/terminal (TUIFLAGS=-update)
make interop-down
make fuzz            # fuzz the parsers (FUZZTIME=30s each)
```

## Try it

`cmd/wssh` is a small interactive client on top of the library, with the
`ssh` command's syntax: it reads `~/.ssh/config`, uses the agent, asks for
passwords and new host keys on the terminal.

```sh
go run ./cmd/wssh user@host          # login shell
go run ./cmd/wssh -p 2222 user@host mc
go run ./cmd/wssh -J bastion user@host htop
```

Prebuilt `wssh` binaries for Linux, Windows and macOS are attached to each
[release](https://github.com/ramzes4rules/warren/releases).

## Example

```go
cfg, _ := config.Load()
client, err := ssh.DialConfig(ctx, "myhost", cfg) // ~/.ssh/config, known_hosts, agent
if err != nil {
	return err
}
defer client.Close()
out, err := client.Run(ctx, "uname -a")

// Interactive shell on the local console, like the ssh command:
err = terminal.Run(ctx, client)

// ssh -L 5432:db.internal:5432
listen, target, _ := forward.ParseLocal("5432:db.internal:5432")
tunnel, err := forward.Local(ctx, client, listen, target)

// SFTP: resume an interrupted upload, check SHA-256 afterwards.
files, err := sftp.NewClient(ctx, client)
res, err := files.Upload(ctx, "build.tar", "/srv/in/build.tar",
	sftp.WithResume(), sftp.WithVerify(sftp.VerifyAuto))
```

Coming from `golang.org/x/crypto/ssh` or `github.com/pkg/sftp`: see the
[migration guide](docs/migration.md).

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
Releases are signed with Sigstore and carry an SPDX SBOM.

## License

Apache-2.0. `internal/xssh` is derived from golang.org/x/crypto (BSD-3-Clause);
see [NOTICE](NOTICE).
