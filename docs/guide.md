# warren user guide

How to do common things with warren. Every function is documented in
godoc (`go doc github.com/ramzes4rules/warren/ssh/...`), with examples in
each package. Coming from `golang.org/x/crypto/ssh` or `github.com/pkg/sftp`:
see [migration.md](migration.md).

- [Install](#install)
- [Connect](#connect)
- [Host keys](#host-keys)
- [Authentication](#authentication)
- [Run commands](#run-commands)
- [Interactive terminals](#interactive-terminals)
- [Port forwarding](#port-forwarding)
- [SFTP](#sftp)
- [SCP](#scp)
- [Long-lived connections](#long-lived-connections)
- [Algorithms, old devices and FIPS](#algorithms-old-devices-and-fips)
- [Logging, audit and metrics](#logging-audit-and-metrics)
- [Errors and troubleshooting](#errors-and-troubleshooting)
- [Compatibility](#compatibility)
- [Versions and security fixes](#versions-and-security-fixes)

## Install

```sh
go get github.com/ramzes4rules/warren@latest
```

Go 1.27.5 or later. No cgo: `CGO_ENABLED=0` builds work on Linux, Windows
and macOS, amd64 and arm64. Optional parts live in their own modules, so you
download them only when you import them:

```sh
go get github.com/ramzes4rules/warren/vt@latest    # headless terminal emulator
go get github.com/ramzes4rules/warren/otel@latest  # OpenTelemetry metrics
```

## Connect

The shortest way is to behave like the `ssh` command: read `~/.ssh/config`,
use the agent and `known_hosts`.

```go
cfg, err := config.Load() // ~/.ssh/config and the system ssh_config
if err != nil {
	return err
}
client, err := ssh.DialConfig(ctx, "myhost", cfg)
if err != nil {
	return err
}
defer client.Close()
```

`DialConfig` applies HostName, Port, User, IdentityFile, CertificateFile,
IdentityAgent, IdentitiesOnly, ProxyJump, known_hosts files,
StrictHostKeyChecking, algorithm lists, ServerAlive*, ConnectTimeout,
ForwardAgent and PreferredAuthentications. ProxyCommand is refused.
Options passed to `DialConfig` override the config.

Without a config file, give everything as options:

```go
client, err := ssh.Dial(ctx, "host.example:22",
	ssh.WithUser("deploy"),
	ssh.WithAuth(auth.PublicKeys(signer)),
	ssh.WithHostKeys(kh),
)
```

The context bounds the whole connection setup — TCP, key exchange,
authentication and any prompts — and does not affect the client afterwards.
There are no `Timeout` fields; use `context.WithTimeout`.

| Option | What it does |
| --- | --- |
| `WithUser(name)` | login name (default: the current OS user) |
| `WithAuth(methods...)` | authentication methods, tried in order |
| `WithHostKeys(v)` | host key verification (default: `~/.ssh/known_hosts`, unknown hosts rejected) |
| `WithAlgorithms(profile)` | `algo.Modern()` (default), `algo.Compat()`, `algo.FIPS()` |
| `WithJump(hops...)` | jump hosts (ProxyJump) |
| `WithKeepalive(interval, maxMissed)` | detect dead connections |
| `WithLimits(ssh.Limits{MaxChannels: n})` | cap concurrent sessions and tunnels |
| `WithDialer(d)` | your own TCP dialer (proxies, source address) |
| `WithObserver(o)`, `WithLogger(l)` | audit events, slog |
| `WithAgentForwarding(a)` | forward an agent to the server (ssh -A) |
| `WithBannerHandler(f)`, `WithClientVersion(v)` | pre-auth banner, version string |
| `WithHostKeyPrompt(f)`, `WithPassphrasePrompt(f)` | prompts used by `DialConfig` |

`*ssh.Client` is safe for concurrent use. `client.Info()` tells what was
negotiated (key exchange, ciphers, host key); `client.Wait()` and
`client.Done()` report when the connection ends.

## Host keys

Host key checking cannot be switched off. Choose a verifier:

```go
// known_hosts, like OpenSSH (hashed names, wildcards, @cert-authority, @revoked)
kh, err := hostkey.DefaultKnownHosts()

// ... and ask the user about hosts seen for the first time
kh = kh.WithHashedHosts(true).WithTOFU(func(ctx context.Context, host string, key keys.PublicKey) (bool, error) {
	return askUser(host, key.Fingerprint()), nil
})

// automation: accept exactly this key
v := hostkey.Pinned("SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU")
```

The TOFU callback runs only for unknown hosts. A key that differs from the
recorded one is always an error — a `*hostkey.HostKeyError` with
`Unknown == false` and the expected keys in `Want`. `KnownHosts` also puts
the algorithms of known keys first in the negotiation, as OpenSSH does, so a
host with several keys is not reported as changed.

## Authentication

```go
ssh.WithAuth(
	auth.Agent(a),                    // a, _ := agent.Dial(ctx)
	auth.PublicKeys(signer),          // signer, _ := keys.LoadIdentityFile(path, prompt)
	auth.KeyboardInteractive(answer), // one-time codes, PAM prompts
	auth.Password(pw),                // or auth.PasswordCallback(f)
)
```

- **Keys:** `keys.LoadIdentityFile` reads OpenSSH, PEM and PKCS#8 keys and
  attaches `<path>-cert.pub` when it exists; the passphrase callback runs
  only for encrypted keys. FIDO keys (`sk-ssh-ed25519@openssh.com`,
  `sk-ecdsa-…`) work through the agent.
- **Certificates:** `auth.Certificate(cert, key)` or `keys.NewCertSigner`.
- **Agent:** `agent.Dial(ctx)` finds `SSH_AUTH_SOCK` on Unix; on Windows the
  Win32-OpenSSH pipe, then Pageant. `agent.NewKeyring()` is an in-memory
  agent for forwarding keys you hold in the program.
- **Kerberos:** `gssapi.Method()` (package `ssh/auth/gssapi`) uses the
  ticket from `kinit` or, on Windows, the logon session. For services:
  `gssapi.WithCredentials(gssapi.Keytab(path, user, realm))`. Works with MIT
  Kerberos, FreeIPA and Active Directory. With Active Directory, give the
  user name as stored in the domain (letter case matters), or use a ticket
  from `kinit`.

Callbacks get the `Dial` context: a cancelled dial interrupts a waiting
prompt. A failed login is an `*ssh.AuthError` with the methods tried and the
methods the server still accepts. Secrets never appear in errors or events.

## Run commands

```go
out, err := client.Run(ctx, "uname -a") // stdout; one session per call
var ee *ssh.ExitError
if errors.As(err, &ee) {
	log.Printf("exit %d: %s", ee.Status, ee.Stderr) // the last 64 KiB of stderr
}
```

For streams, environment or signals use a session:

```go
sess, err := client.NewSession(ctx)
if err != nil {
	return err
}
defer sess.Close()
sess.Stdin = bytes.NewReader(input)
sess.Stdout, sess.Stderr = os.Stdout, os.Stderr
_ = sess.Setenv("LC_ALL", "C.UTF-8") // only if the server's AcceptEnv allows it
err = sess.Run(ctx, "sort | uniq -c")
```

The context passed to `Start`/`Run` covers the whole command: cancelling it
sends SIGKILL and closes the session, like `exec.CommandContext`. A
`*Session` is not safe for concurrent use (except `Signal`).

## Interactive terminals

On the local console, the way the `ssh` command does it:

```go
err := terminal.Run(ctx, client)                            // login shell
err = terminal.Run(ctx, client, terminal.WithCommand("htop")) // a program in a PTY
```

`Run` switches the console to raw mode and restores it on every exit
(errors, panics, SIGTERM), follows window resizes (SIGWINCH; Windows console
events) and passes every byte through untouched, so mc, htop, vim, tmux and
less work. The module includes a test client built this way:
`go run ./cmd/wssh user@host mc`.

In a GUI application that draws the screen itself:

```go
t, err := terminal.Open(ctx, client, terminal.WithSize(terminal.Size{Cols: 120, Rows: 40}))
go io.Copy(emulator, t.Stdout()) // feed your emulator
t.Stdin().Write(keystrokes)
t.Resize(terminal.Size{Cols: 160, Rows: 50})
err = t.Wait()
```

`terminal.WithRecorder(observe.NewAsciicast(file, observe.AsciicastOptions{}))`
records the session in asciicast v2 format (input is not recorded unless
`RecordInput` is set: it contains typed passwords). The separate module
`warren/vt` is a headless emulator for previews, tests and rendering
recordings.

## Port forwarding

```go
// ssh -L 5432:db.internal:5432
listen, target, _ := forward.ParseLocal("5432:db.internal:5432")
f, err := forward.Local(ctx, client, listen, target, forward.WithMaxConns(100))

// ssh -R 8080:localhost:3000
listen, target, _ = forward.ParseRemote("8080:localhost:3000")
f, err = forward.Remote(ctx, client, listen, target)

// ssh -D 1080 (SOCKS5)
socks, _ := forward.ParseDynamic("1080")
f, err = forward.Dynamic(ctx, client, socks)

defer f.Close()
log.Print(f.Addr(), f.Stats())
```

- Endpoints are TCP (`forward.TCP("host:port")`) or Unix sockets
  (`forward.Unix(path)`; on the server side an OpenSSH extension).
- Options: `WithMaxConns`, `WithIdleTimeout`, `WithDialTimeout` (default
  30 s), `WithObserver`, `WithLocalDialer`.
- Pass a `*pool.Conn` instead of the client and tunnels survive reconnects;
  remote listeners are re-created.
- Lower level: `client.DialContext(ctx, "tcp", addr)` returns a `net.Conn`
  through the server; `client.Listen(ctx, "tcp", addr)` a `net.Listener` on
  the server. A refused channel is an `*ssh.ChannelOpenError` with the
  reason.

## SFTP

```go
c, err := sftp.NewClient(ctx, client)
if err != nil {
	return err
}
defer c.Close()

// Files
f, err := c.Create(ctx, "report.csv")
_, err = io.Copy(f, src) // pipelined
err = f.Close()

// Transfers: resume, SHA-256 check, progress
res, err := c.Upload(ctx, "build.tar", "/srv/in/build.tar",
	sftp.WithResume(), sftp.WithVerify(sftp.VerifyAuto),
	sftp.WithProgress(func(p sftp.Progress) { fmt.Printf("\r%d/%d", p.Bytes, p.Total) }))
res, err = c.DownloadDir(ctx, "/var/log/app", "logs", sftp.WithPreserve())

// The remote tree as an fs.FS
matches, err := fs.Glob(c.FS(ctx, "/etc"), "*.conf")
```

- Path operations: `Stat`, `Lstat`, `ReadDir`, `Mkdir`, `MkdirAll`,
  `Remove`, `RemoveAll`, `Rename`, `PosixRename` (replaces atomically),
  `Symlink`, `ReadLink`, `Link`, `Chmod`, `Chown`, `Chtimes`, `Truncate`,
  `RealPath`, `HomeDir`, `ExpandPath` (`~`), `StatVFS`, `CopyFile`
  (server-side copy).
- `File` behaves like `*os.File` (`Read`, `Write`, `ReadAt`, `WriteAt`,
  `Seek`, `Stat`, `Sync`), and `io.Copy` in either direction keeps many
  requests in flight. Throughput is on par with OpenSSH's `sftp`
  (`make interop-bench`).
- `WithVerify(sftp.VerifyAuto)` asks the server for the hash
  (`sha256sum`/`shasum`) and falls back to reading the file back;
  a mismatch is a `*sftp.ChecksumError`.
- Directory downloads write through `os.Root`: names from the server cannot
  escape the destination. What was not copied (symbolic links, special
  files, unsafe names) is listed in `Result.Skipped`.
- Windows servers show drives as `/C:/Users/me`; `sftp.FromWindows`,
  `sftp.Join`, `sftp.Clean`, `sftp.Dir` handle drive and UNC roots.
- Errors: `errors.Is(err, fs.ErrNotExist)` (and `fs.ErrPermission`,
  `fs.ErrExist`, `errors.ErrUnsupported`) work; the server's code is in
  `*sftp.StatusError`.

## SCP

Only for hosts without SFTP (old routers and embedded systems):

```go
_, err := scp.Upload(ctx, client, "firmware.bin", "/tmp/firmware.bin")
_, err = scp.Download(ctx, client, "/etc/config", "backup", scp.WithRecursive(), scp.WithPreserve())
```

The server is not trusted: names must be single safe path elements, files
are written through `os.Root`, and only the requested file or directory is
accepted. Violations are `*scp.ProtocolError`; errors reported by the remote
scp are `*scp.RemoteError`. For Windows servers add `scp.WithWindowsServer()`.

## Long-lived connections

```go
conn := pool.New(func(ctx context.Context) (*ssh.Client, error) {
	return ssh.DialConfig(ctx, "myhost", cfg, ssh.WithKeepalive(15*time.Second, 3))
}, pool.WithBackoff(time.Second, time.Minute))
defer conn.Close()

sess, err := conn.NewSession(ctx)          // through the current connection
nc, err := conn.DialContext(ctx, "tcp", addr)
f, err := forward.Local(ctx, conn, listen, target) // survives reconnects
```

Concurrent callers share one dial. Errors that retrying cannot fix — host
key, authentication, algorithms, configuration — are not retried
(`pool.Permanent(err)`): a wrong password is not hammered at the server.

Jump hosts: `ssh.WithJump(ssh.Jump{Addr: "bastion.example"})` (options of a
hop default to those of the destination), or `ProxyJump` in the config.

## Algorithms, old devices and FIPS

| Profile | For |
| --- | --- |
| `algo.Modern()` (default) | current servers: post-quantum mlkem768x25519 first, AEAD ciphers, no SHA-1 |
| `algo.Compat()` | old network equipment: adds SHA-1 key exchange and `ssh-rsa`, CBC ciphers, HMAC-SHA1 — modern algorithms keep priority, legacy ones used are reported in audit events |
| `algo.FIPS()` | FIPS 140-3: ML-KEM with NIST curves, ECDH/DH with SHA-2, AES-CTR with HMAC-SHA2 |

Profiles are values: `algo.Modern().Without(algo.CipherChaCha20Poly1305)`,
`Override(...)`, `PreferHostKeys(...)` return modified copies.

**FIPS 140-3.** Build with `GOFIPS140=latest` (or a certified module
version) and run with `GODEBUG=fips140=on` or `only`, using
`ssh.WithAlgorithms(algo.FIPS())`; any other profile is refused with
`ssh.ErrFIPSProfile`. Kerberos in `fips140=only` needs a KDC with the RFC
8009 encryption types (MIT Kerberos, FreeIPA); Active Directory does not
offer them.

## Logging, audit and metrics

```go
ssh.WithObserver(observe.Slog(logger)) // host key decisions, auth, legacy algorithms, disconnects, tunnels
```

`observe.Multi` combines observers; implement `observe.Observer` to send
events elsewhere. OpenTelemetry metrics (connections, handshake duration,
tunnel traffic and errors) come from the `warren/otel` module:
`warrenotel.Observer(meterProvider)`.

## Errors and troubleshooting

Match errors with `errors.As` / `errors.Is`; the text is not part of the API.

| Error | Meaning | What to do |
| --- | --- | --- |
| `*hostkey.HostKeyError`, `Unknown` | the host is not in known_hosts | add the key (`kh.Add`), use `WithTOFU`, or `ssh-keyscan` + verify out of band |
| `*hostkey.HostKeyError`, not `Unknown` | the key changed | possible man-in-the-middle; fix known_hosts only after checking |
| `*ssh.AuthError` | no method succeeded | look at `Tried` and `Remaining`; check user name and keys |
| `*ssh.AlgorithmError` | no common algorithm | an old device: `algo.Compat()`; FIPS server: `algo.FIPS()` |
| `ssh.ErrHandshake` | connection reset or protocol error during setup | server limits (MaxStartups), proxies, wrong port |
| `ssh.ErrClosed`, `ssh.ErrKeepaliveTimeout` | the connection is gone | reconnect, or use `pool` |
| `*ssh.ChannelOpenError` | the server refused a session or tunnel | `Prohibited`: forwarding disabled (AllowTcpForwarding); `ConnectionFailed`: target unreachable from the server |
| `*ssh.ExitError`, `ssh.ErrExitMissing` | command failed / ended without status | see `Status`, `Signal`, `Stderr` |
| `*sftp.StatusError` | SFTP server refused | the `Code`; `errors.Is(err, fs.ErrNotExist)` etc. |
| `sftp.ErrClosed` | SFTP session ended | open a new `sftp.Client` |

Other common cases:

- **Encrypted key skipped by `DialConfig`:** pass `ssh.WithPassphrasePrompt`.
- **`env` ignored:** the server accepts only variables in its `AcceptEnv`;
  `terminal.Terminal.RejectedEnv()` lists explicit refusals.
- **Signals do nothing:** many servers (OpenSSH before 9.8 without a PTY)
  ignore them; cancel the context instead.
- **Dropbear and remote forwards:** Dropbear never releases a remote
  forward before the connection ends.
- **Win32-OpenSSH and failed targets:** the server confirms a tunnel
  connection before it connects to the target, so an unreachable target
  is not a `*ssh.ChannelOpenError` but a connection that ends at once (EOF);
  SOCKS clients see a successful connect, then EOF. It also resolves
  `localhost` to `::1` first: if the target listens on IPv4 only, use
  `127.0.0.1`.
- **Win32-OpenSSH `home-directory`:** announced but refused by 9.5;
  `sftp.Client.HomeDir` falls back to `expand-path` and the start
  directory.
- **Kerberos `KDC_ERR_ETYPE_NOSUPP` in FIPS mode:** see FIPS above.

## Compatibility

The interoperability suite (`make interop`, CI) runs against OpenSSH 7.7,
9.9 and 10.2, Fedora's OpenSSH (RHEL lineage, FIPS key exchange), Dropbear,
MIT Kerberos and Samba Active Directory; CI jobs add Win32-OpenSSH and the
macOS system OpenSSH. Clients: Linux,
Windows 10 1809+ / Server 2019+, macOS 13+; amd64 and arm64.

| Feature | Notes |
| --- | --- |
| Unix-socket forwarding | OpenSSH only (Dropbear and Win32-OpenSSH refuse) |
| SFTP extensions | full set with OpenSSH 9.x/10.x; older servers announce fewer — calls return `errors.ErrUnsupported` |
| SCP | needs an `scp` binary on the server |
| Kerberos | MIT, FreeIPA, Active Directory (AES encryption types) |

Not supported: an SSH or SFTP server, ProxyCommand, SFTP versions 4–6.

## Versions and security fixes

warren follows semantic versioning. From v1.0 an incompatible change of the
public API fails CI (`apidiff`); new experimental APIs go into `x/`
packages. Default algorithm lists may change in minor releases for security
reasons.

Security fixes, including updates of the internal golang.org/x/crypto fork,
are released within 72 hours of an upstream advisory; see
[SECURITY.md](../SECURITY.md). Releases are signed with Sigstore and carry
an SPDX SBOM.
