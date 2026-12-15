# Migrating from golang.org/x/crypto/ssh

warren is built on a fork of `golang.org/x/crypto/ssh`, so the protocol
behaviour you rely on is the same. What changes is the API around it:

- every blocking call takes a `context.Context` (no `Timeout` fields);
- options instead of a `ClientConfig` struct;
- secure defaults you cannot silently turn off (no `InsecureIgnoreHostKey`);
- typed errors (`errors.As`, `errors.Is`) instead of matching strings;
- x/crypto types do not appear in the API: keys and signers are warren
  types (`ssh/keys`), parsed by the same code.

The two can live in one program during a migration; they just do not share
types.

## Connecting

```go
// x/crypto/ssh
cfg := &ssh.ClientConfig{
	User:            "deploy",
	Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
	HostKeyCallback: hostKeyCallback,
	Timeout:         10 * time.Second,
}
client, err := ssh.Dial("tcp", "host.example:22", cfg)

// warren
ctx, cancel := context.WithTimeout(ctx, 10*time.Second) // bounds the whole handshake
defer cancel()
client, err := ssh.Dial(ctx, "host.example", // port 22 by default
	ssh.WithUser("deploy"),
	ssh.WithAuth(auth.PublicKeys(signer)),
	ssh.WithHostKeys(kh))
```

Or let `~/.ssh/config` decide, as the `ssh` command does (host name, port,
user, identity files, agent, ProxyJump, known_hosts, algorithms):

```go
cfg, _ := config.Load()
client, err := ssh.DialConfig(ctx, "myhost", cfg)
```

| x/crypto/ssh | warren |
| --- | --- |
| `ssh.Dial("tcp", addr, cfg)` | `ssh.Dial(ctx, addr, opts...)` |
| `ssh.NewClientConn(conn, addr, cfg)` + `ssh.NewClient` | `ssh.NewClient(ctx, conn, addr, opts...)` |
| `ClientConfig.Timeout` | the context of `Dial` |
| `ClientConfig.Config.KeyExchanges/Ciphers/MACs` | `ssh.WithAlgorithms(algo.Modern().Without(...))` or `Override`; `algo.Compat()` for old devices, `algo.FIPS()` for FIPS 140-3 |
| `ClientConfig.HostKeyAlgorithms` | `Profile.PreferHostKeys`; `KnownHosts` does it automatically |
| `ClientConfig.BannerCallback` | `ssh.WithBannerHandler` |
| `ClientConfig.ClientVersion` | `ssh.WithClientVersion` |
| a goroutine sending `keepalive@openssh.com` | `ssh.WithKeepalive(interval, maxMissed)` (`ErrKeepaliveTimeout`) |
| `client.Dial` + `ssh.NewClientConn` for a bastion | `ssh.WithJump(ssh.Jump{Addr: "bastion"})` |
| reconnect logic of your own | `pool.New(dial)`: sessions and tunnels through the current connection |

## Authentication

| x/crypto/ssh | warren |
| --- | --- |
| `ssh.Password(pw)` | `auth.Password(pw)` |
| `ssh.PasswordCallback(f)` | `auth.PasswordCallback(func(ctx) (string, error))` |
| `ssh.KeyboardInteractive(f)` | `auth.KeyboardInteractive(func(ctx, user, instruction, questions))` |
| `ssh.PublicKeys(signers...)` | `auth.PublicKeys(signers...)` with `keys.Signer` |
| `ssh.PublicKeysCallback(agentClient.Signers)` | `auth.Agent(a)` with `a, _ := agent.Dial(ctx)` (Unix socket, Win32-OpenSSH pipe, Pageant) |
| `ssh.ParsePrivateKey(pem)` | `keys.ParsePrivateKey(pem, passphrase)`; `keys.LoadIdentityFile(path, prompt)` |
| `ssh.NewCertSigner(cert, signer)` | `keys.NewCertSigner(cert, signer)` or `auth.Certificate(cert, key)` |
| `ssh.ParseAuthorizedKey` | `keys.ParseAuthorizedKey` |
| `ssh.FingerprintSHA256(k)` | `k.Fingerprint()` |
| — | `gssapi.Method(...)`: Kerberos (`ssh/auth/gssapi`), with MIT, FreeIPA and Active Directory |

A failed login is an `*ssh.AuthError` listing the methods tried and the
ones the server still accepts; passwords never appear in errors.

## Host keys

There is no `InsecureIgnoreHostKey`. Pick a verifier:

| x/crypto/ssh | warren |
| --- | --- |
| `knownhosts.New(files...)` | `hostkey.NewKnownHosts(files...)` (hashed names, `@cert-authority`, `@revoked`) |
| `knownhosts.Line` + appending to the file | `kh.Add(host, key)`; `kh.WithHashedHosts(true)` |
| a callback that accepts unknown keys | `kh.WithTOFU(func(ctx, host, key) (bool, error))` — only for unknown hosts, never for changed keys |
| `ssh.FixedHostKey(k)` | `hostkey.Pinned(k.Fingerprint())` |
| `ssh.HostKeyCallback` | implement `hostkey.Verifier` or use `hostkey.VerifierFunc` |

A rejected key is a `*hostkey.HostKeyError` (`errors.As`) saying whether it
was unknown, changed or revoked.

## Commands

```go
// x/crypto/ssh
sess, _ := client.NewSession()
defer sess.Close()
out, err := sess.Output("uname -a")
var ee *ssh.ExitError
if errors.As(err, &ee) { log.Print(ee.ExitStatus()) }

// warren
out, err := client.Run(ctx, "uname -a") // a session per call
var ee *ssh.ExitError
if errors.As(err, &ee) { log.Print(ee.Status, string(ee.Stderr)) }
```

- `NewSession(ctx)`, `Start(ctx, cmd)`, `Run(ctx, cmd)`, `Output(ctx, cmd)`,
  `Shell(ctx)`, `Subsystem(ctx, name)`: cancelling the context sends SIGKILL
  and closes the session, like `exec.CommandContext`.
- `ExitError.ExitStatus()` → `ExitError.Status`; `Signal()` → `Signal`; the
  tail of stderr is kept in `Stderr` when you did not set `Session.Stderr`.
- `*ssh.ExitMissingError` → `ssh.ErrExitMissing`.
- `StdinPipe`/`StdoutPipe` exist as before.

## Terminals

`RequestPty` + `Shell` + raw mode + resize handling is one call:

```go
err := terminal.Run(ctx, client) // the local console, like the ssh command
t, err := terminal.Open(ctx, client, terminal.WithSize(terminal.Size{Cols: 120, Rows: 40})) // for GUI emulators
```

Raw mode is restored on every exit path (panics, SIGTERM); Windows
consoles get VT input and output and resize events. See `ssh/terminal`.

## Port forwarding

| x/crypto/ssh | warren |
| --- | --- |
| `client.Dial("tcp", addr)` | `client.DialContext(ctx, "tcp", addr)`; `"unix"` for direct-streamlocal |
| `client.Listen("tcp", addr)` | `client.Listen(ctx, "tcp", addr)`; `"unix"` for streamlocal |
| your own accept loop and `io.Copy` pair | `forward.Local`, `forward.Remote`, `forward.Dynamic` (SOCKS5) with limits, idle timeouts and stats; `forward.ParseLocal("8080:db:5432")` reads ssh syntax |

`client.Listen` in x/crypto blocks the whole connection when nobody calls
`Accept`; warren rejects excess connections instead (see the `ssh` package
documentation of `Client.Listen`). Server refusals are `*ssh.ChannelOpenError`
with the reason code.

## SFTP (from github.com/pkg/sftp)

```go
// pkg/sftp
c, err := sftp.NewClient(client)
f, err := c.Open("/var/log/app.log")

// warren
c, err := sftp.NewClient(ctx, client) // or a *pool.Conn
f, err := c.Open(ctx, "/var/log/app.log")
```

- Every `Client` method takes a context; `File` stays like `*os.File`
  (`io.Copy` is pipelined in both directions).
- `c.Walk(root)` → `fs.WalkDir(c.FS(ctx, root), ".", fn)`; `c.Glob` →
  `fs.Glob(c.FS(ctx, root), pattern)`.
- `PosixRename`, `StatVFS`, `Link`, `Symlink`, `ReadLink`, `RealPath`,
  `MkdirAll`, `RemoveAll` exist with the same meaning; new: `LSetStat`,
  `ExpandPath`, `HomeDir`, `CopyFile` (server-side copy), `UsersGroups`,
  `File.Sync`, `File.StatVFS`, `Limits`.
- `c.Upload`/`c.Download` (and `UploadDir`/`DownloadDir`) replace hand-written
  copy loops: resume, SHA-256 verification, progress, preserved times.
- Errors: `errors.Is(err, fs.ErrNotExist)` works as before; the server's
  code is in `*sftp.StatusError`.

## Errors at a glance

| Situation | warren |
| --- | --- |
| host key rejected | `*hostkey.HostKeyError` |
| authentication failed | `*ssh.AuthError` |
| no common algorithm | `*ssh.AlgorithmError` |
| other handshake failure | `errors.Is(err, ssh.ErrHandshake)` |
| connection gone | `ssh.ErrClosed`; `ssh.ErrKeepaliveTimeout` |
| channel refused | `*ssh.ChannelOpenError` |
| command failed | `*ssh.ExitError`, `ssh.ErrExitMissing` |
| FIPS mode without the FIPS profile | `ssh.ErrFIPSProfile` |
