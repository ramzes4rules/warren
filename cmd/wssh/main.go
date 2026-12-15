// Command wssh is a small interactive SSH client built on warren, for
// trying the library by hand: a login shell or a full-screen program
// (mc, htop, vim) on a remote host, like the ssh command.
//
//	go run ./cmd/wssh [-p port] [-l user] [-i identity] [-J jump] [-K] [-v] [user@]host [command]
//
// It reads ~/.ssh/config (host aliases, identity files, ProxyJump,
// known_hosts, algorithms) and uses the SSH agent. Unknown host keys are
// confirmed on the terminal and remembered in known_hosts; a changed key
// is refused. Passwords and one-time codes are asked on the terminal. A
// command runs in a pseudo-terminal, as with ssh -t.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/auth/gssapi"
	"github.com/ramzes4rules/warren/ssh/config"
	"github.com/ramzes4rules/warren/ssh/keys"
	"github.com/ramzes4rules/warren/ssh/terminal"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	os.Exit(run())
}

func run() int {
	var (
		port     = flag.Int("p", 0, "port")
		user     = flag.String("l", "", "login name")
		jump     = flag.String("J", "", "jump hosts, [user@]host[:port][,...]")
		kerberos = flag.Bool("K", false, "also try Kerberos (gssapi-with-mic)")
		verbose  = flag.Bool("v", false, "log connection events")
		identity multi
	)
	flag.Var(&identity, "i", "identity file (repeatable)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: wssh [-p port] [-l user] [-i identity] [-J jump] [-K] [-v] [user@]host [command]\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		return 255
	}
	host := flag.Arg(0)
	if u, h, ok := strings.Cut(host, "@"); ok {
		if *user == "" {
			*user = u
		}
		host = h
	}
	command := strings.Join(flag.Args()[1:], " ")

	cfg, err := loadConfig(host, *port, *user, *jump, identity)
	if err != nil {
		return fail(err)
	}

	opts := []ssh.Option{
		ssh.WithHostKeyPrompt(confirmHostKey),
		ssh.WithPassphrasePrompt(func(_ context.Context, path string) ([]byte, error) {
			return readSecret(fmt.Sprintf("Enter passphrase for key '%s': ", path))
		}),
	}
	if *verbose {
		opts = append(opts, ssh.WithLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	}
	var methods []auth.Method
	if *kerberos {
		methods = append(methods, gssapi.Method())
	}
	methods = append(methods,
		auth.KeyboardInteractive(answer),
		auth.PasswordCallback(func(context.Context) (string, error) {
			b, err := readSecret("Password: ")
			return string(b), err
		}),
	)
	opts = append(opts, ssh.WithAuth(methods...))

	// The handshake (with prompts) gets a generous limit; the session none.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	c, err := ssh.DialConfig(ctx, host, cfg, opts...)
	cancel()
	if err != nil {
		return fail(err)
	}
	defer c.Close()

	var topts []terminal.Option
	if command != "" {
		topts = append(topts, terminal.WithCommand(command))
	}
	err = terminal.Run(context.Background(), c, topts...)
	var ee *ssh.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		if ee.Status >= 0 {
			return ee.Status
		}
		return 255
	}
	return fail(err)
}

// loadConfig reads ~/.ssh/config and the system config, with the command
// line first: as in OpenSSH, the first value obtained wins.
func loadConfig(host string, port int, user, jump string, identity []string) (*config.Config, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "Host %s\n", quote(host))
	if port != 0 {
		fmt.Fprintf(&b, "  Port %d\n", port)
	}
	if user != "" {
		fmt.Fprintf(&b, "  User %s\n", quote(user))
	}
	if jump != "" {
		fmt.Fprintf(&b, "  ProxyJump %s\n", quote(jump))
	}
	for _, i := range identity {
		abs, err := filepath.Abs(i)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "  IdentityFile %s\n", quote(abs))
	}
	tmp, err := os.CreateTemp("", "wssh-*.conf")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(b.String()); err != nil {
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	system := "/etc/ssh/ssh_config"
	if runtime.GOOS == "windows" {
		system = filepath.Join(os.Getenv("ProgramData"), "ssh", "ssh_config")
	}
	return config.LoadFiles(tmp.Name(), filepath.Join(home, ".ssh", "config"), system)
}

func quote(s string) string {
	if strings.ContainsAny(s, " \t\"") {
		return strconv.Quote(s)
	}
	return s
}

// tty is where prompts go: the terminal even if stdout is redirected.
func tty() io.Writer { return os.Stderr }

func confirmHostKey(_ context.Context, host string, key keys.PublicKey) (bool, error) {
	fmt.Fprintf(tty(), "The authenticity of host '%s' can't be established.\n%s key fingerprint is %s.\nAre you sure you want to continue connecting (yes/no)? ",
		host, key.Type(), key.Fingerprint())
	line, err := readLine()
	if err != nil {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "yes":
		return true, nil
	case "no", "":
		return false, nil
	}
	fmt.Fprintln(tty(), "Please type 'yes' or 'no'.")
	return false, nil
}

func answer(_ context.Context, user, instruction string, qs []auth.Question) ([]string, error) {
	if instruction != "" {
		fmt.Fprintln(tty(), instruction)
	}
	out := make([]string, len(qs))
	for i, q := range qs {
		if q.Echo {
			fmt.Fprint(tty(), q.Text)
			line, err := readLine()
			if err != nil {
				return nil, err
			}
			out[i] = strings.TrimRight(line, "\r\n")
			continue
		}
		b, err := readSecret(q.Text)
		if err != nil {
			return nil, err
		}
		out[i] = string(b)
	}
	return out, nil
}

func readSecret(prompt string) ([]byte, error) {
	fmt.Fprint(tty(), prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd())) // #nosec G115 -- a file descriptor
	fmt.Fprintln(tty())
	return b, err
}

// readLine reads one line from stdin byte by byte, so nothing meant for
// the remote session is buffered away.
func readLine() (string, error) {
	var b []byte
	var c [1]byte
	for {
		n, err := os.Stdin.Read(c[:])
		if n == 1 {
			if c[0] == '\n' {
				return string(b), nil
			}
			b = append(b, c[0])
		}
		if err != nil {
			return string(b), err
		}
	}
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "wssh:", err)
	return 255
}
