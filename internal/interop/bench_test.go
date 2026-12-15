package interop

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/ramzes4rules/warren/ssh/sftp"
)

// TestInteropSFTPBench compares SFTP throughput with OpenSSH's sftp
// client against the same server, same cipher, same file. The v1.0
// criterion is at least 80% of OpenSSH in both directions.
//
//	WARREN_BENCH=1 make interop-bench     # see the Makefile for knobs
//
// Environment: WARREN_BENCH_TARGET (default openssh10),
// WARREN_BENCH_MB (file size, default 256), WARREN_BENCH_RUNS (best of,
// default 3), WARREN_BENCH_MIN (ratio that fails the test, default 0.8).
func TestInteropSFTPBench(t *testing.T) {
	if os.Getenv("WARREN_BENCH") != "1" {
		t.Skip("set WARREN_BENCH=1")
	}
	sftpBin, err := exec.LookPath("sftp")
	if err != nil {
		t.Skip("no OpenSSH sftp client installed")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen installed")
	}
	name := envOr("WARREN_BENCH_TARGET", "openssh10")
	mb := envInt(t, "WARREN_BENCH_MB", 256)
	runs := envInt(t, "WARREN_BENCH_RUNS", 3)
	minRatio, err := strconv.ParseFloat(envOr("WARREN_BENCH_MIN", "0.8"), 64)
	if err != nil {
		t.Fatal(err)
	}
	var tg target
	for _, x := range loadTargets(t) {
		if x.Name == name {
			tg = x
		}
	}
	if tg.Name == "" {
		t.Fatalf("no target %q", name)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	conn := dialTarget(t, tg)
	c, err := sftp.NewClient(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	dir := workDir(t, ctx, c)
	cipher := conn.Info().CipherOut

	// OpenSSH logs in with a throwaway key appended to authorized_keys.
	tmp := t.TempDir()
	key := filepath.Join(tmp, "key")
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	pub, _ := os.ReadFile(key + ".pub")
	home, _ := c.HomeDir(ctx)
	authKeys := sftp.Join(home, ".ssh", "authorized_keys")
	var old []byte
	if f, err := c.Open(ctx, authKeys); err == nil {
		var b bytes.Buffer
		f.WriteTo(&b)
		f.Close()
		old = b.Bytes()
	}
	c.MkdirAll(ctx, sftp.Join(home, ".ssh"), 0o700)
	writeRemote(t, ctx, c, authKeys, append(slices.Clone(old), pub...))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if old == nil {
			c.Remove(ctx, authKeys)
		} else {
			writeRemote(t, ctx, c, authKeys, old)
		}
	})

	src, _ := randomFile(t, mb<<20)
	host, port, _ := net.SplitHostPort(tg.Addr)
	batch := func(cmds string) string {
		p := filepath.Join(tmp, "batch")
		os.WriteFile(p, []byte(cmds), 0o600)
		return p
	}
	openssh := func(cmds string) time.Duration {
		cmd := exec.CommandContext(ctx, sftpBin, "-q", "-b", batch(cmds), "-i", key, "-P", port, "-c", cipher,
			"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
			"-o", "LogLevel=ERROR", tg.User+"@"+host)
		start := time.Now()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sftp: %v\n%s", err, out)
		}
		return time.Since(start)
	}
	best := func(f func() time.Duration) time.Duration {
		var ds []time.Duration
		for range runs {
			ds = append(ds, f())
		}
		return slices.Min(ds)
	}
	// Connection setup of the sftp command, subtracted from its times.
	setup := best(func() time.Duration { return openssh("pwd\n") })

	remote := sftp.Join(dir, "bench")
	local := filepath.Join(tmp, "back")
	size := float64(mb << 20)
	rate := func(d time.Duration) float64 { return size / d.Seconds() / (1 << 20) }

	oursUp := best(func() time.Duration {
		start := time.Now()
		if _, err := c.Upload(ctx, src, remote); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	})
	oursDown := best(func() time.Duration {
		start := time.Now()
		if _, err := c.Download(ctx, remote, local); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	})
	theirsUp := best(func() time.Duration { return openssh(fmt.Sprintf("put %s %s\n", src, remote)) - setup })
	theirsDown := best(func() time.Duration { return openssh(fmt.Sprintf("get %s %s\n", remote, local)) - setup })

	upRatio, downRatio := rate(oursUp)/rate(theirsUp), rate(oursDown)/rate(theirsDown)
	t.Logf("%s, %s, %d MiB, best of %d (OpenSSH setup %v subtracted)", tg.Name, cipher, mb, runs, setup.Round(time.Millisecond))
	t.Logf("upload:   warren %7.1f MiB/s, OpenSSH %7.1f MiB/s, ratio %.2f", rate(oursUp), rate(theirsUp), upRatio)
	t.Logf("download: warren %7.1f MiB/s, OpenSSH %7.1f MiB/s, ratio %.2f", rate(oursDown), rate(theirsDown), downRatio)
	if upRatio < minRatio || downRatio < minRatio {
		t.Errorf("below %.0f%% of OpenSSH", minRatio*100)
	}
}

func writeRemote(t *testing.T, ctx context.Context, c *sftp.Client, p string, data []byte) {
	t.Helper()
	f, err := c.OpenFile(ctx, p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envInt(t *testing.T, name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}
