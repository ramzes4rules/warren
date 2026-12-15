package tuitest

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Key sequences as xterm sends them.
const (
	keyEsc   = "\x1b"
	keyF10   = "\x1b[21~"
	keyCtrlB = "\x02"
	keyCtrlD = "\x04"
	keyCtrlX = "\x18"
	keyBS    = "\x7f"
)

func forEachTarget(t *testing.T, f func(t *testing.T, tg target)) {
	for _, tg := range tuiTargets(t, "unix") {
		t.Run(tg.Name, func(t *testing.T) {
			t.Parallel()
			f(t, tg)
		})
	}
}

// The environment and TERM reach the remote program.
func TestEnvAndTerm(t *testing.T) {
	forEachTarget(t, func(t *testing.T, tg target) {
		s := start(t, tg, `printf '%s|%s|%s' "$TERM" "$LANG" "$COLORTERM"; sleep 1`, 80, 24)
		want := "xterm-256color|C.UTF-8|"
		if acceptsLang(t, tg, dial(t, tg)) {
			want += "truecolor" // COLORTERM is in the stand's AcceptEnv
		}
		s.waitFor(want, func(l []string) bool { return line(l, 0) == want })
		s.exitOK()
	})
}

// IUTF8 in the pty-req: the remote line discipline erases a whole
// multibyte character on backspace. Without it one byte of "ж" is left
// and cat prints a broken character.
func TestIUTF8(t *testing.T) {
	forEachTarget(t, func(t *testing.T, tg target) {
		s := start(t, tg, "cat", 80, 24)
		s.keys("Жж" + keyBS + "\r")
		s.waitFor("cat output", func(l []string) bool { return line(l, 0) == "Ж" && line(l, 1) == "Ж" })
		s.keys(keyCtrlD)
		s.exitOK()
	})
}

// window-change reaches the remote kernel terminal.
func TestResizeReachesKernel(t *testing.T) {
	forEachTarget(t, func(t *testing.T, tg target) {
		s := start(t, tg, "read x; stty size", 80, 24)
		s.waitFor("prompt", func([]string) bool { return true })
		s.resize(132, 43)
		s.keys("\r")
		s.waitFor("stty size", func(l []string) bool { return line(l, 1) == "43 132" })
		s.exitOK()
	})
}

func TestVim(t *testing.T) {
	forEachTarget(t, func(t *testing.T, tg target) {
		// ttimeoutlen: a lone Esc ends insert mode at once instead of
		// after 'timeoutlen' (vim waits to see if a key sequence follows).
		// ruler: the default differs between vim versions; its column
		// numbers also check multibyte handling.
		s := start(t, tg, "vim -u NONE -i NONE -N -n --cmd 'set ttimeout ttimeoutlen=10 ruler'", 80, 24)
		s.waitFor("empty buffer", func(l []string) bool { return line(l, 1) == "~" && line(l, 22) == "~" })
		s.keys("iПривет, мир 世界" + keyEsc)
		s.golden("vim-80x24")
		// The cursor is on the last character, 界: cell 14, since 世 and
		// 界 are two cells wide (tmux on the server agrees). Client, server
		// and vim agree on character widths.
		if x, y, _ := s.scr.Cursor(); x != 14 || y != 0 {
			t.Errorf("cursor at %d,%d, want 14,0", x, y)
		}
		s.resize(100, 30)
		s.golden("vim-100x30")
		s.keys(":q!\r")
		s.exitOK()
	})
}

func TestLess(t *testing.T) {
	forEachTarget(t, func(t *testing.T, tg target) {
		s := start(t, tg, "seq 1 200 | less", 80, 24)
		s.golden("less-top")
		s.keys(" ")
		s.waitFor("second page", func(l []string) bool { return line(l, 0) == "24" && line(l, 22) == "46" })
		s.keys("G")
		s.golden("less-end")
		s.resize(80, 30)
		s.waitFor("redraw at 30 rows", func(l []string) bool {
			// less keeps the top line and fills the rest with "~".
			return len(l) == 30 && line(l, -1) == "(END)" && line(l, 0) == "178" && line(l, 22) == "200" && line(l, 28) == "~"
		})
		s.keys("q")
		s.exitOK()
	})
}

func TestNano(t *testing.T) {
	forEachTarget(t, func(t *testing.T, tg target) {
		s := start(t, tg, "nano -I", 80, 24)
		bars := func(l []string) bool {
			return strings.HasPrefix(line(l, -2), "^G Help") && strings.HasPrefix(line(l, -1), "^X Exit")
		}
		s.waitFor("nano", func(l []string) bool { return strings.Contains(line(l, 0), "GNU nano") && bars(l) })
		s.keys("Привет 世界")
		s.waitFor("typed text", func(l []string) bool { return line(l, 1) == "Привет 世界" })
		s.resize(100, 30)
		s.waitFor("shortcut bars on the new last rows", func(l []string) bool { return len(l) == 30 && bars(l) })
		s.keys(keyCtrlX)
		s.waitFor("save prompt", func(l []string) bool {
			return anyLine(l, func(x string) bool { return strings.Contains(x, "Save modified buffer") })
		})
		s.keys("n")
		s.exitOK()
	})
}

func TestHtop(t *testing.T) {
	forEachTarget(t, func(t *testing.T, tg target) {
		s := start(t, tg, "htop", 80, 24)
		s.waitFor("function bar", func(l []string) bool { return strings.HasPrefix(line(l, -1), "F1Help") })
		s.waitFor("process list header", func(l []string) bool {
			return anyLine(l, func(x string) bool { return strings.Contains(x, "PID") && strings.Contains(x, "Command") })
		})
		s.resize(120, 40)
		s.waitFor("function bar on row 40", func(l []string) bool {
			return len(l) == 40 && strings.HasPrefix(line(l, -1), "F1Help") && !strings.HasPrefix(line(l, 23), "F1Help")
		})
		s.keys("q")
		s.exitOK()
	})
}

// framed reports whether row i is a panel frame spanning all cols.
func framed(l []string, i, cols int) bool {
	r := line(l, i)
	return strings.HasPrefix(r, "┌") && strings.HasSuffix(r, "┐") && utf8.RuneCountInString(r) == cols
}

func TestMC(t *testing.T) {
	forEachTarget(t, func(t *testing.T, tg target) {
		s := start(t, tg, "mc -u", 80, 24)
		ready := func(cols int) func([]string) bool {
			return func(l []string) bool {
				return strings.Contains(line(l, 0), "Left") && strings.Contains(line(l, 0), "Right") &&
					framed(l, 1, cols) && strings.Contains(line(l, -1), "Quit")
			}
		}
		s.waitFor("panels", ready(80))
		s.resize(100, 30)
		s.waitFor("panels at 100x30", func(l []string) bool { return len(l) == 30 && ready(100)(l) })
		s.keys(keyF10)
		// Older mc versions ask for confirmation.
		for range 2 {
			select {
			case <-s.term.Done():
			default:
				if anyLine(s.scr.Lines(), func(x string) bool { return strings.Contains(x, "really want to quit") }) {
					s.keys("\r")
				}
			}
		}
		s.exitOK()
	})
}

func TestTmux(t *testing.T) {
	forEachTarget(t, func(t *testing.T, tg target) {
		s := start(t, tg, "tmux -u -f /dev/null new-session", 80, 24)
		s.waitFor("status bar", func(l []string) bool { return strings.HasPrefix(line(l, -1), "[0] ") })
		s.keys("echo tui-$((6*7))\r")
		s.waitFor("command output", func(l []string) bool { return anyLine(l, func(x string) bool { return x == "tui-42" }) })
		s.resize(100, 30)
		s.waitFor("status bar on row 30", func(l []string) bool { return len(l) == 30 && strings.HasPrefix(line(l, -1), "[0] ") })
		s.keys(keyCtrlB + `"`) // split: a border line across the window
		s.waitFor("pane border", func(l []string) bool {
			return anyLine(l, func(x string) bool { return strings.Count(x, "─") >= 90 })
		})
		s.keys("exit\r")
		s.waitFor("one pane left", func(l []string) bool {
			return !anyLine(l, func(x string) bool { return strings.Count(x, "─") >= 90 })
		})
		s.keys("exit\r")
		s.exitOK()
	})
}

// Win32-OpenSSH runs the shell in a ConPTY: its output is ConPTY's
// rendering, and window-change must reach the console (mode con).
func TestWindowsConsole(t *testing.T) {
	for _, tg := range tuiTargets(t, "windows") {
		t.Run(tg.Name, func(t *testing.T) {
			s := start(t, tg, "cmd.exe", 80, 24)
			s.waitFor("prompt", func(l []string) bool {
				return anyLine(l, func(x string) bool { return strings.HasSuffix(x, ">") })
			})
			s.keys("echo tui-ok\r")
			s.waitFor("echo", func(l []string) bool { return anyLine(l, func(x string) bool { return x == "tui-ok" }) })
			s.resize(100, 30)
			s.keys("cls & mode con\r")
			s.waitFor("mode con at 100x30", func(l []string) bool {
				cols := anyLine(l, func(x string) bool { return strings.Contains(x, "Columns:") && strings.HasSuffix(x, " 100") })
				rows := anyLine(l, func(x string) bool { return strings.Contains(x, "Lines:") && strings.HasSuffix(x, " 30") })
				return cols && rows
			})
			s.keys("exit\r")
			s.exitOK()
		})
	}
}
