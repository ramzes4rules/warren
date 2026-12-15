// TUI acceptance tests: full-screen programs (htop, mc, vim, tmux, less,
// nano) over ssh/terminal against the interop stand, screens checked with
// the vt emulator. A separate module, never imported: it ties the main
// module and the vt module together without making either depend on the
// other.
module github.com/ramzes4rules/warren/tuitest

go 1.27.5

require (
	github.com/ramzes4rules/warren v0.0.0
	github.com/ramzes4rules/warren/vt v0.0.0
)

require (
	charm.land/cvt v1.0.0 // indirect
	github.com/charmbracelet/colorprofile v0.4.3 // indirect
	github.com/charmbracelet/ultraviolet v0.0.0-20261125122737-8ed499892fb4 // indirect
	github.com/charmbracelet/x/ansi v0.12.0 // indirect
	github.com/charmbracelet/x/exp/ordered v0.1.0 // indirect
	github.com/charmbracelet/x/term v0.2.2 // indirect
	github.com/charmbracelet/x/termios v0.1.1 // indirect
	github.com/charmbracelet/x/windows v0.2.2 // indirect
	github.com/clipperhouse/displaywidth v0.11.0 // indirect
	github.com/clipperhouse/uax29/v2 v2.7.0 // indirect
	github.com/lucasb-eyer/go-colorful v1.4.1 // indirect
	github.com/mattn/go-runewidth v0.0.30 // indirect
	github.com/muesli/cancelreader v0.2.2 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	github.com/xo/terminfo v1.0.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/term v0.49.0 // indirect
)

replace (
	github.com/ramzes4rules/warren => ../
	github.com/ramzes4rules/warren/vt => ../vt
)
