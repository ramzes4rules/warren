// Package terminal runs interactive PTY sessions that keep full-screen TUI
// programs (htop, mc, vim, tmux) working: pty-req with terminal modes
// (including IUTF8), local raw mode on Unix and Windows, debounced
// window-change and a transparent byte stream.
package terminal
