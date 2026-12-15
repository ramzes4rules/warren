package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// maxIncludeDepth matches OpenSSH's READCONF_MAX_DEPTH.
const maxIncludeDepth = 16

// line is one directive with the conditions that guard it.
type line struct {
	key  string   // lower-case keyword
	args []string // arguments, unquoted
	file string
	no   int
	// cond is the Host or Match line this directive sits under; nil at the
	// top of a file (applies to every host).
	cond *condition
}

// condition is a Host or Match line.
type condition struct {
	match    bool     // Match (true) or Host (false)
	patterns []string // Host patterns
	criteria []criterion
	// parent: an Include inside a Host/Match block inherits that block's
	// condition, as if the included lines were written there.
	parent *condition
}

type criterion struct {
	negate bool
	name   string   // all, canonical, final, exec, host, originalhost, user, localuser, ...
	arg    []string // comma-separated patterns
}

// Config is a parsed ssh_config. It is immutable and safe for concurrent use.
type Config struct {
	lines []line
	// Unsupported lists directives this package ignores; Match exec is the
	// main one (commands are never run).
	Unsupported []string
}

// parser carries state for one Load/Parse call.
type parser struct {
	cfg  *Config
	home string
	// baseDir resolves relative Include paths: ~/.ssh for the user config,
	// /etc/ssh for the system config.
	baseDir string
}

// Parse reads one config file from r. name is used in error messages.
// Include directives are resolved relative to ~/.ssh.
func Parse(r io.Reader, name string) (*Config, error) {
	p, err := newParser("")
	if err != nil {
		return nil, err
	}
	if err := p.read(r, name, nil, 0); err != nil {
		return nil, err
	}
	return p.cfg, nil
}

// LoadFiles parses files in order; earlier files take precedence, like
// OpenSSH's user config before the system config. Missing files are skipped.
func LoadFiles(paths ...string) (*Config, error) {
	p, err := newParser("")
	if err != nil {
		return nil, err
	}
	for _, path := range paths {
		p.baseDir = filepath.Join(p.home, ".ssh")
		if isSystemConfig(path) {
			p.baseDir = filepath.Dir(path)
		}
		if err := p.readFile(path, nil, 0, true); err != nil {
			return nil, err
		}
	}
	return p.cfg, nil
}

// Load parses the user's ~/.ssh/config and the system-wide ssh_config.
func Load() (*Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return LoadFiles(filepath.Join(home, ".ssh", "config"), systemConfig())
}

func newParser(home string) (*parser, error) {
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		home = h
	}
	return &parser{cfg: &Config{}, home: home, baseDir: filepath.Join(home, ".ssh")}, nil
}

func isSystemConfig(path string) bool {
	return filepath.Clean(path) == filepath.Clean(systemConfig())
}

func (p *parser) readFile(path string, cond *condition, depth int, optional bool) error {
	f, err := os.Open(path) // #nosec G304 -- ssh_config and its Include files
	if err != nil {
		if optional && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	return p.read(f, path, cond, depth)
}

func (p *parser) read(r io.Reader, name string, cond *condition, depth int) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	current := cond
	for no := 1; sc.Scan(); no++ {
		key, args, err := splitLine(sc.Text())
		if err != nil {
			return fmt.Errorf("config: %s:%d: %w", name, no, err)
		}
		if key == "" {
			continue
		}
		switch key {
		case "host":
			if len(args) == 0 {
				return fmt.Errorf("config: %s:%d: Host without patterns", name, no)
			}
			current = &condition{patterns: args, parent: cond}
		case "match":
			crit, err := parseMatch(args)
			if err != nil {
				return fmt.Errorf("config: %s:%d: %w", name, no, err)
			}
			for _, c := range crit {
				if c.name == "exec" {
					p.cfg.Unsupported = append(p.cfg.Unsupported, fmt.Sprintf("%s:%d: Match exec (never matches)", name, no))
				}
			}
			current = &condition{match: true, criteria: crit, parent: cond}
		case "include":
			if depth >= maxIncludeDepth {
				return fmt.Errorf("config: %s:%d: Include nested too deeply", name, no)
			}
			for _, pattern := range args {
				if err := p.include(pattern, current, depth+1); err != nil {
					return fmt.Errorf("config: %s:%d: %w", name, no, err)
				}
			}
		default:
			if len(args) == 0 {
				return fmt.Errorf("config: %s:%d: %s without a value", name, no, key)
			}
			p.cfg.lines = append(p.cfg.lines, line{key: key, args: args, file: name, no: no, cond: current})
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("config: %s: %w", name, err)
	}
	return nil
}

func (p *parser) include(pattern string, cond *condition, depth int) error {
	pattern = expandTilde(pattern, p.home)
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(p.baseDir, pattern)
	}
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return err
	}
	// Glob returns sorted names, as OpenSSH's glob(3) does.
	for _, m := range matches {
		if err := p.readFile(m, cond, depth, false); err != nil {
			return err
		}
	}
	return nil
}

// splitLine splits "Keyword value..." or "Keyword=value". Quoted arguments
// keep their spaces. Comments start with # at the beginning of a token.
func splitLine(s string) (key string, args []string, err error) {
	s = strings.TrimSpace(s)
	if s == "" || s[0] == '#' {
		return "", nil, nil
	}
	// Keyword ends at whitespace or '='.
	i := strings.IndexAny(s, " \t=")
	if i < 0 {
		return strings.ToLower(s), nil, nil
	}
	key = strings.ToLower(s[:i])
	rest := strings.TrimLeft(s[i:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	args, err = tokenize(rest)
	return key, args, err
}

func tokenize(s string) ([]string, error) {
	var (
		args []string
		cur  strings.Builder
		in   bool // inside quotes
		has  bool // current token started
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			in = !in
			has = true
		case !in && (c == ' ' || c == '\t'):
			if has {
				args = append(args, cur.String())
				cur.Reset()
				has = false
			}
		case !in && c == '#' && !has:
			return args, nil // trailing comment
		default:
			cur.WriteByte(c)
			has = true
		}
	}
	if in {
		return nil, errors.New("unterminated quote")
	}
	if has {
		args = append(args, cur.String())
	}
	return args, nil
}

func parseMatch(args []string) ([]criterion, error) {
	if len(args) == 0 {
		return nil, errors.New("missing criteria after Match")
	}
	var out []criterion
	for i := 0; i < len(args); i++ {
		name := strings.ToLower(args[i])
		c := criterion{}
		if strings.HasPrefix(name, "!") {
			c.negate, name = true, name[1:]
		}
		c.name = name
		switch name {
		case "all", "canonical", "final":
		case "exec", "host", "originalhost", "user", "localuser", "address", "localaddress", "localport", "rdomain", "tagged", "localnetwork", "version", "sessiontype", "command":
			if i+1 >= len(args) {
				return nil, fmt.Errorf("missing argument for Match %s", name)
			}
			i++
			c.arg = strings.Split(args[i], ",")
		default:
			return nil, fmt.Errorf("unknown Match criterion %q", name)
		}
		out = append(out, c)
	}
	return out, nil
}

func expandTilde(path, home string) string {
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		return filepath.Join(home, path[2:])
	}
	return path
}
