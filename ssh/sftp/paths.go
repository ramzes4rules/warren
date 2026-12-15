package sftp

import (
	"path"
	"strings"
)

// Remote paths always use "/". Windows servers (Win32-OpenSSH) show
// drives as "/C:/Users/name" and accept "C:/Users/name"; network shares
// appear as "//server/share/dir". The functions below treat "/C:" and
// "//server/share" as roots, where package path would let ".." climb
// out of them or fold "//" into "/".

// FromWindows converts a Windows path typed by a user — "C:\Users\me",
// "\\server\share\dir", "dir\file" — to the remote form: "/C:/Users/me",
// "//server/share/dir", "dir/file". Use it only for paths known to be
// Windows paths: on other servers "\" is an ordinary file name character.
func FromWindows(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if isDrive(p) {
		p = "/" + p
	}
	return Clean(p)
}

// isDrive reports whether p starts with a drive letter: "C:" or "C:/…".
func isDrive(p string) bool {
	if len(p) < 2 || p[1] != ':' {
		return false
	}
	c := p[0] | 0x20
	return c >= 'a' && c <= 'z' && (len(p) == 2 || p[2] == '/')
}

// VolumeName returns the root of a Windows path: "/C:" for "/C:/x" (and
// for "C:/x"), "//server/share" for "//server/share/x"; "" otherwise.
func VolumeName(p string) string {
	switch {
	case isDrive(p):
		return "/" + p[:2]
	case len(p) >= 3 && p[0] == '/' && isDrive(p[1:]):
		return p[:3]
	case strings.HasPrefix(p, "//") && len(p) > 2 && p[2] != '/':
		rest := p[2:]
		host, share, ok := strings.Cut(rest, "/")
		if !ok || host == "" {
			return ""
		}
		share, _, _ = strings.Cut(share, "/")
		if share == "" {
			return ""
		}
		return "//" + host + "/" + share
	}
	return ""
}

// split separates the volume and the rest, normalizing "C:" to "/C:".
func split(p string) (vol, rest string) {
	vol = VolumeName(p)
	if vol == "" {
		return "", p
	}
	if isDrive(p) {
		return vol, p[2:]
	}
	return vol, p[len(vol):]
}

// Clean is path.Clean that keeps a Windows volume as the root.
func Clean(p string) string {
	vol, rest := split(p)
	if vol == "" {
		c := path.Clean(p)
		switch {
		case isDrive(c):
			// "./C:" is a file named "C:" here; without the prefix a
			// second Clean would read it as a drive.
			return "./" + c
		case VolumeName(c) != "":
			// Cleaning made a volume ("//C:" became "/C:"): normalize
			// it as one.
			return Clean(c)
		}
		return c
	}
	rest = path.Clean("/" + rest)
	if rest == "/" {
		return vol + "/"
	}
	return vol + rest
}

// Join joins elements with "/" and cleans the result, keeping a Windows
// volume as the root.
func Join(elem ...string) string {
	for i, e := range elem {
		if e != "" {
			return Clean(strings.Join(elem[i:], "/"))
		}
	}
	return ""
}

// Dir returns all but the last element. The root of a volume is its own
// parent: Dir("/C:/x") is "/C:/", Dir("/C:/") is "/C:/".
func Dir(p string) string {
	vol, rest := split(p)
	if vol == "" {
		return path.Dir(p)
	}
	d := path.Dir(path.Clean("/" + rest))
	if d == "/" {
		return vol + "/"
	}
	return vol + d
}

// Base returns the last element; for a drive root the drive ("C:"), for
// a share root the share name.
func Base(p string) string {
	vol, rest := split(p)
	if vol != "" && path.Clean("/"+rest) == "/" {
		if strings.HasPrefix(vol, "//") {
			return path.Base(vol) // the share
		}
		return vol[1:] // "C:"
	}
	return path.Base(p)
}

// IsAbs reports whether p is absolute: it starts with "/" or a drive.
func IsAbs(p string) bool {
	return strings.HasPrefix(p, "/") || isDrive(p)
}
