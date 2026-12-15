package sftp

import (
	"io/fs"
	"math"
	"path"
	"time"
)

// AttrFlags says which fields of Attrs are present (§5).
type AttrFlags uint32

// Attribute flags (SSH_FILEXFER_ATTR_*).
const (
	AttrSize        AttrFlags = 0x00000001 // size
	AttrUIDGID      AttrFlags = 0x00000002 // numeric owner and group
	AttrPermissions AttrFlags = 0x00000004 // permission and type bits
	AttrTimes       AttrFlags = 0x00000008 // access and modification time
	AttrExtended    AttrFlags = 0x80000000 // name@domain attribute pairs
)

// Attrs are a file's attributes as the server reports them, and what
// SetStat changes: only the fields named in Flags are sent.
type Attrs struct {
	Flags AttrFlags
	Size  int64
	UID   uint32
	GID   uint32
	// Mode holds the type and permission bits, including setuid, setgid
	// and sticky, converted from the POSIX st_mode the protocol carries.
	Mode fs.FileMode
	// Times have one-second resolution and are limited to 1970–2106.
	Atime time.Time
	Mtime time.Time
	// Extended attributes: name@domain pairs defined by the server.
	Extended []Extension
}

// Extension is a name–data pair: a protocol extension the server
// announced, or an extended attribute.
type Extension struct {
	Name, Data string
}

// POSIX st_mode bits.
const (
	sIFMT   = 0o170000
	sIFIFO  = 0o010000
	sIFCHR  = 0o020000
	sIFDIR  = 0o040000
	sIFBLK  = 0o060000
	sIFREG  = 0o100000
	sIFLNK  = 0o120000
	sIFSOCK = 0o140000
	sISUID  = 0o4000
	sISGID  = 0o2000
	sISVTX  = 0o1000
)

// fileMode converts a POSIX st_mode to an fs.FileMode.
func fileMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	switch m & sIFMT {
	case sIFDIR:
		mode |= fs.ModeDir
	case sIFLNK:
		mode |= fs.ModeSymlink
	case sIFIFO:
		mode |= fs.ModeNamedPipe
	case sIFSOCK:
		mode |= fs.ModeSocket
	case sIFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case sIFBLK:
		mode |= fs.ModeDevice
	case sIFREG, 0:
	default:
		mode |= fs.ModeIrregular
	}
	if m&sISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if m&sISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if m&sISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}

// posixMode converts permission bits back for SETSTAT. The type bits are
// not sent: servers ignore them, and some refuse the request.
func posixMode(mode fs.FileMode) uint32 {
	m := uint32(mode.Perm())
	if mode&fs.ModeSetuid != 0 {
		m |= sISUID
	}
	if mode&fs.ModeSetgid != 0 {
		m |= sISGID
	}
	if mode&fs.ModeSticky != 0 {
		m |= sISVTX
	}
	return m
}

func unixTime(t time.Time) uint32 {
	s := t.Unix()
	switch {
	case s < 0:
		return 0
	case s > math.MaxUint32:
		return math.MaxUint32
	}
	return uint32(s)
}

func (b builder) attrs(a *Attrs) builder {
	flags := a.Flags
	if len(a.Extended) == 0 {
		flags &^= AttrExtended
	}
	b = b.u32(uint32(flags))
	if flags&AttrSize != 0 {
		b = b.u64(uint64(max(a.Size, 0)))
	}
	if flags&AttrUIDGID != 0 {
		b = b.u32(a.UID).u32(a.GID)
	}
	if flags&AttrPermissions != 0 {
		b = b.u32(posixMode(a.Mode))
	}
	if flags&AttrTimes != 0 {
		b = b.u32(unixTime(a.Atime)).u32(unixTime(a.Mtime))
	}
	if flags&AttrExtended != 0 {
		b = b.u32(uint32(len(a.Extended))) // #nosec G115 -- bounded by the packet size
		for _, e := range a.Extended {
			b = b.str(e.Name).str(e.Data)
		}
	}
	return b
}

func (p *parser) attrs() *Attrs {
	a := &Attrs{Flags: AttrFlags(p.u32())}
	if a.Flags&AttrSize != 0 {
		a.Size = int64(min(p.u64(), math.MaxInt64))
	}
	if a.Flags&AttrUIDGID != 0 {
		a.UID, a.GID = p.u32(), p.u32()
	}
	if a.Flags&AttrPermissions != 0 {
		a.Mode = fileMode(p.u32())
	}
	if a.Flags&AttrTimes != 0 {
		a.Atime = time.Unix(int64(p.u32()), 0)
		a.Mtime = time.Unix(int64(p.u32()), 0)
	}
	if a.Flags&AttrExtended != 0 {
		n := p.u32()
		for i := uint32(0); i < n && p.err == nil; i++ {
			a.Extended = append(a.Extended, Extension{p.str(), p.str()})
		}
	}
	return a
}

// fileInfo implements fs.FileInfo; Sys returns *Attrs.
type fileInfo struct {
	name string
	a    *Attrs
}

func (fi *fileInfo) Name() string       { return fi.name }
func (fi *fileInfo) Size() int64        { return fi.a.Size }
func (fi *fileInfo) Mode() fs.FileMode  { return fi.a.Mode }
func (fi *fileInfo) ModTime() time.Time { return fi.a.Mtime }
func (fi *fileInfo) IsDir() bool        { return fi.a.Mode.IsDir() }
func (fi *fileInfo) Sys() any           { return fi.a }

func newFileInfo(p string, a *Attrs) fs.FileInfo {
	return &fileInfo{name: path.Base(p), a: a}
}
