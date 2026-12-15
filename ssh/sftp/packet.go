package sftp

import (
	"encoding/binary"
	"errors"
)

// Packet types, draft-ietf-secsh-filexfer-02 §3.
const (
	fxpInit          = 1
	fxpVersion       = 2
	fxpOpen          = 3
	fxpClose         = 4
	fxpRead          = 5
	fxpWrite         = 6
	fxpLstat         = 7
	fxpFstat         = 8
	fxpSetstat       = 9
	fxpFsetstat      = 10
	fxpOpendir       = 11
	fxpReaddir       = 12
	fxpRemove        = 13
	fxpMkdir         = 14
	fxpRmdir         = 15
	fxpRealpath      = 16
	fxpStat          = 17
	fxpRename        = 18
	fxpReadlink      = 19
	fxpSymlink       = 20
	fxpStatus        = 101
	fxpHandle        = 102
	fxpData          = 103
	fxpName          = 104
	fxpAttrs         = 105
	fxpExtended      = 200
	fxpExtendedReply = 201
)

// Open flags (pflags), §6.3.
const (
	fxfRead   = 0x01
	fxfWrite  = 0x02
	fxfAppend = 0x04
	fxfCreat  = 0x08
	fxfTrunc  = 0x10
	fxfExcl   = 0x20
)

// protocolVersion is the only version this client speaks; every server in
// use (OpenSSH, Dropbear with OpenSSH's sftp-server, Win32-OpenSSH) does.
const protocolVersion = 3

// maxPacket caps a received packet. OpenSSH sends at most 256 KiB
// (SFTP_MAX_MSG_LENGTH); the margin covers servers with larger directory
// listings without letting a server make the client allocate without
// bound.
const maxPacket = 1 << 20

// minChunk is the read and write size every server must accept (§6.4
// recommends 32768); used when the server does not announce limits.
const minChunk = 32 << 10

// maxChunk caps reads and writes even if the server allows more: a read
// reply must fit in maxPacket, and bigger requests stop helping well
// before this.
const maxChunk = 255 << 10

var errShortPacket = errors.New("sftp: malformed packet from server")

// builder appends SFTP wire types.
type builder []byte

func (b builder) u8(v byte) builder    { return append(b, v) }
func (b builder) u32(v uint32) builder { return binary.BigEndian.AppendUint32(b, v) }
func (b builder) u64(v uint64) builder { return binary.BigEndian.AppendUint64(b, v) }

// Strings are paths, handles and chunks: far below 4 GiB.
func (b builder) str(s string) builder   { return append(b.u32(uint32(len(s))), s...) } // #nosec G115
func (b builder) bytes(p []byte) builder { return append(b.u32(uint32(len(p))), p...) } // #nosec G115

// nonNeg converts an offset or length checked to be non-negative.
func nonNeg(v int64) uint64 { return uint64(max(v, 0)) } // #nosec G115 -- clamped at 0

// parser reads SFTP wire types; the first failure sticks in err and later
// reads return zero values.
type parser struct {
	b   []byte
	err error
}

func (p *parser) fail() {
	if p.err == nil {
		p.err = errShortPacket
	}
	p.b = nil
}

func (p *parser) u32() uint32 {
	if len(p.b) < 4 {
		p.fail()
		return 0
	}
	v := binary.BigEndian.Uint32(p.b)
	p.b = p.b[4:]
	return v
}

func (p *parser) u64() uint64 {
	if len(p.b) < 8 {
		p.fail()
		return 0
	}
	v := binary.BigEndian.Uint64(p.b)
	p.b = p.b[8:]
	return v
}

// raw returns the next string without copying; it aliases the packet.
func (p *parser) raw() []byte {
	n := p.u32()
	if p.err != nil || uint64(n) > uint64(len(p.b)) {
		p.fail()
		return nil
	}
	v := p.b[:n:n]
	p.b = p.b[n:]
	return v
}

func (p *parser) str() string { return string(p.raw()) }

func (p *parser) empty() bool { return len(p.b) == 0 }
