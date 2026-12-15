package terminal

import (
	"encoding/binary"
	"slices"
)

// Opcode is a terminal mode opcode (RFC 4254 §8, RFC 8160 for IUTF8).
type Opcode uint8

// Terminal mode opcodes. Character opcodes take the character code,
// flag opcodes take 0 or 1, the speed opcodes take a baud rate.
const (
	VINTR    Opcode = 1
	VQUIT    Opcode = 2
	VERASE   Opcode = 3
	VKILL    Opcode = 4
	VEOF     Opcode = 5
	VEOL     Opcode = 6
	VEOL2    Opcode = 7
	VSTART   Opcode = 8
	VSTOP    Opcode = 9
	VSUSP    Opcode = 10
	VDSUSP   Opcode = 11
	VREPRINT Opcode = 12
	VWERASE  Opcode = 13
	VLNEXT   Opcode = 14
	VFLUSH   Opcode = 15
	VSWTCH   Opcode = 16
	VSTATUS  Opcode = 17
	VDISCARD Opcode = 18
	IGNPAR   Opcode = 30
	PARMRK   Opcode = 31
	INPCK    Opcode = 32
	ISTRIP   Opcode = 33
	INLCR    Opcode = 34
	IGNCR    Opcode = 35
	ICRNL    Opcode = 36
	IUCLC    Opcode = 37
	IXON     Opcode = 38
	IXANY    Opcode = 39
	IXOFF    Opcode = 40
	IMAXBEL  Opcode = 41
	IUTF8    Opcode = 42
	ISIG     Opcode = 50
	ICANON   Opcode = 51
	XCASE    Opcode = 52
	ECHO     Opcode = 53
	ECHOE    Opcode = 54
	ECHOK    Opcode = 55
	ECHONL   Opcode = 56
	NOFLSH   Opcode = 57
	TOSTOP   Opcode = 58
	IEXTEN   Opcode = 59
	ECHOCTL  Opcode = 60
	ECHOKE   Opcode = 61
	PENDIN   Opcode = 62
	OPOST    Opcode = 70
	OLCUC    Opcode = 71
	ONLCR    Opcode = 72
	OCRNL    Opcode = 73
	ONOCR    Opcode = 74
	ONLRET   Opcode = 75
	CS7      Opcode = 90
	CS8      Opcode = 91
	PARENB   Opcode = 92
	PARODD   Opcode = 93

	TTY_OP_ISPEED Opcode = 128 //nolint:revive // RFC name
	TTY_OP_OSPEED Opcode = 129 //nolint:revive // RFC name
)

// Modes are the terminal modes sent with the pty-req.
type Modes map[Opcode]uint32

// DefaultModes returns the modes of a freshly opened Linux terminal
// (stty sane) in UTF-8: IUTF8 is set, without it the remote line
// discipline erases multibyte characters byte by byte.
func DefaultModes() Modes {
	return Modes{
		VINTR: 3, VQUIT: 28, VERASE: 127, VKILL: 21, VEOF: 4,
		VSTART: 17, VSTOP: 19, VSUSP: 26, VREPRINT: 18, VWERASE: 23,
		VLNEXT: 22, VDISCARD: 15,
		ICRNL: 1, IXON: 1, IMAXBEL: 1, IUTF8: 1,
		ISIG: 1, ICANON: 1, ECHO: 1, ECHOE: 1, ECHOK: 1, IEXTEN: 1,
		ECHOCTL: 1, ECHOKE: 1,
		OPOST: 1, ONLCR: 1,
		CS8:           1,
		TTY_OP_ISPEED: 38400, TTY_OP_OSPEED: 38400,
	}
}

// Clone returns a copy of m.
func (m Modes) Clone() Modes {
	c := make(Modes, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// encode returns the encoded terminal modes string: opcode, uint32 value,
// ..., TTY_OP_END. Opcodes 160 and above have no defined argument
// format and are skipped.
func (m Modes) encode() []byte {
	ops := make([]Opcode, 0, len(m))
	for op := range m {
		if op != 0 && op < 160 {
			ops = append(ops, op)
		}
	}
	slices.Sort(ops)
	b := make([]byte, 0, len(ops)*5+1)
	for _, op := range ops {
		b = append(b, byte(op))
		b = binary.BigEndian.AppendUint32(b, m[op])
	}
	return append(b, 0) // TTY_OP_END
}
