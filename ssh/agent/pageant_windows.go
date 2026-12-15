//go:build windows

package agent

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Pageant (PuTTY's agent) speaks the agent protocol through WM_COPYDATA and
// a shared memory mapping, as in PuTTY's windows/agent-client.c.

const (
	pageantMaxMsg   = 8192
	pageantCopyData = 0x804e50ba // AGENT_COPYDATA_ID
	wmCopyData      = 0x004A
)

var (
	user32          = windows.NewLazySystemDLL("user32.dll")
	procFindWindowW = user32.NewProc("FindWindowW")
	procSendMessage = user32.NewProc("SendMessageW")
	pageantSeq      atomic.Uint32
)

type copyDataStruct struct {
	dwData uintptr
	cbData uint32
	lpData uintptr
}

func pageantWindow() uintptr {
	name, _ := windows.UTF16PtrFromString("Pageant")
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)))
	return hwnd
}

func pageantRunning() bool { return pageantWindow() != 0 }

// pageantConn adapts the request/response exchange to io.ReadWriteCloser:
// writes accumulate until a full agent message is buffered, which is then
// sent; reads return the reply.
type pageantConn struct {
	req  bytes.Buffer
	resp bytes.Reader
}

func newPageantConn() *pageantConn { return &pageantConn{} }

func (c *pageantConn) Write(p []byte) (int, error) {
	c.req.Write(p)
	b := c.req.Bytes()
	if len(b) < 4 {
		return len(p), nil
	}
	n := int(binary.BigEndian.Uint32(b))
	if len(b) < 4+n {
		return len(p), nil
	}
	reply, err := pageantQuery(b[:4+n])
	c.req.Next(4 + n)
	if err != nil {
		return 0, err
	}
	c.resp.Reset(reply)
	return len(p), nil
}

func (c *pageantConn) Read(p []byte) (int, error) {
	if c.resp.Len() == 0 {
		return 0, io.EOF
	}
	return c.resp.Read(p)
}

func (c *pageantConn) Close() error { return nil }

func pageantQuery(msg []byte) ([]byte, error) {
	if len(msg) > pageantMaxMsg {
		return nil, errors.New("agent: message too large for Pageant")
	}
	hwnd := pageantWindow()
	if hwnd == 0 {
		return nil, errors.New("agent: Pageant is not running")
	}

	mapName := fmt.Sprintf("WarrenPageantRequest%08x%08x", windows.GetCurrentThreadId(), pageantSeq.Add(1))
	namePtr, err := windows.BytePtrFromString(mapName)
	if err != nil {
		return nil, err
	}
	nameU16, err := windows.UTF16PtrFromString(mapName)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, 0, pageantMaxMsg, nameU16)
	if err != nil {
		return nil, fmt.Errorf("agent: CreateFileMapping: %w", err)
	}
	defer windows.CloseHandle(h)
	addr, err := windows.MapViewOfFile(h, windows.FILE_MAP_WRITE, 0, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("agent: MapViewOfFile: %w", err)
	}
	defer windows.UnmapViewOfFile(addr)

	// addr is memory mapped by the OS, not Go memory; reinterpreting the
	// variable avoids the uintptr-to-Pointer conversion vet rejects.
	shared := unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&addr))), pageantMaxMsg)
	copy(shared, msg)

	cds := copyDataStruct{
		dwData: pageantCopyData,
		cbData: uint32(len(mapName) + 1),
		lpData: uintptr(unsafe.Pointer(namePtr)),
	}
	ret, _, _ := procSendMessage.Call(hwnd, wmCopyData, 0, uintptr(unsafe.Pointer(&cds)))
	if ret == 0 {
		return nil, errors.New("agent: Pageant refused the request")
	}
	n := binary.BigEndian.Uint32(shared[:4])
	if n > pageantMaxMsg-4 {
		return nil, errors.New("agent: invalid Pageant reply")
	}
	return bytes.Clone(shared[:4+n]), nil
}
