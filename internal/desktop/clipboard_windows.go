//go:build windows

package desktop

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	procOpenClipboard    = modUser32.NewProc("OpenClipboard")
	procCloseClipboard   = modUser32.NewProc("CloseClipboard")
	procEmptyClipboard   = modUser32.NewProc("EmptyClipboard")
	procGetClipboardData = modUser32.NewProc("GetClipboardData")
	procSetClipboardData = modUser32.NewProc("SetClipboardData")
	procGlobalAlloc      = modKernel32.NewProc("GlobalAlloc")
	procGlobalLock       = modKernel32.NewProc("GlobalLock")
	procGlobalUnlock     = modKernel32.NewProc("GlobalUnlock")
	procGlobalFree       = modKernel32.NewProc("GlobalFree")
	procLstrlenW         = modKernel32.NewProc("lstrlenW")
)

func getLocalClipboardText() (string, error) {
	r, _, err := procOpenClipboard.Call(0)
	if r == 0 {
		return "", fmt.Errorf("OpenClipboard failed: %v", err)
	}
	defer procCloseClipboard.Call()

	h, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return "", nil
	}

	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		return "", nil
	}
	defer procGlobalUnlock.Call(h)

	n, _, _ := procLstrlenW.Call(ptr)
	if n == 0 || n > 1024*1024 {
		return "", nil
	}
	slice := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), n)
	return string(utf16.Decode(slice)), nil
}

func setLocalClipboardText(text string) error {
	encoded := utf16.Encode([]rune(text))
	encoded = append(encoded, 0)
	byteLen := len(encoded) * 2

	r, _, err := procOpenClipboard.Call(0)
	if r == 0 {
		return fmt.Errorf("OpenClipboard failed: %v", err)
	}
	defer procCloseClipboard.Call()

	procEmptyClipboard.Call()

	hMem, _, err := procGlobalAlloc.Call(gmemMoveable, uintptr(byteLen))
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc failed: %v", err)
	}

	ptr, _, err := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock failed: %v", err)
	}

	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(encoded))
	copy(dst, encoded)
	procGlobalUnlock.Call(hMem)

	res, _, err := procSetClipboardData.Call(cfUnicodeText, hMem)
	if res == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData failed: %v", err)
	}
	return nil
}

// GetClipboardText returns the current desktop clipboard text (delegating to Session Worker if in Session 0).
func GetClipboardText() (string, error) {
	if getCurrentSessionID() != 0 {
		return getLocalClipboardText()
	}
	if err := ensureWorkerRunning(); err == nil {
		client := http.Client{Timeout: 1500 * time.Millisecond}
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/clipboard", lastWorkerPort))
		if err == nil && resp.StatusCode == http.StatusOK {
			defer resp.Body.Close()
			var res struct {
				Text string `json:"text"`
			}
			if json.NewDecoder(resp.Body).Decode(&res) == nil {
				return res.Text, nil
			}
		}
	}
	return getLocalClipboardText()
}

// SetClipboardText writes text to the desktop clipboard (delegating to Session Worker if in Session 0).
func SetClipboardText(text string) error {
	if getCurrentSessionID() != 0 {
		return setLocalClipboardText(text)
	}
	if err := ensureWorkerRunning(); err == nil {
		payload, _ := json.Marshal(map[string]string{"text": text})
		client := http.Client{Timeout: 1500 * time.Millisecond}
		resp, err := client.Post(fmt.Sprintf("http://127.0.0.1:%d/clipboard", lastWorkerPort), "application/json", bytes.NewReader(payload))
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
	}
	return setLocalClipboardText(text)
}

var _ = syscall.Handle(0)
