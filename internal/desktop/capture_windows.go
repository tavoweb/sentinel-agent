//go:build windows
// +build windows

package desktop

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	modUser32   = syscall.NewLazyDLL("user32.dll")
	modGdi32    = syscall.NewLazyDLL("gdi32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	modWtsapi32 = syscall.NewLazyDLL("wtsapi32.dll")
	modUserenv  = syscall.NewLazyDLL("userenv.dll")

	procGetDC                   = modUser32.NewProc("GetDC")
	procReleaseDC               = modUser32.NewProc("ReleaseDC")
	procGetSystemMetrics        = modUser32.NewProc("GetSystemMetrics")
	procSetCursorPos            = modUser32.NewProc("SetCursorPos")
	procMouseEvent              = modUser32.NewProc("mouse_event")
	procKeybdEvent              = modUser32.NewProc("keybd_event")
	procMapVirtualKeyW          = modUser32.NewProc("MapVirtualKeyW")
	procVkKeyScanW              = modUser32.NewProc("VkKeyScanW")
	procSendInput               = modUser32.NewProc("SendInput")
	procGetDesktopWindow        = modUser32.NewProc("GetDesktopWindow")
	procSetProcessDPIAware      = modUser32.NewProc("SetProcessDPIAware")
	procOpenWindowStationW      = modUser32.NewProc("OpenWindowStationW")
	procSetProcessWindowStation = modUser32.NewProc("SetProcessWindowStation")
	procCloseWindowStation      = modUser32.NewProc("CloseWindowStation")
	procOpenInputDesktop        = modUser32.NewProc("OpenInputDesktop")
	procOpenDesktopW            = modUser32.NewProc("OpenDesktopW")
	procSetThreadDesktop        = modUser32.NewProc("SetThreadDesktop")
	procCloseDesktop            = modUser32.NewProc("CloseDesktop")

	procCreateCompatibleDC     = modGdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap = modGdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject           = modGdi32.NewProc("SelectObject")
	procBitBlt                 = modGdi32.NewProc("BitBlt")
	procStretchBlt             = modGdi32.NewProc("StretchBlt")
	procSetStretchBltMode      = modGdi32.NewProc("SetStretchBltMode")
	procDeleteDC               = modGdi32.NewProc("DeleteDC")
	procDeleteObject           = modGdi32.NewProc("DeleteObject")
	procGetDIBits              = modGdi32.NewProc("GetDIBits")
	procGetDeviceCaps          = modGdi32.NewProc("GetDeviceCaps")

	procEnumDisplayMonitors     = modUser32.NewProc("EnumDisplayMonitors")
	procGetMonitorInfoW         = modUser32.NewProc("GetMonitorInfoW")
	procWTSGetActiveConsoleSessionId = modKernel32.NewProc("WTSGetActiveConsoleSessionId")
	procProcessIdToSessionId        = modKernel32.NewProc("ProcessIdToSessionId")
	procCreateToolhelp32Snapshot    = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW             = modKernel32.NewProc("Process32FirstW")
	procProcess32NextW              = modKernel32.NewProc("Process32NextW")
	procOpenProcess                 = modKernel32.NewProc("OpenProcess")
	procCloseHandle                 = modKernel32.NewProc("CloseHandle")

	procWTSQueryUserToken       = modWtsapi32.NewProc("WTSQueryUserToken")
	procDuplicateTokenEx        = modAdvapi32.NewProc("DuplicateTokenEx")
	procOpenProcessToken        = modAdvapi32.NewProc("OpenProcessToken")
	procCreateProcessAsUserW    = modAdvapi32.NewProc("CreateProcessAsUserW")
	procCreateEnvironmentBlock  = modUserenv.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock = modUserenv.NewProc("DestroyEnvironmentBlock")
)

const (
	SM_CXSCREEN        = 0
	SM_CYSCREEN        = 1
	SM_XVIRTUALSCREEN  = 76
	SM_YVIRTUALSCREEN  = 77
	SM_CXVIRTUALSCREEN = 78
	SM_CYVIRTUALSCREEN = 79
	HORZRES            = 8
	VERTRES            = 10
	SRCCOPY            = 0x00CC0020
	CAPTUREBLT         = 0x40000000
	HALFTONE           = 4
	BI_RGB             = 0
	DIB_RGB_COLORS     = 0

	TH32CS_SNAPPROCESS        = 0x00000002
	PROCESS_QUERY_INFORMATION = 0x0400
	TOKEN_DUPLICATE           = 0x0002
	TOKEN_QUERY               = 0x0008
	TOKEN_ASSIGN_PRIMARY      = 0x0001
	MAXIMUM_ALLOWED           = 0x02000000
	SecurityIdentification    = 2
	TokenPrimary              = 1
	CREATE_NO_WINDOW          = 0x08000000
	CREATE_UNICODE_ENVIRONMENT= 0x00000400

	MOUSEEVENTF_MOVE       = 0x0001
	MOUSEEVENTF_LEFTDOWN   = 0x0002
	MOUSEEVENTF_LEFTUP     = 0x0004
	MOUSEEVENTF_RIGHTDOWN  = 0x0008
	MOUSEEVENTF_RIGHTUP    = 0x0010
	MOUSEEVENTF_MIDDLEDOWN = 0x0020
	MOUSEEVENTF_MIDDLEUP   = 0x0040
	MOUSEEVENTF_WHEEL      = 0x0800
	MOUSEEVENTF_ABSOLUTE   = 0x8000

	KEYEVENTF_EXTENDEDKEY = 0x0001
	KEYEVENTF_KEYUP       = 0x0002
	KEYEVENTF_UNICODE     = 0x0004

	VK_LWIN    = 0x5B
	VK_CONTROL = 0x11
	VK_MENU    = 0x12 // Alt
	VK_DELETE  = 0x2E
	VK_ESCAPE  = 0x1B
	VK_TAB     = 0x09
	VK_RETURN  = 0x0D
	VK_BACK    = 0x08
)

type PROCESSENTRY32W struct {
	DwSize              uint32
	CntUsage            uint32
	Th32ProcessID       uint32
	Th32DefaultHeapID   uintptr
	Th32ModuleID        uint32
	CntThreads          uint32
	Th32ParentProcessID uint32
	PcPriClassBase      int32
	DwFlags             uint32
	SzExeFile           [260]uint16
}

type STARTUPINFOW struct {
	Cb              uint32
	LpReserved      *uint16
	LpDesktop       *uint16
	LpTitle         *uint16
	DwX             uint32
	DwY             uint32
	DwXSize         uint32
	DwYSize         uint32
	DwXCountChars   uint32
	DwYCountChars   uint32
	DwFillAttribute uint32
	DwFlags         uint32
	WShowWindow     uint16
	CbReserved2     uint16
	LpReserved2     *byte
	HStdInput       syscall.Handle
	HStdOutput      syscall.Handle
	HStdError       syscall.Handle
}

type PROCESS_INFORMATION struct {
	HProcess    syscall.Handle
	HThread     syscall.Handle
	DwProcessId uint32
	DwThreadId  uint32
}

type BITMAPINFOHEADER struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type BITMAPINFO struct {
	Header BITMAPINFOHEADER
	Colors [1]uint32
}

func init() {
	if procSetProcessDPIAware.Find() == nil {
		_, _, _ = procSetProcessDPIAware.Call()
	}
}

func attachToActiveDesktop() func() {
	winstaName, _ := syscall.UTF16PtrFromString("WinSta0")
	hWinSta, _, _ := procOpenWindowStationW.Call(
		uintptr(unsafe.Pointer(winstaName)),
		0,
		0x10000000,
	)
	if hWinSta != 0 {
		_, _, _ = procSetProcessWindowStation.Call(hWinSta)
	}

	hDesk, _, _ := procOpenInputDesktop.Call(0, 0, 0x10000000)
	if hDesk == 0 {
		deskName, _ := syscall.UTF16PtrFromString("Default")
		hDesk, _, _ = procOpenDesktopW.Call(
			uintptr(unsafe.Pointer(deskName)),
			0,
			0,
			0x10000000,
		)
	}
	if hDesk != 0 {
		_, _, _ = procSetThreadDesktop.Call(hDesk)
	}

	return func() {
		if hDesk != 0 {
			_, _, _ = procCloseDesktop.Call(hDesk)
		}
		if hWinSta != 0 {
			_, _, _ = procCloseWindowStation.Call(hWinSta)
		}
	}
}

type RECT struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type MONITORINFOEXW struct {
	CbSize    uint32
	RcMonitor RECT
	RcWork    RECT
	DwFlags   uint32
	SzDevice  [32]uint16
}

func GetScreenSize() (int, int) {
	w, _, _ := procGetSystemMetrics.Call(uintptr(SM_CXSCREEN))
	h, _, _ := procGetSystemMetrics.Call(uintptr(SM_CYSCREEN))
	if w <= 0 || h <= 0 {
		w, _, _ = procGetSystemMetrics.Call(uintptr(SM_CXVIRTUALSCREEN))
		h, _, _ = procGetSystemMetrics.Call(uintptr(SM_CYVIRTUALSCREEN))
	}
	if w <= 0 {
		w = 1920
	}
	if h <= 0 {
		h = 1080
	}
	return int(w), int(h)
}

func GetVirtualDesktopRect() (x, y, w, h int) {
	vx, _, _ := procGetSystemMetrics.Call(uintptr(SM_XVIRTUALSCREEN))
	vy, _, _ := procGetSystemMetrics.Call(uintptr(SM_YVIRTUALSCREEN))
	vw, _, _ := procGetSystemMetrics.Call(uintptr(SM_CXVIRTUALSCREEN))
	vh, _, _ := procGetSystemMetrics.Call(uintptr(SM_CYVIRTUALSCREEN))

	if vw <= 0 || vh <= 0 {
		w, h := GetScreenSize()
		return 0, 0, w, h
	}
	return int(vx), int(vy), int(vw), int(vh)
}

var (
	monitorsCache     []MonitorInfo
	monitorsCacheTime time.Time
	monitorsMu        sync.Mutex
)

func GetMonitors() []MonitorInfo {
	monitorsMu.Lock()
	if time.Since(monitorsCacheTime) < 5*time.Second && len(monitorsCache) > 0 {
		m := monitorsCache
		monitorsMu.Unlock()
		return m
	}
	monitorsMu.Unlock()

	cleanup := attachToActiveDesktop()
	defer cleanup()

	var monitors []MonitorInfo
	idx := 1

	enumProc := syscall.NewCallback(func(hMonitor, hdcMonitor, lprcMonitor, dwData uintptr) uintptr {
		var mi MONITORINFOEXW
		mi.CbSize = uint32(unsafe.Sizeof(mi))
		r, _, _ := procGetMonitorInfoW.Call(hMonitor, uintptr(unsafe.Pointer(&mi)))
		if r != 0 {
			w := int(mi.RcMonitor.Right - mi.RcMonitor.Left)
			h := int(mi.RcMonitor.Bottom - mi.RcMonitor.Top)
			isPrimary := (mi.DwFlags & 1) != 0
			name := fmt.Sprintf("Ekranas %d", idx)
			if isPrimary {
				name = fmt.Sprintf("Ekranas %d (Pagrindinis)", idx)
			}
			monitors = append(monitors, MonitorInfo{
				Index:     idx,
				Name:      name,
				X:         int(mi.RcMonitor.Left),
				Y:         int(mi.RcMonitor.Top),
				Width:     w,
				Height:    h,
				IsPrimary: isPrimary,
			})
			idx++
		}
		return 1
	})

	procEnumDisplayMonitors.Call(0, 0, enumProc, 0)

	if len(monitors) == 0 {
		w, h := GetScreenSize()
		monitors = append(monitors, MonitorInfo{
			Index:     1,
			Name:      "Ekranas 1 (Pagrindinis)",
			X:         0,
			Y:         0,
			Width:     w,
			Height:    h,
			IsPrimary: true,
		})
	}

	monitorsMu.Lock()
	monitorsCache = monitors
	monitorsCacheTime = time.Now()
	monitorsMu.Unlock()

	return monitors
}

var (
	captureMu     sync.Mutex
	cachedRawBuf  []byte
	cachedRgbaBuf []byte
	cachedWidth   int
	cachedHeight  int
	prevFrameHash uint64
	prevFrameTime time.Time
	frameCounter  int
)

func computeBufferHash(buf []byte) uint64 {
	var h uint64 = 14695981039346656037
	// Fast sampling every 32 bytes for instant sub-microsecond hash check
	for i := 0; i < len(buf); i += 32 {
		h ^= uint64(buf[i]) | (uint64(buf[i+1]) << 8) | (uint64(buf[i+2]) << 16)
		h *= 1099511628211
	}
	return h
}

func captureLocalScreenJPEG(quality int, displayIndex int, maxWidth int) ([]byte, int, int, []MonitorInfo, error) {
	if quality <= 0 || quality > 100 {
		quality = 60
	}

	cleanup := attachToActiveDesktop()
	defer cleanup()

	monitors := GetMonitors()
	var srcX, srcY, srcW, srcH int

	if displayIndex <= 0 {
		// All monitors / Virtual desktop
		srcX, srcY, srcW, srcH = GetVirtualDesktopRect()
	} else {
		// Find selected monitor
		var targetMon *MonitorInfo
		for _, m := range monitors {
			if m.Index == displayIndex {
				targetMon = &m
				break
			}
		}
		if targetMon != nil {
			srcX, srcY, srcW, srcH = targetMon.X, targetMon.Y, targetMon.Width, targetMon.Height
		} else {
			srcX, srcY = 0, 0
			srcW, srcH = GetScreenSize()
		}
	}

	if srcW <= 0 || srcH <= 0 {
		srcW, srcH = GetScreenSize()
	}

	// Calculate target dimensions if downscaling
	dstW, dstH := srcW, srcH
	if maxWidth > 0 && srcW > maxWidth {
		dstW = maxWidth
		dstH = (srcH * maxWidth) / srcW
	}

	// Lock entire frame capture & encoding pipeline to prevent race conditions and tearing
	captureMu.Lock()
	defer captureMu.Unlock()

	hScreenDC, _, _ := procGetDC.Call(0)
	if hScreenDC == 0 {
		hDesktop, _, _ := procGetDesktopWindow.Call()
		hScreenDC, _, _ = procGetDC.Call(hDesktop)
	}
	if hScreenDC == 0 {
		return nil, 0, 0, monitors, fmt.Errorf("failed to get screen DC")
	}
	defer procReleaseDC.Call(0, hScreenDC)

	hMemDC, _, _ := procCreateCompatibleDC.Call(hScreenDC)
	if hMemDC == 0 {
		return nil, 0, 0, monitors, fmt.Errorf("failed to create memory DC")
	}
	defer procDeleteDC.Call(hMemDC)

	hBitmap, _, _ := procCreateCompatibleBitmap.Call(hScreenDC, uintptr(dstW), uintptr(dstH))
	if hBitmap == 0 {
		return nil, 0, 0, monitors, fmt.Errorf("failed to create compatible bitmap")
	}
	defer procDeleteObject.Call(hBitmap)

	hOld, _, _ := procSelectObject.Call(hMemDC, hBitmap)
	defer procSelectObject.Call(hMemDC, hOld)

	if dstW != srcW || dstH != srcH {
		procSetStretchBltMode.Call(hMemDC, uintptr(HALFTONE))
		ret, _, _ := procStretchBlt.Call(
			hMemDC, 0, 0, uintptr(dstW), uintptr(dstH),
			hScreenDC, uintptr(srcX), uintptr(srcY), uintptr(srcW), uintptr(srcH),
			uintptr(SRCCOPY),
		)
		if ret == 0 {
			return nil, 0, 0, monitors, fmt.Errorf("StretchBlt failed")
		}
	} else {
		ret, _, _ := procBitBlt.Call(hMemDC, 0, 0, uintptr(dstW), uintptr(dstH), hScreenDC, uintptr(srcX), uintptr(srcY), uintptr(SRCCOPY))
		if ret == 0 {
			return nil, 0, 0, monitors, fmt.Errorf("BitBlt failed")
		}
	}

	var bi BITMAPINFO
	bi.Header.BiSize = uint32(unsafe.Sizeof(bi.Header))
	bi.Header.BiWidth = int32(dstW)
	bi.Header.BiHeight = -int32(dstH) // Top-down DIB
	bi.Header.BiPlanes = 1
	bi.Header.BiBitCount = 32
	bi.Header.BiCompression = BI_RGB

	bufSize := dstW * dstH * 4

	// If resolution changed or buffer not allocated, reset buffers and diff state
	if cachedWidth != dstW || cachedHeight != dstH || len(cachedRawBuf) != bufSize || len(cachedRgbaBuf) != bufSize {
		cachedRawBuf = make([]byte, bufSize)
		cachedRgbaBuf = make([]byte, bufSize)
		cachedWidth = dstW
		cachedHeight = dstH
		prevFrameHash = 0
		frameCounter = 0
	}

	res, _, _ := procGetDIBits.Call(
		hMemDC,
		hBitmap,
		0,
		uintptr(dstH),
		uintptr(unsafe.Pointer(&cachedRawBuf[0])),
		uintptr(unsafe.Pointer(&bi)),
		uintptr(DIB_RGB_COLORS),
	)
	if res == 0 {
		return nil, 0, 0, monitors, fmt.Errorf("GetDIBits failed")
	}

	currentHash := computeBufferHash(cachedRawBuf)

	isSame := (currentHash == prevFrameHash && prevFrameHash != 0)
	elapsed := time.Since(prevFrameTime)
	if isSame && elapsed < 2000*time.Millisecond && frameCounter < 20 {
		frameCounter++
		return []byte("NO_CHANGE"), dstW, dstH, monitors, nil
	}
	prevFrameHash = currentHash
	prevFrameTime = time.Now()
	frameCounter = 0

	// Copy & convert BGRA -> RGBA cleanly into cachedRgbaBuf without mutating raw buffer
	for i := 0; i < bufSize; i += 4 {
		cachedRgbaBuf[i] = cachedRawBuf[i+2]   // R
		cachedRgbaBuf[i+1] = cachedRawBuf[i+1] // G
		cachedRgbaBuf[i+2] = cachedRawBuf[i]   // B
		cachedRgbaBuf[i+3] = 255               // A
	}

	img := &image.RGBA{
		Pix:    cachedRgbaBuf,
		Stride: dstW * 4,
		Rect:   image.Rect(0, 0, dstW, dstH),
	}

	var buf bytes.Buffer
	buf.Grow(bufSize / 8) // Pre-allocate buffer for JPEG
	err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality})
	if err != nil {
		return nil, 0, 0, monitors, err
	}

	return buf.Bytes(), dstW, dstH, monitors, nil
}

// Session Worker Implementation for Service in Session 0
var (
	workerMu         sync.Mutex
	lastWorkerPort   = 28799
	localTileDiffer  = &TileDiffer{}
	workerHTTPClient = &http.Client{
		Timeout: 1500 * time.Millisecond,
		Transport: &http.Transport{
			MaxIdleConns:        4,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
		},
	}
)

// captureLocalScreenBinary captures the screen via GDI and encodes only changed 128x128 tiles
// (or a full JPEG keyframe if >55% changed or forceFull is true).
func captureLocalScreenBinary(quality int, displayIndex int, maxWidth int, forceFull bool) ([]byte, int, int, []MonitorInfo, error) {
	cleanup := attachToActiveDesktop()
	defer cleanup()

	monitors := GetMonitors()
	var srcX, srcY, srcW, srcH int
	if displayIndex <= 0 {
		srcX, srcY, srcW, srcH = GetVirtualDesktopRect()
	} else {
		var targetMon *MonitorInfo
		for _, m := range monitors {
			if m.Index == displayIndex {
				targetMon = &m
				break
			}
		}
		if targetMon != nil {
			srcX, srcY, srcW, srcH = targetMon.X, targetMon.Y, targetMon.Width, targetMon.Height
		} else {
			srcX, srcY = 0, 0
			srcW, srcH = GetScreenSize()
		}
	}
	if srcW <= 0 || srcH <= 0 {
		srcW, srcH = GetScreenSize()
	}

	dstW, dstH := srcW, srcH
	if maxWidth > 0 && srcW > maxWidth {
		dstW = maxWidth
		dstH = (srcH * maxWidth) / srcW
	}

	captureMu.Lock()
	defer captureMu.Unlock()

	hScreenDC, _, _ := procGetDC.Call(0)
	if hScreenDC == 0 {
		return nil, 0, 0, monitors, fmt.Errorf("GetDC failed")
	}
	defer procReleaseDC.Call(0, hScreenDC)

	hMemDC, _, _ := procCreateCompatibleDC.Call(hScreenDC)
	if hMemDC == 0 {
		return nil, 0, 0, monitors, fmt.Errorf("CreateCompatibleDC failed")
	}
	defer procDeleteDC.Call(hMemDC)

	hBitmap, _, _ := procCreateCompatibleBitmap.Call(hScreenDC, uintptr(dstW), uintptr(dstH))
	if hBitmap == 0 {
		return nil, 0, 0, monitors, fmt.Errorf("CreateCompatibleBitmap failed")
	}
	defer procDeleteObject.Call(hBitmap)

	hOld, _, _ := procSelectObject.Call(hMemDC, hBitmap)
	defer procSelectObject.Call(hMemDC, hOld)

	if dstW != srcW || dstH != srcH {
		procSetStretchBltMode.Call(hMemDC, HALFTONE)
		ret, _, _ := procStretchBlt.Call(hMemDC, 0, 0, uintptr(dstW), uintptr(dstH), hScreenDC, uintptr(srcX), uintptr(srcY), uintptr(srcW), uintptr(srcH), uintptr(SRCCOPY))
		if ret == 0 {
			return nil, 0, 0, monitors, fmt.Errorf("StretchBlt failed")
		}
	} else {
		ret, _, _ := procBitBlt.Call(hMemDC, 0, 0, uintptr(dstW), uintptr(dstH), hScreenDC, uintptr(srcX), uintptr(srcY), uintptr(SRCCOPY))
		if ret == 0 {
			return nil, 0, 0, monitors, fmt.Errorf("BitBlt failed")
		}
	}

	var bi BITMAPINFO
	bi.Header.BiSize = uint32(unsafe.Sizeof(bi.Header))
	bi.Header.BiWidth = int32(dstW)
	bi.Header.BiHeight = -int32(dstH)
	bi.Header.BiPlanes = 1
	bi.Header.BiBitCount = 32
	bi.Header.BiCompression = BI_RGB

	bufSize := dstW * dstH * 4
	if cachedWidth != dstW || cachedHeight != dstH || len(cachedRawBuf) != bufSize || len(cachedRgbaBuf) != bufSize {
		cachedRawBuf = make([]byte, bufSize)
		cachedRgbaBuf = make([]byte, bufSize)
		cachedWidth = dstW
		cachedHeight = dstH
	}

	res, _, _ := procGetDIBits.Call(
		hMemDC,
		hBitmap,
		0,
		uintptr(dstH),
		uintptr(unsafe.Pointer(&cachedRawBuf[0])),
		uintptr(unsafe.Pointer(&bi)),
		uintptr(DIB_RGB_COLORS),
	)
	if res == 0 {
		return nil, 0, 0, monitors, fmt.Errorf("GetDIBits failed")
	}

	// Fast BGRA -> RGBA conversion
	for i := 0; i < bufSize; i += 4 {
		cachedRgbaBuf[i] = cachedRawBuf[i+2]
		cachedRgbaBuf[i+1] = cachedRawBuf[i+1]
		cachedRgbaBuf[i+2] = cachedRawBuf[i]
		cachedRgbaBuf[i+3] = 255
	}

	img := &image.RGBA{
		Pix:    cachedRgbaBuf,
		Stride: dstW * 4,
		Rect:   image.Rect(0, 0, dstW, dstH),
	}

	pkt, noChange, err := localTileDiffer.EncodeRGBA(img, quality, forceFull)
	if err != nil {
		return nil, dstW, dstH, monitors, err
	}
	if noChange {
		return nil, dstW, dstH, monitors, nil
	}
	return pkt, dstW, dstH, monitors, nil
}

func CaptureScreenBinary(quality int, displayIndex int, maxWidth int, forceFull bool) ([]byte, int, int, []MonitorInfo, error) {
	if getCurrentSessionID() != 0 {
		return captureLocalScreenBinary(quality, displayIndex, maxWidth, forceFull)
	}

	if err := ensureWorkerRunning(); err == nil {
		ff := 0
		if forceFull {
			ff = 1
		}
		url := fmt.Sprintf("http://127.0.0.1:%d/capture_binary?quality=%d&display=%d&max_width=%d&full=%d", lastWorkerPort, quality, displayIndex, maxWidth, ff)
		resp, err := workerHTTPClient.Get(url)
		if err == nil && resp.StatusCode == http.StatusOK {
			defer resp.Body.Close()
			w, _ := strconv.Atoi(resp.Header.Get("X-Screen-Width"))
			h, _ := strconv.Atoi(resp.Header.Get("X-Screen-Height"))
			var monitors []MonitorInfo
			if monHdr := resp.Header.Get("X-Monitors-Json"); monHdr != "" {
				_ = json.Unmarshal([]byte(monHdr), &monitors)
			}
			if resp.Header.Get("X-Screen-Status") == "no_change" {
				return nil, w, h, monitors, nil
			}
			pkt, err := io.ReadAll(resp.Body)
			if err == nil && len(pkt) >= 8 {
				return pkt, w, h, monitors, nil
			}
		}
	}

	return captureLocalScreenBinary(quality, displayIndex, maxWidth, forceFull)
}

func getCurrentSessionID() uint32 {
	var sessionID uint32
	pid := os.Getpid()
	r, _, _ := procProcessIdToSessionId.Call(uintptr(pid), uintptr(unsafe.Pointer(&sessionID)))
	if r != 0 {
		return sessionID
	}
	return 0
}

func getActiveConsoleSessionID() uint32 {
	r, _, _ := procWTSGetActiveConsoleSessionId.Call()
	if r != 0xFFFFFFFF && r != 0 {
		return uint32(r)
	}

	// Fallback: search for explorer.exe session
	hSnap, _, _ := procCreateToolhelp32Snapshot.Call(TH32CS_SNAPPROCESS, 0)
	if hSnap != 0 && hSnap != uintptr(syscall.InvalidHandle) {
		defer procCloseHandle.Call(hSnap)
		var pe PROCESSENTRY32W
		pe.DwSize = uint32(unsafe.Sizeof(pe))
		if r1, _, _ := procProcess32FirstW.Call(hSnap, uintptr(unsafe.Pointer(&pe))); r1 != 0 {
			for {
				name := syscall.UTF16ToString(pe.SzExeFile[:])
				if name == "explorer.exe" {
					var sID uint32
					if r2, _, _ := procProcessIdToSessionId.Call(uintptr(pe.Th32ProcessID), uintptr(unsafe.Pointer(&sID))); r2 != 0 && sID > 0 {
						return sID
					}
				}
				if r3, _, _ := procProcess32NextW.Call(hSnap, uintptr(unsafe.Pointer(&pe))); r3 == 0 {
					break
				}
			}
		}
	}
	return 1
}

func getActiveSessionUserToken(sessionID uint32) (syscall.Handle, error) {
	var hToken syscall.Handle
	r, _, err := procWTSQueryUserToken.Call(uintptr(sessionID), uintptr(unsafe.Pointer(&hToken)))
	if r != 0 && hToken != 0 {
		return hToken, nil
	}

	// Fallback: steal token from explorer.exe running in that session
	hSnap, _, _ := procCreateToolhelp32Snapshot.Call(TH32CS_SNAPPROCESS, 0)
	if hSnap != 0 && hSnap != uintptr(syscall.InvalidHandle) {
		defer procCloseHandle.Call(hSnap)
		var pe PROCESSENTRY32W
		pe.DwSize = uint32(unsafe.Sizeof(pe))
		if r1, _, _ := procProcess32FirstW.Call(hSnap, uintptr(unsafe.Pointer(&pe))); r1 != 0 {
			for {
				name := syscall.UTF16ToString(pe.SzExeFile[:])
				if name == "explorer.exe" {
					var sID uint32
					if r2, _, _ := procProcessIdToSessionId.Call(uintptr(pe.Th32ProcessID), uintptr(unsafe.Pointer(&sID))); r2 != 0 && sID == sessionID {
						hProc, _, _ := procOpenProcess.Call(PROCESS_QUERY_INFORMATION, 0, uintptr(pe.Th32ProcessID))
						if hProc != 0 {
							var hProcToken syscall.Handle
							r3, _, _ := procOpenProcessToken.Call(hProc, TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY|TOKEN_QUERY, uintptr(unsafe.Pointer(&hProcToken)))
							procCloseHandle.Call(hProc)
							if r3 != 0 && hProcToken != 0 {
								return hProcToken, nil
							}
						}
					}
				}
				if r4, _, _ := procProcess32NextW.Call(hSnap, uintptr(unsafe.Pointer(&pe))); r4 == 0 {
					break
				}
			}
		}
	}

	return 0, fmt.Errorf("failed to query user token for session %d: %v", sessionID, err)
}

func isWorkerAlive(port int) bool {
	client := http.Client{Timeout: 300 * time.Millisecond}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/ping", port))
	if err == nil && resp.StatusCode == http.StatusOK {
		resp.Body.Close()
		return true
	}
	return false
}

func ensureWorkerRunning() error {
	workerMu.Lock()
	defer workerMu.Unlock()

	if isWorkerAlive(lastWorkerPort) {
		return nil
	}

	sessionID := getActiveConsoleSessionID()
	hToken, err := getActiveSessionUserToken(sessionID)
	if err != nil {
		return fmt.Errorf("cannot get user token for session %d: %w", sessionID, err)
	}
	defer procCloseHandle.Call(uintptr(hToken))

	var hPrimaryToken syscall.Handle
	r, _, err := procDuplicateTokenEx.Call(
		uintptr(hToken),
		MAXIMUM_ALLOWED,
		0,
		SecurityIdentification,
		TokenPrimary,
		uintptr(unsafe.Pointer(&hPrimaryToken)),
	)
	if r == 0 || hPrimaryToken == 0 {
		return fmt.Errorf("DuplicateTokenEx failed: %w", err)
	}
	defer procCloseHandle.Call(uintptr(hPrimaryToken))

	exePath, err := os.Executable()
	if err != nil {
		return err
	}

	var pEnv uintptr
	_, _, _ = procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&pEnv)), uintptr(hPrimaryToken), 0)
	defer func() {
		if pEnv != 0 {
			_, _, _ = procDestroyEnvironmentBlock.Call(pEnv)
		}
	}()

	desktopStr, _ := syscall.UTF16PtrFromString("winsta0\\default")
	var si STARTUPINFOW
	si.Cb = uint32(unsafe.Sizeof(si))
	si.LpDesktop = desktopStr

	cmdLine, _ := syscall.UTF16PtrFromString(fmt.Sprintf("\"%s\" --desktop-worker --port=%d", exePath, lastWorkerPort))
	var pi PROCESS_INFORMATION

	r, _, err = procCreateProcessAsUserW.Call(
		uintptr(hPrimaryToken),
		0,
		uintptr(unsafe.Pointer(cmdLine)),
		0,
		0,
		0,
		CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,
		pEnv,
		0,
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r == 0 {
		return fmt.Errorf("CreateProcessAsUserW failed: %w", err)
	}
	procCloseHandle.Call(uintptr(pi.HThread))
	procCloseHandle.Call(uintptr(pi.HProcess))

	// Wait up to 1.5s for worker HTTP server to start
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if isWorkerAlive(lastWorkerPort) {
			return nil
		}
		time.Sleep(60 * time.Millisecond)
	}

	return nil
}

func CaptureScreenJPEG(quality int, displayIndex int, maxWidth int) ([]byte, int, int, []MonitorInfo, error) {
	currentSession := getCurrentSessionID()
	if currentSession != 0 {
		return captureLocalScreenJPEG(quality, displayIndex, maxWidth)
	}

	// Service in Session 0: delegate to Session Worker
	if err := ensureWorkerRunning(); err == nil {
		client := http.Client{Timeout: 1500 * time.Millisecond}
		url := fmt.Sprintf("http://127.0.0.1:%d/capture?quality=%d&display=%d&max_width=%d", lastWorkerPort, quality, displayIndex, maxWidth)
		resp, err := client.Get(url)
		if err == nil && resp.StatusCode == http.StatusOK {
			defer resp.Body.Close()
			w, _ := strconv.Atoi(resp.Header.Get("X-Screen-Width"))
			h, _ := strconv.Atoi(resp.Header.Get("X-Screen-Height"))
			if w <= 0 {
				w = 1920
			}
			if h <= 0 {
				h = 1080
			}
			var monitors []MonitorInfo
			if monHdr := resp.Header.Get("X-Monitors-Json"); monHdr != "" {
				_ = json.Unmarshal([]byte(monHdr), &monitors)
			}
			if resp.Header.Get("X-Screen-Status") == "no_change" {
				return []byte("NO_CHANGE"), w, h, monitors, nil
			}
			imgBytes, err := io.ReadAll(resp.Body)
			if err == nil {
				if string(imgBytes) == "NO_CHANGE" {
					return []byte("NO_CHANGE"), w, h, monitors, nil
				}
				if len(imgBytes) > 100 {
					return imgBytes, w, h, monitors, nil
				}
			}
		}
	}

	// Fallback to local GDI capture
	return captureLocalScreenJPEG(quality, displayIndex, maxWidth)
}

func RunWorker(port int) {
	log.Printf("[DesktopWorker] Starting session worker on port %d (Session %d, PID %d)...", port, getCurrentSessionID(), os.Getpid())

	var lastActive time.Time = time.Now()
	var actMu sync.Mutex

	touch := func() {
		actMu.Lock()
		lastActive = time.Now()
		actMu.Unlock()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		touch()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	mux.HandleFunc("/monitors", func(w http.ResponseWriter, r *http.Request) {
		touch()
		monitors := GetMonitors()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(monitors)
	})

	mux.HandleFunc("/capture", func(w http.ResponseWriter, r *http.Request) {
		touch()
		q, _ := strconv.Atoi(r.URL.Query().Get("quality"))
		if q <= 0 {
			q = 60
		}
		display, _ := strconv.Atoi(r.URL.Query().Get("display"))
		maxWidth, _ := strconv.Atoi(r.URL.Query().Get("max_width"))

		jpegBytes, width, height, monitors, err := captureLocalScreenJPEG(q, display, maxWidth)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		monBytes, _ := json.Marshal(monitors)
		w.Header().Set("X-Screen-Width", strconv.Itoa(width))
		w.Header().Set("X-Screen-Height", strconv.Itoa(height))
		w.Header().Set("X-Monitors-Json", string(monBytes))

		if string(jpegBytes) == "NO_CHANGE" {
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("X-Screen-Status", "no_change")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("NO_CHANGE"))
			return
		}

		w.Header().Set("Content-Type", "image/jpeg")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(jpegBytes)
	})

	mux.HandleFunc("/capture_binary", func(w http.ResponseWriter, r *http.Request) {
		touch()
		q, _ := strconv.Atoi(r.URL.Query().Get("quality"))
		if q <= 0 {
			q = 55
		}
		display, _ := strconv.Atoi(r.URL.Query().Get("display"))
		maxWidth, _ := strconv.Atoi(r.URL.Query().Get("max_width"))
		forceFull := r.URL.Query().Get("full") == "1"

		pkt, width, height, monitors, err := captureLocalScreenBinary(q, display, maxWidth, forceFull)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		monBytes, _ := json.Marshal(monitors)
		w.Header().Set("X-Screen-Width", strconv.Itoa(width))
		w.Header().Set("X-Screen-Height", strconv.Itoa(height))
		w.Header().Set("X-Monitors-Json", string(monBytes))

		if len(pkt) == 0 {
			w.Header().Set("X-Screen-Status", "no_change")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pkt)
	})

	mux.HandleFunc("/clipboard", func(w http.ResponseWriter, r *http.Request) {
		touch()
		if r.Method == http.MethodPost {
			var body struct {
				Text string `json:"text"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := setLocalClipboardText(body.Text); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		txt, err := getLocalClipboardText()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"text": txt})
	})

	mux.HandleFunc("/input", func(w http.ResponseWriter, r *http.Request) {
		touch()
		var ev InputEvent
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := injectLocalInput(ev); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	server := &http.Server{
		Addr:    fmt.Sprintf("127.0.0.1:%d", port),
		Handler: mux,
	}

	// Auto-exit if idle for 3 minutes
	go func() {
		for {
			time.Sleep(15 * time.Second)
			actMu.Lock()
			idle := time.Since(lastActive)
			actMu.Unlock()
			if idle > 3*time.Minute {
				log.Println("[DesktopWorker] Idle timeout reached, exiting worker...")
				_ = server.Shutdown(context.Background())
				os.Exit(0)
			}
		}
	}()

	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Printf("[DesktopWorker] Server error: %v", err)
	}
}

func InjectInput(ev InputEvent) error {
	currentSession := getCurrentSessionID()
	if currentSession != 0 {
		return injectLocalInput(ev)
	}

	// Service in Session 0: delegate to Session Worker
	if err := ensureWorkerRunning(); err == nil {
		evBytes, _ := json.Marshal(ev)
		client := http.Client{Timeout: 800 * time.Millisecond}
		resp, err := client.Post(fmt.Sprintf("http://127.0.0.1:%d/input", lastWorkerPort), "application/json", bytes.NewReader(evBytes))
		if err == nil {
			resp.Body.Close()
			return nil
		}
	}

	return injectLocalInput(ev)
}

func injectLocalInput(ev InputEvent) error {
	cleanup := attachToActiveDesktop()
	defer cleanup()

	// Calculate absolute desktop coordinates based on display and scaling
	calcCoords := func(x, y, clientW, clientH, displayIdx int) (int, int) {
		if clientW <= 0 || clientH <= 0 {
			return x, y
		}
		if displayIdx <= 0 {
			// All monitors / Virtual desktop
			vx, vy, vw, vh := GetVirtualDesktopRect()
			rx := vx + (x * vw) / clientW
			ry := vy + (y * vh) / clientH
			return rx, ry
		}

		monitors := GetMonitors()
		for _, m := range monitors {
			if m.Index == displayIdx {
				rx := m.X + (x * m.Width) / clientW
				ry := m.Y + (y * m.Height) / clientH
				return rx, ry
			}
		}

		// Fallback
		sw, sh := GetScreenSize()
		return (x * sw) / clientW, (y * sh) / clientH
	}

	targetX, targetY := calcCoords(ev.X, ev.Y, ev.ClientW, ev.ClientH, ev.DisplayIndex)

	switch ev.Type {
	case EventMouseMove:
		if ev.X >= 0 && ev.Y >= 0 {
			_, _, _ = procSetCursorPos.Call(uintptr(targetX), uintptr(targetY))
		}

	case EventMouseDown:
		if ev.X >= 0 && ev.Y >= 0 {
			_, _, _ = procSetCursorPos.Call(uintptr(targetX), uintptr(targetY))
		}
		var flag uintptr = MOUSEEVENTF_LEFTDOWN
		if ev.Button == 1 {
			flag = MOUSEEVENTF_MIDDLEDOWN
		} else if ev.Button == 2 {
			flag = MOUSEEVENTF_RIGHTDOWN
		}
		_, _, _ = procMouseEvent.Call(flag, 0, 0, 0, 0)

	case EventMouseUp:
		if ev.X >= 0 && ev.Y >= 0 {
			_, _, _ = procSetCursorPos.Call(uintptr(targetX), uintptr(targetY))
		}
		var flag uintptr = MOUSEEVENTF_LEFTUP
		if ev.Button == 1 {
			flag = MOUSEEVENTF_MIDDLEUP
		} else if ev.Button == 2 {
			flag = MOUSEEVENTF_RIGHTUP
		}
		_, _, _ = procMouseEvent.Call(flag, 0, 0, 0, 0)

	case EventMouseScroll:
		delta := -ev.DeltaY * 20
		_, _, _ = procMouseEvent.Call(uintptr(MOUSEEVENTF_WHEEL), 0, 0, uintptr(delta), 0)

	case EventKeyDown:
		vk := mapKeyToVK(ev.Key, ev.KeyCode)
		if vk == 0 && len(ev.Key) > 0 {
			runes := []rune(ev.Key)
			if len(runes) == 1 {
				res, _, _ := procVkKeyScanW.Call(uintptr(runes[0]))
				low := uint16(res & 0xFF)
				if low != 0xFF && low > 0 {
					vk = low
				}
			}
		}
		if vk > 0 {
			scan, _, _ := procMapVirtualKeyW.Call(uintptr(vk), 0)
			_, _, _ = procKeybdEvent.Call(uintptr(vk), scan, 0, 0)
		} else if len(ev.Key) == 1 {
			r := rune(ev.Key[0])
			_, _, _ = procKeybdEvent.Call(0, uintptr(r), uintptr(KEYEVENTF_UNICODE), 0)
		}

	case EventKeyUp:
		vk := mapKeyToVK(ev.Key, ev.KeyCode)
		if vk == 0 && len(ev.Key) > 0 {
			runes := []rune(ev.Key)
			if len(runes) == 1 {
				res, _, _ := procVkKeyScanW.Call(uintptr(runes[0]))
				low := uint16(res & 0xFF)
				if low != 0xFF && low > 0 {
					vk = low
				}
			}
		}
		if vk > 0 {
			scan, _, _ := procMapVirtualKeyW.Call(uintptr(vk), 0)
			_, _, _ = procKeybdEvent.Call(uintptr(vk), scan, uintptr(KEYEVENTF_KEYUP), 0)
		} else if len(ev.Key) == 1 {
			r := rune(ev.Key[0])
			_, _, _ = procKeybdEvent.Call(0, uintptr(r), uintptr(KEYEVENTF_UNICODE|KEYEVENTF_KEYUP), 0)
		}

	case EventKeyCombo:
		switch ev.Combo {
		case "win":
			_, _, _ = procKeybdEvent.Call(uintptr(VK_LWIN), 0, 0, 0)
			time.Sleep(20 * time.Millisecond)
			_, _, _ = procKeybdEvent.Call(uintptr(VK_LWIN), 0, uintptr(KEYEVENTF_KEYUP), 0)

		case "ctrl_alt_del":
			_, _, _ = procKeybdEvent.Call(uintptr(VK_CONTROL), 0, 0, 0)
			_, _, _ = procKeybdEvent.Call(uintptr(0x10), 0, 0, 0) // Shift
			_, _, _ = procKeybdEvent.Call(uintptr(VK_ESCAPE), 0, 0, 0)
			time.Sleep(30 * time.Millisecond)
			_, _, _ = procKeybdEvent.Call(uintptr(VK_ESCAPE), 0, uintptr(KEYEVENTF_KEYUP), 0)
			_, _, _ = procKeybdEvent.Call(uintptr(0x10), 0, uintptr(KEYEVENTF_KEYUP), 0)
			_, _, _ = procKeybdEvent.Call(uintptr(VK_CONTROL), 0, uintptr(KEYEVENTF_KEYUP), 0)

		case "alt_tab":
			_, _, _ = procKeybdEvent.Call(uintptr(VK_MENU), 0, 0, 0)
			_, _, _ = procKeybdEvent.Call(uintptr(VK_TAB), 0, 0, 0)
			time.Sleep(30 * time.Millisecond)
			_, _, _ = procKeybdEvent.Call(uintptr(VK_TAB), 0, uintptr(KEYEVENTF_KEYUP), 0)
			_, _, _ = procKeybdEvent.Call(uintptr(VK_MENU), 0, uintptr(KEYEVENTF_KEYUP), 0)
		}
	}

	return nil
}

func mapKeyToVK(key string, keyCode int) uint16 {
	switch key {
	case "Enter":
		return VK_RETURN
	case "Backspace":
		return VK_BACK
	case "Tab":
		return VK_TAB
	case "Escape":
		return VK_ESCAPE
	case "Control":
		return VK_CONTROL
	case "Alt":
		return VK_MENU
	case "Shift":
		return 0x10
	case "Delete":
		return VK_DELETE
	case "ArrowLeft":
		return 0x25
	case "ArrowUp":
		return 0x26
	case "ArrowRight":
		return 0x27
	case "ArrowDown":
		return 0x28
	case "Home":
		return 0x24
	case "End":
		return 0x23
	case "PageUp":
		return 0x21
	case "PageDown":
		return 0x22
	case "F1":
		return 0x70
	case "F2":
		return 0x71
	case "F3":
		return 0x72
	case "F4":
		return 0x73
	case "F5":
		return 0x74
	case "F6":
		return 0x75
	case "F7":
		return 0x76
	case "F8":
		return 0x77
	case "F9":
		return 0x78
	case "F10":
		return 0x79
	case "F11":
		return 0x7A
	case "F12":
		return 0x7B
	}
	if keyCode > 0 && keyCode < 256 {
		return uint16(keyCode)
	}
	return 0
}
