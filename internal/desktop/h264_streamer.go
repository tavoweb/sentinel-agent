package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	FrameTypeH264Key   byte = 0x03
	FrameTypeH264Delta byte = 0x04
)

var (
	ffmpegOnce    sync.Once
	cachedFFmpeg  string
	cachedEncoder string
)

// PackH264Packet wraps a raw Annex-B H.264 Access Unit into the Sentinel binary wire format.
func PackH264Packet(isKey bool, width, height int, timestampMs uint32, annexB []byte) []byte {
	out := make([]byte, 12+len(annexB))
	out[0] = BinaryMagic
	if isKey {
		out[1] = FrameTypeH264Key
	} else {
		out[1] = FrameTypeH264Delta
	}
	binary.BigEndian.PutUint16(out[2:4], uint16(width))
	binary.BigEndian.PutUint16(out[4:6], uint16(height))
	binary.BigEndian.PutUint16(out[6:8], 0)
	binary.BigEndian.PutUint32(out[8:12], timestampMs)
	copy(out[12:], annexB)
	return out
}

// FindFFmpegPath locates ffmpeg next to the agent executable or in system PATH.
func FindFFmpegPath() string {
	ffmpegOnce.Do(func() {
		exe, _ := os.Executable()
		exeDir := filepath.Dir(exe)
		candidates := []string{}
		if runtime.GOOS == "windows" {
			candidates = append(candidates,
				filepath.Join(exeDir, "ffmpeg.exe"),
				`C:\Program Files\MonitorAgent\ffmpeg.exe`,
				`C:\ffmpeg\bin\ffmpeg.exe`,
			)
		} else {
			candidates = append(candidates,
				filepath.Join(exeDir, "ffmpeg"),
				"/usr/bin/ffmpeg",
				"/usr/local/bin/ffmpeg",
			)
		}
		for _, c := range candidates {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				cachedFFmpeg = c
				break
			}
		}
		if cachedFFmpeg == "" {
			if p, err := exec.LookPath("ffmpeg"); err == nil {
				cachedFFmpeg = p
			}
		}
		if cachedFFmpeg != "" {
			cachedEncoder = detectBestEncoder(cachedFFmpeg)
		}
	})
	return cachedFFmpeg
}

// GetH264EncoderName returns the detected H.264 encoder name (empty if unavailable).
func GetH264EncoderName() string {
	FindFFmpegPath()
	return cachedEncoder
}

func detectBestEncoder(ffmpegPath string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, ffmpegPath, "-hide_banner", "-encoders").Output()
	if err != nil {
		return "libx264"
	}
	txt := string(out)
	var order []string
	switch runtime.GOOS {
	case "windows":
		order = []string{"h264_nvenc", "h264_qsv", "h264_amf", "h264_mf", "libx264"}
	case "darwin":
		order = []string{"h264_videotoolbox", "libx264"}
	default:
		order = []string{"h264_nvenc", "h264_vaapi", "libx264"}
	}
	for _, enc := range order {
		if strings.Contains(txt, enc) {
			return enc
		}
	}
	return "libx264"
}

// RunH264Stream starts a zero-latency 60 FPS H.264 Annex-B video capture stream and invokes onPacket
// for each complete Access Unit (SPS+PPS+IDR keyframes and P-frame deltas).
func RunH264Stream(ctx context.Context, displayIndex, maxWidth, fps, bitrateKbps int, onPacket func(pkt []byte) error) error {
	ffmpegPath := FindFFmpegPath()
	if ffmpegPath == "" {
		return fmt.Errorf("ffmpeg not found")
	}
	if fps <= 0 {
		fps = 60
	}
	if bitrateKbps <= 0 {
		bitrateKbps = 4000
	}

	monitors := GetMonitors()
	srcX, srcY, srcW, srcH := 0, 0, 1920, 1080
	if len(monitors) > 0 {
		if displayIndex > 0 {
			for _, m := range monitors {
				if m.Index == displayIndex {
					srcX, srcY, srcW, srcH = m.X, m.Y, m.Width, m.Height
					break
				}
			}
		} else {
			// Primary monitor by default for clean 60 FPS encoding
			srcX, srcY, srcW, srcH = monitors[0].X, monitors[0].Y, monitors[0].Width, monitors[0].Height
		}
	}

	outW, outH := srcW, srcH
	if maxWidth > 0 && outW > maxWidth {
		outH = (outH * maxWidth) / outW
		outW = maxWidth
	}
	// H.264 requires even dimensions
	outW = outW &^ 1
	outH = outH &^ 1
	if outW < 320 {
		outW = 1280
	}
	if outH < 240 {
		outH = 720
	}

	args := []string{"-hide_banner", "-loglevel", "error"}

	switch runtime.GOOS {
	case "windows":
		args = append(args,
			"-f", "gdigrab",
			"-framerate", strconv.Itoa(fps),
			"-draw_mouse", "1",
			"-offset_x", strconv.Itoa(srcX),
			"-offset_y", strconv.Itoa(srcY),
			"-video_size", fmt.Sprintf("%dx%d", srcW, srcH),
			"-i", "desktop",
		)
	case "darwin":
		args = append(args,
			"-f", "avfoundation",
			"-framerate", strconv.Itoa(fps),
			"-capture_cursor", "1",
			"-i", "1:none",
		)
	default:
		dispEnv := os.Getenv("DISPLAY")
		if dispEnv == "" {
			dispEnv = ":0.0"
		}
		args = append(args,
			"-f", "x11grab",
			"-framerate", strconv.Itoa(fps),
			"-video_size", fmt.Sprintf("%dx%d", srcW, srcH),
			"-i", fmt.Sprintf("%s+%d,%d", dispEnv, srcX, srcY),
		)
	}

	if outW != srcW || outH != srcH {
		args = append(args, "-vf", fmt.Sprintf("scale=%d:%d:flags=fast_bilinear", outW, outH))
	}

	enc := GetH264EncoderName()
	args = append(args, "-c:v", enc, "-pix_fmt", "yuv420p", "-bf", "0", "-g", strconv.Itoa(fps*2))

	switch enc {
	case "h264_nvenc":
		args = append(args, "-preset", "p1", "-tune", "ull", "-zerolatency", "1", "-rc", "cbr")
	case "h264_qsv":
		args = append(args, "-preset", "veryfast", "-low_power", "1")
	case "h264_mf":
		args = append(args, "-rate_control", "cbr", "-scenario", "live_streaming")
	case "h264_videotoolbox":
		args = append(args, "-realtime", "true", "-allow_sw", "1")
	default: // libx264
		args = append(args, "-preset", "ultrafast", "-tune", "zerolatency", "-profile:v", "baseline", "-x264-params", "repeat-headers=1:scenecut=0")
	}

	args = append(args,
		"-b:v", fmt.Sprintf("%dk", bitrateKbps),
		"-maxrate", fmt.Sprintf("%dk", bitrateKbps),
		"-bufsize", fmt.Sprintf("%dk", bitrateKbps/2),
		"-f", "h264",
		"pipe:1",
	)

	cmd := exec.CommandContext(ctx, ffmpegPath, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	return parseAnnexBStream(stdout, outW, outH, onPacket)
}

// parseAnnexBStream splits an Annex-B H.264 stream (00 00 00 01 start codes) into Access Units.
// SPS (7), PPS (8), and IDR (5) NAL units are grouped together into Keyframe packets so
// WebCodecs VideoDecoder can decode immediately on connect or seek.
func parseAnnexBStream(r io.Reader, width, height int, onPacket func(pkt []byte) error) error {
	br := bufio.NewReaderSize(r, 256*1024)
	startTime := time.Now()

	var buf []byte
	tmp := make([]byte, 32*1024)

	var pendingHeaders []byte
	var currentAU []byte
	currentIsKey := false

	flushAU := func() error {
		if len(currentAU) == 0 {
			return nil
		}
		var payload []byte
		if currentIsKey && len(pendingHeaders) > 0 {
			payload = make([]byte, len(pendingHeaders)+len(currentAU))
			copy(payload, pendingHeaders)
			copy(payload[len(pendingHeaders):], currentAU)
		} else {
			payload = make([]byte, len(currentAU))
			copy(payload, currentAU)
		}
		ts := uint32(time.Since(startTime).Milliseconds())
		pkt := PackH264Packet(currentIsKey, width, height, ts, payload)
		currentAU = currentAU[:0]
		currentIsKey = false
		return onPacket(pkt)
	}

	processNAL := func(nal []byte) error {
		if len(nal) < 5 {
			return nil
		}
		// nal starts with 00 00 00 01 (or 00 00 01)
		hdrIdx := 4
		if nal[2] == 1 {
			hdrIdx = 3
		}
		if hdrIdx >= len(nal) {
			return nil
		}
		nalType := nal[hdrIdx] & 0x1F

		switch nalType {
		case 7, 8: // SPS / PPS
			if nalType == 7 {
				// New SPS resets cached headers
				if err := flushAU(); err != nil {
					return err
				}
				pendingHeaders = append(pendingHeaders[:0], nal...)
			} else {
				pendingHeaders = append(pendingHeaders, nal...)
			}
		case 5: // IDR slice (Keyframe)
			if len(currentAU) > 0 {
				if err := flushAU(); err != nil {
					return err
				}
			}
			currentAU = append(currentAU, nal...)
			currentIsKey = true
			return flushAU()
		case 1: // Non-IDR slice (P-frame)
			if len(currentAU) > 0 {
				if err := flushAU(); err != nil {
					return err
				}
			}
			currentAU = append(currentAU, nal...)
			currentIsKey = false
			return flushAU()
		}
		return nil
	}

	startCode4 := []byte{0, 0, 0, 1}

	for {
		n, err := br.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			for {
				idx1 := bytes.Index(buf, startCode4)
				if idx1 < 0 {
					break
				}
				idx2 := bytes.Index(buf[idx1+4:], startCode4)
				if idx2 < 0 {
					if idx1 > 0 {
						buf = append(buf[:0], buf[idx1:]...)
					}
					break
				}
				end := idx1 + 4 + idx2
				if cbErr := processNAL(buf[idx1:end]); cbErr != nil {
					return cbErr
				}
				remaining := len(buf) - end
				copy(buf, buf[end:])
				buf = buf[:remaining]
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}
