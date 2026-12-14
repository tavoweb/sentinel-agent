package desktop

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// StartBinaryStream connects back to the Sentinel server over a dedicated binary WebSocket
// and pushes either 60 FPS H.264 Annex-B (for browser WebCodecs GPU decoding) or
// Parallel 60 FPS 128x128 Dirty-Tile frames while receiving low-latency mouse/keyboard/clipboard events.
func StartBinaryStream(serverURL, nodeKey, sessionID string, initQuality, initDisplay, initMaxWidth int, initCodec string) error {
	wsURL := strings.TrimRight(serverURL, "/")
	if strings.HasPrefix(wsURL, "https://") {
		wsURL = "wss://" + strings.TrimPrefix(wsURL, "https://")
	} else if strings.HasPrefix(wsURL, "http://") {
		wsURL = "ws://" + strings.TrimPrefix(wsURL, "http://")
	}
	wsURL = wsURL + "/api/v1/agent/desktop-stream/" + url.PathEscape(sessionID) + "?node_key=" + url.QueryEscape(nodeKey)

	dialer := websocket.Dialer{
		HandshakeTimeout: 8 * time.Second,
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
	}

	conn, _, err := dialer.Dial(wsURL, http.Header{})
	if err != nil {
		return err
	}

	go runBinaryStreamLoop(conn, sessionID, initQuality, initDisplay, initMaxWidth, initCodec)
	return nil
}

func runBinaryStreamLoop(conn *websocket.Conn, sessionID string, initQuality, initDisplay, initMaxWidth int, initCodec string) {
	defer conn.Close()
	log.Printf("[DesktopStream] Stream started (session=%s, codec=%s)", sessionID, initCodec)

	if initQuality <= 0 {
		initQuality = 55
	}
	if initCodec == "" {
		initCodec = "auto"
	}

	var stateMu sync.Mutex
	quality := initQuality
	displayIdx := initDisplay
	maxWidth := initMaxWidth
	codecMode := initCodec // "auto", "h264", "tiles"
	var forceFull int32 = 1

	var h264CancelMu sync.Mutex
	var h264Cancel context.CancelFunc

	restartH264 := func() {
		h264CancelMu.Lock()
		if h264Cancel != nil {
			h264Cancel()
		}
		h264CancelMu.Unlock()
	}

	var writeMu sync.Mutex
	done := make(chan struct{})
	var closeOnce sync.Once
	stop := func() {
		closeOnce.Do(func() {
			restartH264()
			close(done)
		})
	}

	sendJSON := func(v interface{}) {
		if b, err := json.Marshal(v); err == nil {
			writeMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
			_ = conn.WriteMessage(websocket.TextMessage, b)
			writeMu.Unlock()
		}
	}

	// Advertise capabilities & monitors immediately
	monitors := GetMonitors()
	hasH264 := FindFFmpegPath() != ""
	sendJSON(map[string]interface{}{
		"type":           "hello",
		"monitors":       monitors,
		"mode":           "binary_push_tiles",
		"h264_available": hasH264,
		"h264_encoder":   GetH264EncoderName(),
	})

	// Reader goroutine: handle input events, preset/display/codec switches, clipboard sync
	go func() {
		defer stop()
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var ctrl struct {
				Type    string          `json:"type"`
				Preset  string          `json:"preset"`
				Codec   string          `json:"codec"`
				Quality int             `json:"quality"`
				Display int             `json:"display"`
				Text    string          `json:"text"`
				Event   json.RawMessage `json:"event"`
			}
			if err := json.Unmarshal(msg, &ctrl); err != nil {
				continue
			}

			switch ctrl.Type {
			case "input":
				if len(ctrl.Event) > 0 {
					var ev InputEvent
					if json.Unmarshal(ctrl.Event, &ev) == nil {
						_ = InjectInput(ev)
					}
				}
			case "set_preset":
				stateMu.Lock()
				switch ctrl.Preset {
				case "turbo":
					quality = 45
					maxWidth = 1280
				case "high":
					quality = 80
					maxWidth = 0
				default:
					quality = 60
					maxWidth = 1920
				}
				stateMu.Unlock()
				atomic.StoreInt32(&forceFull, 1)
				restartH264()
			case "set_display":
				stateMu.Lock()
				displayIdx = ctrl.Display
				stateMu.Unlock()
				atomic.StoreInt32(&forceFull, 1)
				restartH264()
			case "set_codec":
				if ctrl.Codec == "h264" || ctrl.Codec == "tiles" || ctrl.Codec == "auto" {
					stateMu.Lock()
					codecMode = ctrl.Codec
					stateMu.Unlock()
					atomic.StoreInt32(&forceFull, 1)
					restartH264()
				}
			case "force_keyframe":
				atomic.StoreInt32(&forceFull, 1)
				restartH264()
			case "clipboard_set":
				_ = SetClipboardText(ctrl.Text)
			case "clipboard_get":
				txt, err := GetClipboardText()
				resp := map[string]interface{}{
					"type": "clipboard_data",
					"text": txt,
				}
				if err != nil {
					resp["error"] = err.Error()
				}
				sendJSON(resp)
			}
		}
	}()

	// Main streaming loop: runs H.264 60 FPS when requested & available, else Parallel 60 FPS Adaptive Push Tiles
	for {
		select {
		case <-done:
			log.Printf("[DesktopStream] Stream ended (session=%s)", sessionID)
			return
		default:
		}

		stateMu.Lock()
		wantCodec := codecMode
		d := displayIdx
		mw := maxWidth
		q := quality
		stateMu.Unlock()

		useH264 := hasH264 && (wantCodec == "h264" || wantCodec == "auto")
		if useH264 {
			fps := 60
			bitrate := 4500
			if q <= 50 {
				bitrate = 2500
			} else if q >= 75 {
				bitrate = 7000
			}

			sendJSON(map[string]interface{}{
				"type":         "stream_mode",
				"mode":         "h264_webcodecs",
				"h264_encoder": GetH264EncoderName(),
			})

			ctx, cancel := context.WithCancel(context.Background())
			h264CancelMu.Lock()
			h264Cancel = cancel
			h264CancelMu.Unlock()

			framesSent := 0
			err := RunH264Stream(ctx, d, mw, fps, bitrate, func(pkt []byte) error {
				select {
				case <-done:
					return context.Canceled
				default:
				}
				framesSent++
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
				wErr := conn.WriteMessage(websocket.BinaryMessage, pkt)
				writeMu.Unlock()
				if wErr != nil {
					stop()
					return wErr
				}
				return nil
			})
			cancel()

			select {
			case <-done:
				return
			default:
			}

			// If H.264 exited because of codec/preset/display switch, loop immediately;
			// if it failed without producing frames, fall back cleanly to Parallel Push Tiles
			if err != nil && framesSent == 0 {
				log.Printf("[DesktopStream] H.264 unavailable in current session (%v), falling back to 60 FPS Push Tiles", err)
				hasH264 = false
			} else {
				continue
			}
		}

		// Parallel 60 FPS Adaptive Dirty-Tiles Push Loop
		sendJSON(map[string]interface{}{
			"type": "stream_mode",
			"mode": "binary_push_tiles",
		})

		lastPing := time.Now()
		idleFrames := 0

		for {
			select {
			case <-done:
				log.Printf("[DesktopStream] Stream ended (session=%s)", sessionID)
				return
			default:
			}

			stateMu.Lock()
			curCodec := codecMode
			curQ := quality
			curD := displayIdx
			curMW := maxWidth
			stateMu.Unlock()

			if hasH264 && curCodec == "h264" {
				break // switch up to H.264
			}

			frameStart := time.Now()
			ff := atomic.SwapInt32(&forceFull, 0) == 1

			pkt, _, _, _, err := CaptureScreenBinary(curQ, curD, curMW, ff)
			if err == nil && len(pkt) > 0 {
				idleFrames = 0
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
				wErr := conn.WriteMessage(websocket.BinaryMessage, pkt)
				writeMu.Unlock()
				if wErr != nil {
					stop()
					return
				}
			} else {
				idleFrames++
				if time.Since(lastPing) > 10*time.Second {
					lastPing = time.Now()
					writeMu.Lock()
					_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
					wErr := conn.WriteMessage(websocket.PingMessage, []byte("ka"))
					writeMu.Unlock()
					if wErr != nil {
						stop()
						return
					}
				}
			}

			// Adaptive pacing: 16ms (~60 FPS) during motion, 40ms when idle to save CPU
			target := 16 * time.Millisecond
			if idleFrames > 15 {
				target = 40 * time.Millisecond
			}
			if elapsed := time.Since(frameStart); elapsed < target {
				time.Sleep(target - elapsed)
			}
		}
	}
}
