package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"monitor-agent/internal/collector"
	"monitor-agent/internal/rpc"
	"monitor-agent/pkg/types"

	"github.com/gorilla/websocket"
)

type Client struct {
	serverURL     string
	token         string
	nodeKey       string
	collector     *collector.Collector
	rpcHandler    *rpc.Handler
	interval      time.Duration
	wsConn        *websocket.Conn
	mu            sync.Mutex
	isWsConnected bool
	httpClient    *http.Client
	lastSuccessMs atomic.Int64
}

func NewClient(serverURL, token, nodeKey string, coll *collector.Collector, rpcH *rpc.Handler, interval time.Duration) *Client {
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 5,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}

	cli := &Client{
		serverURL:  strings.TrimRight(serverURL, "/"),
		token:      token,
		nodeKey:    nodeKey,
		collector:  coll,
		rpcHandler: rpcH,
		interval:   interval,
		httpClient: &http.Client{
			Timeout:   8 * time.Second,
			Transport: transport,
		},
	}
	cli.lastSuccessMs.Store(time.Now().UnixMilli())
	return cli
}

func (c *Client) Start(ctx context.Context) {
	log.Printf("[Agent] Starting Reverse Tunnel Client towards %s", c.serverURL)

	go c.connectionLoop(ctx)
	go c.telemetryLoop(ctx)
	go c.watchdogLoop(ctx)

	<-ctx.Done()
	log.Printf("[Agent] Shutting down agent client...")
	c.closeWS()
}

// watchdogLoop detects stale pre-sleep sockets or deadlocked collectors on Windows and self-heals
func (c *Client) watchdogLoop(ctx context.Context) {
	ticker := time.NewTicker(45 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			lastMs := c.lastSuccessMs.Load()
			staleFor := time.Since(time.UnixMilli(lastMs))
			if staleFor > 8*time.Minute {
				log.Printf("[Agent/Watchdog] No successful server sync for %v — exiting for clean service restart.", staleFor.Round(time.Second))
				c.closeWS()
				os.Exit(1)
			} else if staleFor > 2*time.Minute {
				log.Printf("[Agent/Watchdog] Stale connection (%v without delivery) — flushing idle sockets and forcing reconnect.", staleFor.Round(time.Second))
				c.closeWS()
				c.httpClient.CloseIdleConnections()
			}
		}
	}
}

func (c *Client) closeWS() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wsConn != nil {
		_ = c.wsConn.Close()
		c.wsConn = nil
	}
	c.isWsConnected = false
}

func (c *Client) connectionLoop(ctx context.Context) {
	backoff := 1 * time.Second

	for {
		select {
		case <-ctx.Done():
			return
		default:
			startTime := time.Now()
			err := c.connectAndListen(ctx)
			// If we were connected for more than 10 seconds, reset backoff to 1s
			if time.Since(startTime) > 10*time.Second {
				backoff = 1 * time.Second
			}
			if err != nil {
				log.Printf("[Agent/WS] Disconnected or failed to connect: %v. Retrying in %v (falling back to HTTPS POST)...", err, backoff)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 15*time.Second {
					backoff *= 2
				}
			}
		}
	}
}

func (c *Client) connectAndListen(ctx context.Context) error {
	u, err := url.Parse(c.serverURL)
	if err != nil {
		return fmt.Errorf("invalid server url: %w", err)
	}

	wsScheme := "ws"
	if u.Scheme == "https" {
		wsScheme = "wss"
	}

	wsURL := fmt.Sprintf("%s://%s/api/v1/agent/tunnel?token=%s&node_key=%s", wsScheme, u.Host, url.QueryEscape(c.token), url.QueryEscape(c.nodeKey))
	log.Printf("[Agent/WS] Dialing reverse tunnel %s...", wsURL)

	headers := http.Header{}
	headers.Set("X-Enrollment-Token", c.token)
	headers.Set("X-Node-Key", c.nodeKey)

	dialer := websocket.Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		HandshakeTimeout: 10 * time.Second,
		NetDialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 20 * time.Second,
		}).DialContext,
	}

	conn, resp, err := dialer.DialContext(ctx, wsURL, headers)
	if err != nil {
		if resp != nil {
			return fmt.Errorf("dial failed with status %d: %w", resp.StatusCode, err)
		}
		return fmt.Errorf("dial failed: %w", err)
	}

	c.mu.Lock()
	c.wsConn = conn
	c.isWsConnected = true
	c.mu.Unlock()

	log.Printf("[Agent/WS] Reverse Tunnel successfully established!")

	const pongWait = 60 * time.Second
	const pingPeriod = 20 * time.Second

	_ = conn.SetReadDeadline(time.Now().Add(pongWait))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	// Background Keep-Alive Ping loop
	pingCtx, cancelPing := context.WithCancel(ctx)
	defer cancelPing()

	go func() {
		ticker := time.NewTicker(pingPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-pingCtx.Done():
				return
			case <-ticker.C:
				c.mu.Lock()
				ws := c.wsConn
				if ws == nil {
					c.mu.Unlock()
					return
				}
				err := ws.WriteControl(websocket.PingMessage, []byte{}, time.Now().Add(5*time.Second))
				c.mu.Unlock()
				if err != nil {
					log.Printf("[Agent/WS] Ping failed: %v, reconnecting...", err)
					c.closeWS()
					return
				}
			}
		}
	}()

	// Listen for RPC requests from backend
	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			c.closeWS()
			return err
		}

		_ = conn.SetReadDeadline(time.Now().Add(pongWait))

		var req types.RPCRequest
		if err := json.Unmarshal(msg, &req); err != nil {
			log.Printf("[Agent/RPC] Failed to parse RPC request: %v", err)
			continue
		}

		// Execute RPC concurrently so long-running or interactive commands never block receiving further messages
		go func(r types.RPCRequest) {
			log.Printf("[Agent/RPC] Executing command: %s (ID: %s)", r.Command, r.ID)
			rpcResp := c.rpcHandler.Execute(r)

			c.mu.Lock()
			if c.wsConn != nil {
				_ = c.wsConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				respBytes, _ := json.Marshal(rpcResp)
				_ = c.wsConn.WriteMessage(websocket.TextMessage, respBytes)
			}
			c.mu.Unlock()
		}(req)
	}
}

func (c *Client) telemetryLoop(ctx context.Context) {
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			payload, err := c.collector.Collect()
			if err != nil {
				log.Printf("[Agent/Collector] Error collecting metrics: %v", err)
				continue
			}

			c.sendPayload(payload)
		}
	}
}

func (c *Client) sendPayload(payload *types.TelemetryPayload) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}

	c.mu.Lock()
	isWS := c.isWsConnected && c.wsConn != nil
	conn := c.wsConn
	if isWS && conn != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
		err := conn.WriteMessage(websocket.TextMessage, data)
		c.mu.Unlock()
		if err == nil {
			c.lastSuccessMs.Store(time.Now().UnixMilli())
			return
		}
		log.Printf("[Agent/WS] Write failed: %v, falling back to HTTP POST", err)
		c.closeWS()
		c.httpClient.CloseIdleConnections()
	} else {
		c.mu.Unlock()
	}

	// Fallback to HTTP POST with connection pooling
	postURL := fmt.Sprintf("%s/api/v1/agent/telemetry", c.serverURL)
	req, err := http.NewRequest("POST", postURL, bytes.NewBuffer(data))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Enrollment-Token", c.token)
	req.Header.Set("X-Node-Key", c.nodeKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		log.Printf("[Agent/HTTP] Fallback POST failed: %v", err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		c.lastSuccessMs.Store(time.Now().UnixMilli())
	}
}
