package rpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"monitor-agent/internal/desktop"
	"monitor-agent/internal/terminal"
	"monitor-agent/pkg/types"
)

type TempCheckTrigger interface {
	TriggerTempCheck()
}

type Handler struct {
	tempTrigger TempCheckTrigger
}

func NewHandler() *Handler {
	cleanCSFAllowSentinelEntries()
	return &Handler{}
}

func (h *Handler) SetTempTrigger(t TempCheckTrigger) {
	h.tempTrigger = t
}

func (h *Handler) Execute(req types.RPCRequest) types.RPCResponse {
	resp := types.RPCResponse{
		ID:      req.ID,
		Success: false,
	}

	switch req.Command {
	case "ping":
		resp.Success = true
		resp.Output = "pong"
		return resp

	case "block_ip":
		ip := strings.TrimSpace(req.Arguments["ip"])
		if ip == "" {
			resp.Error = "missing required argument: ip"
			return resp
		}
		out, err := blockIP(ip)
		if err != nil {
			resp.Error = fmt.Sprintf("failed to block IP %s: %v (output: %s)", ip, err, out)
			return resp
		}
		resp.Success = true
		resp.Output = fmt.Sprintf("Successfully blocked IP %s: %s", ip, out)
		return resp

	case "unblock_ip":
		ip := strings.TrimSpace(req.Arguments["ip"])
		if ip == "" {
			resp.Error = "missing required argument: ip"
			return resp
		}
		out, err := unblockIP(ip)
		if err != nil {
			resp.Error = fmt.Sprintf("failed to unblock IP %s: %v (output: %s)", ip, err, out)
			return resp
		}
		resp.Success = true
		resp.Output = fmt.Sprintf("Successfully unblocked IP %s: %s", ip, out)
		return resp

	case "kill_process":
		pidStr := strings.TrimSpace(req.Arguments["pid"])
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid <= 0 {
			resp.Error = "invalid pid"
			return resp
		}
		out, err := killProcess(pid)
		if err != nil {
			resp.Error = fmt.Sprintf("failed to kill PID %d: %v", pid, err)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "quarantine_node", "isolate_node":
		serverIP := strings.TrimSpace(req.Arguments["server_ip"])
		out, err := quarantineNode(serverIP)
		if err != nil {
			resp.Error = fmt.Sprintf("failed to quarantine node: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "unquarantine_node", "unisolate_node", "restore_node":
		out, err := unquarantineNode()
		if err != nil {
			resp.Error = fmt.Sprintf("failed to unquarantine node: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "get_quarantine_status":
		resp.Success = true
		if IsNodeQuarantined() {
			resp.Output = "quarantined"
		} else {
			resp.Output = "normal"
		}
		return resp

	case "reboot":
		out, err := rebootSystem()
		if err != nil {
			resp.Error = fmt.Sprintf("reboot failed: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "run_synthetic_probe":
		targetURL := strings.TrimSpace(req.Arguments["url"])
		if targetURL == "" {
			targetURL = strings.TrimSpace(req.Arguments["target"])
		}
		if targetURL == "" {
			resp.Error = "missing required argument: url"
			return resp
		}
		timeoutMs := req.Arguments["timeout_ms"]
		out, err := runSyntheticProbe(targetURL, timeoutMs)
		if err != nil {
			resp.Error = fmt.Sprintf("probe failed: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "upgrade_agent":
		serverURL := strings.TrimSpace(req.Arguments["server_url"])
		if serverURL == "" {
			serverURL = "https://monitor.tweb.lt"
		}
		out, err := upgradeAgent(serverURL)
		if err != nil {
			resp.Error = fmt.Sprintf("upgrade failed: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "diagnose_temp":
		out, err := diagnoseTemperature()
		if err != nil {
			resp.Error = fmt.Sprintf("diag failed: %v (out: %s)", err, out)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "clean_temp":
		out, err := cleanTempFiles()
		if h.tempTrigger != nil {
			go func() {
				time.Sleep(500 * time.Millisecond)
				h.tempTrigger.TriggerTempCheck()
			}()
		}
		if err != nil {
			resp.Error = fmt.Sprintf("clean temp failed: %v (out: %s)", err, out)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "exec_cmd":
		cmdStr := strings.TrimSpace(req.Arguments["cmd"])
		if cmdStr == "" {
			resp.Error = "missing cmd argument"
			return resp
		}
		out, err := execCustomCmd(cmdStr)
		if err != nil {
			resp.Error = fmt.Sprintf("cmd error: %v (out: %s)", err, out)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "http_proxy":
		out, err := executeHTTPProxy(req.Arguments)
		if err != nil {
			resp.Error = fmt.Sprintf("http proxy failed: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "send_wol":
		mac := strings.TrimSpace(req.Arguments["mac"])
		if mac == "" {
			resp.Error = "missing required argument: mac"
			return resp
		}
		targetBroadcast := strings.TrimSpace(req.Arguments["broadcast"])
		sentCount, err := SendWakeOnLAN(mac, targetBroadcast)
		if err != nil {
			resp.Error = fmt.Sprintf("failed to send WoL packet: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = fmt.Sprintf("Magic Packet sėkmingai išsiųstas į MAC %s per %d tinklo taškus", mac, sentCount)
		return resp

	case "enable_wol":
		out, err := EnableWakeOnLAN()
		if err != nil {
			resp.Error = fmt.Sprintf("failed to enable WoL: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "install_patches":
		out, err := installOSPatches()
		if err != nil {
			resp.Error = fmt.Sprintf("failed to install patches: %v (output: %s)", err, out)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "get_hosts":
		info, err := readHostsFile()
		if err != nil {
			resp.Error = fmt.Sprintf("failed to read hosts file: %v", err)
			return resp
		}
		outJSON, _ := json.Marshal(info)
		resp.Success = true
		resp.Output = string(outJSON)
		return resp

	case "save_hosts":
		content := req.Arguments["content"]
		if content == "" {
			resp.Error = "missing content argument"
			return resp
		}
		out, err := saveHostsFile(content)
		if err != nil {
			resp.Error = fmt.Sprintf("failed to save hosts file: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "block_hosts_domains":
		domainsRaw := strings.TrimSpace(req.Arguments["domains"])
		redirectIP := strings.TrimSpace(req.Arguments["redirect_ip"])
		if redirectIP == "" {
			redirectIP = "0.0.0.0"
		}
		var domains []string
		if domainsRaw != "" {
			// Split by newline, comma, semicolon, space
			replacer := strings.NewReplacer("\r\n", "\n", "\r", "\n", ",", "\n", ";", "\n", " ", "\n", "\t", "\n")
			normalized := replacer.Replace(domainsRaw)
			for _, line := range strings.Split(normalized, "\n") {
				line = strings.TrimSpace(line)
				if line != "" {
					domains = append(domains, line)
				}
			}
		}
		out, err := blockHostsDomains(domains, redirectIP)
		if err != nil {
			resp.Error = fmt.Sprintf("failed to block domains: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "restore_hosts_backup":
		out, err := restoreHostsBackup()
		if err != nil {
			resp.Error = fmt.Sprintf("failed to restore hosts backup: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "fs_list":
		out, err := handleFsList(req.Arguments["path"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "fs_read_text":
		out, err := handleFsReadText(req.Arguments["path"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "fs_write_text":
		out, err := handleFsWriteText(req.Arguments["path"], req.Arguments["content"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "fs_upload":
		out, err := handleFsUpload(req.Arguments["path"], req.Arguments["filename"], req.Arguments["content_base64"], req.Arguments["append"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "fs_download":
		out, err := handleFsDownload(req.Arguments["path"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "fs_mkdir":
		out, err := handleFsMkdir(req.Arguments["path"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "fs_delete":
		out, err := handleFsDelete(req.Arguments["path"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "fs_rename":
		out, err := handleFsRename(req.Arguments["old_path"], req.Arguments["new_path"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "sw_list":
		out, err := handleSoftwareList()
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "sw_uninstall":
		out, err := handleSoftwareUninstall(req.Arguments["name"], req.Arguments["uninstall_string"], req.Arguments["quiet_uninstall_string"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "sw_install":
		out, err := handleSoftwareInstall(req.Arguments["package_id"], req.Arguments["custom_path"], req.Arguments["custom_args"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "periph_overview":
		out, err := handlePeripheralsOverview()
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "periph_spooler_reset":
		out, err := handleSpoolerReset()
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "periph_printer_action":
		out, err := handlePrinterAction(req.Arguments["action"], req.Arguments["printer_name"], req.Arguments["network_path"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "periph_smb_mount":
		out, err := handleSmbMount(req.Arguments["drive_letter"], req.Arguments["remote_path"], req.Arguments["username"], req.Arguments["password"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "periph_smb_unmount":
		out, err := handleSmbUnmount(req.Arguments["drive_letter"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "periph_fix_search":
		out, err := handleFixWindowsSearch()
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = out
		return resp

	case "start_terminal":
		sessionID := req.Arguments["session_id"]
		if sessionID == "" {
			sessionID = "default"
		}
		rows, _ := strconv.Atoi(req.Arguments["rows"])
		cols, _ := strconv.Atoi(req.Arguments["cols"])
		reset := req.Arguments["reset"] == "true"

		if !reset {
			if existing := terminal.DefaultManager.Get(sessionID); existing != nil && existing.IsAlive() {
				if rows > 0 && cols > 0 {
					_ = existing.Resize(uint16(rows), uint16(cols))
				}
				resp.Success = true
				resp.Output = "terminal attached"
				return resp
			}
		}

		terminal.DefaultManager.Remove(sessionID)
		sess, err := terminal.StartShell(uint16(rows), uint16(cols))
		if err != nil {
			resp.Error = fmt.Sprintf("failed to start terminal: %v", err)
			return resp
		}
		terminal.DefaultManager.Add(sessionID, sess)
		resp.Success = true
		resp.Output = "terminal started"
		return resp

	case "term_input":
		sessionID := req.Arguments["session_id"]
		if sessionID == "" {
			sessionID = "default"
		}
		sess := terminal.DefaultManager.Get(sessionID)
		if sess == nil {
			resp.Error = "terminal session not found"
			return resp
		}
		inputData := req.Arguments["data"]
		isBase64 := req.Arguments["base64"] == "true"
		var payload []byte
		if isBase64 {
			payload, _ = base64.StdEncoding.DecodeString(inputData)
		} else {
			payload = []byte(inputData)
		}
		_, err := sess.Write(payload)
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		return resp

	case "term_read":
		sessionID := req.Arguments["session_id"]
		if sessionID == "" {
			sessionID = "default"
		}
		sess := terminal.DefaultManager.Get(sessionID)
		if sess == nil {
			resp.Error = "terminal session not found"
			return resp
		}
		buf := make([]byte, 4096)
		n, err := sess.Read(buf)
		if err != nil && n == 0 {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = base64.StdEncoding.EncodeToString(buf[:n])
		return resp

	case "term_resize":
		sessionID := req.Arguments["session_id"]
		if sessionID == "" {
			sessionID = "default"
		}
		sess := terminal.DefaultManager.Get(sessionID)
		if sess == nil {
			resp.Error = "terminal session not found"
			return resp
		}
		rows, _ := strconv.Atoi(req.Arguments["rows"])
		cols, _ := strconv.Atoi(req.Arguments["cols"])
		_ = sess.Resize(uint16(rows), uint16(cols))
		resp.Success = true
		return resp

	case "term_close":
		sessionID := req.Arguments["session_id"]
		if sessionID == "" {
			sessionID = "default"
		}
		terminal.DefaultManager.Remove(sessionID)
		resp.Success = true
		return resp

	case "capture_screen":
		q, _ := strconv.Atoi(req.Arguments["quality"])
		if q <= 0 {
			q = 60
		}
		disp, _ := strconv.Atoi(req.Arguments["display"])
		maxW, _ := strconv.Atoi(req.Arguments["max_width"])

		jpegBytes, w, h, monitors, err := desktop.CaptureScreenJPEG(q, disp, maxW)
		if err != nil {
			resp.Error = fmt.Sprintf("screen capture failed: %v", err)
			return resp
		}
		monBytes, _ := json.Marshal(monitors)
		if string(jpegBytes) == "NO_CHANGE" {
			resp.Success = true
			resp.Output = fmt.Sprintf("%d|%d|NO_CHANGE|%s", w, h, string(monBytes))
			return resp
		}
		resp.Success = true
		resp.Output = fmt.Sprintf("%d|%d|%s|%s", w, h, base64.StdEncoding.EncodeToString(jpegBytes), string(monBytes))
		return resp

	case "get_monitors":
		monitors := desktop.GetMonitors()
		monBytes, _ := json.Marshal(monitors)
		resp.Success = true
		resp.Output = string(monBytes)
		return resp

	case "desktop_input":
		eventJSON := req.Arguments["event"]
		var ev desktop.InputEvent
		if err := json.Unmarshal([]byte(eventJSON), &ev); err != nil {
			resp.Error = fmt.Sprintf("invalid input event JSON: %v", err)
			return resp
		}
		if err := desktop.InjectInput(ev); err != nil {
			resp.Error = fmt.Sprintf("input injection failed: %v", err)
			return resp
		}
		resp.Success = true
		return resp

	case "start_desktop_stream":
		serverURL := strings.TrimSpace(req.Arguments["server_url"])
		nodeKey := strings.TrimSpace(req.Arguments["node_key"])
		sessionID := strings.TrimSpace(req.Arguments["session_id"])
		if serverURL == "" || sessionID == "" {
			resp.Error = "missing server_url or session_id"
			return resp
		}
		q, _ := strconv.Atoi(req.Arguments["quality"])
		disp, _ := strconv.Atoi(req.Arguments["display"])
		maxW, _ := strconv.Atoi(req.Arguments["max_width"])
		codec := strings.TrimSpace(req.Arguments["codec"])
		if err := desktop.StartBinaryStream(serverURL, nodeKey, sessionID, q, disp, maxW, codec); err != nil {
			resp.Error = fmt.Sprintf("failed to start binary desktop stream: %v", err)
			return resp
		}
		resp.Success = true
		resp.Output = "binary_stream_started"
		return resp

	case "desktop_clipboard_get":
		txt, err := desktop.GetClipboardText()
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		resp.Output = txt
		return resp

	case "desktop_clipboard_set":
		if err := desktop.SetClipboardText(req.Arguments["text"]); err != nil {
			resp.Error = err.Error()
			return resp
		}
		resp.Success = true
		return resp

	default:
		resp.Error = fmt.Sprintf("unknown command: %s", req.Command)
		return resp
	}
}

type HTTPProxyResponse struct {
	StatusCode int               `json:"status_code"`
	Body       string            `json:"body"`
	Headers    map[string]string `json:"headers"`
	Cookies    map[string]string `json:"cookies"`
	Error      string            `json:"error,omitempty"`
}

func executeHTTPProxy(args map[string]string) (string, error) {
	method := strings.ToUpper(strings.TrimSpace(args["method"]))
	if method == "" {
		method = "GET"
	}
	targetURL := strings.TrimSpace(args["url"])
	if targetURL == "" {
		return "", fmt.Errorf("missing target url")
	}
	bodyStr := args["body"]

	var bodyReader io.Reader
	if bodyStr != "" {
		bodyReader = bytes.NewBufferString(bodyStr)
	}

	httpReq, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		return "", err
	}

	if headersJSON := args["headers"]; headersJSON != "" {
		var hdrs map[string]string
		if err := json.Unmarshal([]byte(headersJSON), &hdrs); err == nil {
			for k, v := range hdrs {
				httpReq.Header.Set(k, v)
			}
		}
	}

	if cookiesJSON := args["cookies"]; cookiesJSON != "" {
		var cks map[string]string
		if err := json.Unmarshal([]byte(cookiesJSON), &cks); err == nil {
			for k, v := range cks {
				httpReq.AddCookie(&http.Cookie{Name: k, Value: v})
			}
		}
	}

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 8 * time.Second,
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	respHeaders := make(map[string]string)
	for k, v := range resp.Header {
		if len(v) > 0 {
			respHeaders[k] = v[0]
		}
	}

	respCookies := make(map[string]string)
	for _, c := range resp.Cookies() {
		respCookies[c.Name] = c.Value
	}

	resPayload := HTTPProxyResponse{
		StatusCode: resp.StatusCode,
		Body:       string(respBytes),
		Headers:    respHeaders,
		Cookies:    respCookies,
	}

	jsonOut, _ := json.Marshal(resPayload)
	return string(jsonOut), nil
}

func upgradeAgent(serverURL string) (string, error) {
	if runtime.GOOS == "windows" {
		downloadURL := fmt.Sprintf("%s/downloads/monitor-agent-windows-amd64.exe", serverURL)
		
		execPath, err := os.Executable()
		if err != nil || execPath == "" {
			installDir := os.Getenv("ProgramFiles") + `\MonitorAgent`
			if os.Getenv("ProgramFiles") == "" {
				installDir = `C:\Program Files\MonitorAgent`
			}
			execPath = filepath.Join(installDir, "monitor-agent.exe")
		}
		installDir := filepath.Dir(execPath)
		_ = os.MkdirAll(installDir, 0755)

		agentExe := execPath
		newExe := filepath.Join(installDir, fmt.Sprintf("monitor-agent.new-%d.exe", time.Now().Unix()))

		// 1. Download via fast Go HTTP Client with 60s timeout
		client := &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}
		resp, err := client.Get(downloadURL)
		if err != nil {
			return fmt.Sprintf("failed to download windows binary: %v", err), err
		}
		defer resp.Body.Close()

		outFile, err := os.Create(newExe)
		if err != nil {
			return fmt.Sprintf("failed to create temp binary %s: %v", newExe, err), err
		}
		_, err = io.Copy(outFile, resp.Body)
		outFile.Close()
		if err != nil {
			return fmt.Sprintf("failed to write binary: %v", err), err
		}

		// 2. Schedule detached binary replacement & service restart in background
		// Uses ping instead of timeout (timeout fails in non-interactive Windows services!)
		// and retries move/start so the agent NEVER gets stranded offline after an upgrade.
		go func() {
			time.Sleep(1200 * time.Millisecond)
			batScript := fmt.Sprintf(`@echo off
ping -n 3 127.0.0.1 >nul
taskkill /F /IM monitor-agent.exe >nul 2>&1
ping -n 2 127.0.0.1 >nul
for /L %%%%i in (1,1,6) do (
    move /Y "%s" "%s" >nul 2>&1
    if not exist "%s" goto :moved
    ping -n 2 127.0.0.1 >nul
)
:moved
schtasks.exe /end /tn "MonitorAgentService" >nul 2>&1
ping -n 2 127.0.0.1 >nul
schtasks.exe /run /tn "MonitorAgentService" >nul 2>&1
ping -n 3 127.0.0.1 >nul
tasklist | findstr /I "monitor-agent.exe" >nul
if errorlevel 1 (
    cd /D "%s"
    start "" /B "%s"
)
(goto) 2>nul & del "%%%%~f0"
`, newExe, agentExe, newExe, installDir, agentExe)
			batPath := filepath.Join(installDir, "update_runner.bat")
			_ = os.WriteFile(batPath, []byte(batScript), 0755)
			// Launch via explorer/cmd detached from parent job so taskkill does not terminate the updater
			_ = exec.Command("cmd.exe", "/C", "start", "", "/MIN", "cmd.exe", "/C", batPath).Start()
		}()

		return "Agent downloaded latest binary, detached upgrade & service restart scheduled...", nil
	}

	// Linux & macOS (Darwin)
	execPath, err := os.Executable()
	if err != nil || execPath == "" {
		execPath = "/usr/local/bin/monitor-agent"
	}

	tmpBin := fmt.Sprintf("/tmp/monitor-agent-upgrade-%d", time.Now().UnixNano())

	binName := "monitor-agent-linux-amd64"
	if runtime.GOOS == "darwin" {
		if runtime.GOARCH == "arm64" {
			binName = "monitor-agent-darwin-arm64"
		} else {
			binName = "monitor-agent-darwin-amd64"
		}
	}

	candidateURLs := []string{
		fmt.Sprintf("%s/downloads/%s", serverURL, binName),
		fmt.Sprintf("http://127.0.0.1:8080/downloads/%s", binName),
		fmt.Sprintf("http://localhost:8080/downloads/%s", binName),
	}

	client := &http.Client{
		Timeout: 25 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	var dlSuccess bool
	var lastErr error
	for _, dlURL := range candidateURLs {
		resp, err := client.Get(dlURL)
		if err == nil && resp.StatusCode == 200 {
			outFile, cErr := os.OpenFile(tmpBin, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
			if cErr == nil {
				_, cpErr := io.Copy(outFile, resp.Body)
				outFile.Close()
				resp.Body.Close()
				if cpErr == nil {
					dlSuccess = true
					break
				}
			}
			resp.Body.Close()
		} else {
			if err != nil {
				lastErr = err
			}
		}
	}

	if !dlSuccess {
		// Fallback to curl
		dlCmd := exec.Command("curl", "-fsSLk", fmt.Sprintf("%s/downloads/%s", serverURL, binName), "-o", tmpBin)
		if out, dlErr := dlCmd.CombinedOutput(); dlErr != nil {
			return fmt.Sprintf("failed to download binary: %v (curl: %s)", lastErr, string(out)), dlErr
		}
	}

	// 2. Chmod executable (and strip quarantine on macOS)
	_ = os.Chmod(tmpBin, 0755)
	if runtime.GOOS == "darwin" {
		_ = exec.Command("xattr", "-d", "com.apple.quarantine", tmpBin).Run()
		_ = exec.Command("codesign", "--force", "--sign", "-", tmpBin).Run()
	}

	// 3. Atomically replace target binary
	if out, err := exec.Command("mv", "-f", tmpBin, execPath).CombinedOutput(); err != nil {
		return fmt.Sprintf("failed to replace binary %s: %v (%s)", execPath, err, string(out)), err
	}

	// 4. Schedule service restart in background after sending RPC response
	go func() {
		time.Sleep(1500 * time.Millisecond)
		if runtime.GOOS == "darwin" {
			_ = exec.Command("launchctl", "kickstart", "-k", "system/lt.tweb.monitor-agent").Run()
			os.Exit(0) // LaunchDaemon KeepAlive=true will immediately relaunch with new binary
		}
		_ = exec.Command("systemctl", "restart", "monitor-agent.service").Run()
		_ = exec.Command("systemctl", "restart", "monitor-agent").Run()
	}()

	return "Agent upgraded to latest binary, service restarting...", nil
}

func isWhitelistedRPCIP(ipStr string) bool {
	clean := strings.TrimSpace(ipStr)
	if clean == "" || clean == "127.0.0.1" || clean == "::1" || clean == "localhost" || clean == "0.0.0.0" {
		return true
	}
	if host, _, err := net.SplitHostPort(clean); err == nil {
		clean = host
	}
	ip := net.ParseIP(clean)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && (ip4[1] >= 64 && ip4[1] <= 127) {
			return true
		}
		if ip4[0] == 91 && ip4[1] == 211 && ip4[2] == 247 && ip4[3] == 217 { // monitor.tweb.lt / reverse proxy
			return true
		}
		if ip4[0] == 78 && ip4[1] == 60 && ip4[2] == 214 && ip4[3] == 7 { // Server network WAN IP
			return true
		}
	}
	return false
}

func blockIP(ip string) (string, error) {
	if isWhitelistedRPCIP(ip) {
		return "Whitelisted IP - block rejected by safety policy", nil
	}
	if runtime.GOOS == "windows" {
		ruleName := fmt.Sprintf("MonitorBlock-%s", ip)
		// Native Windows netsh command: instant, 0 powershell overhead, no process buildup
		cmd := exec.Command("netsh", "advfirewall", "firewall", "add", "rule", fmt.Sprintf("name=%s", ruleName), "dir=in", "action=block", fmt.Sprintf("remoteip=%s", ip))
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), err
		}
		return fmt.Sprintf("Rule %s added via netsh", ruleName), nil
	}

	// Linux: Multi-firewall support (CSF, UFW, Firewalld, iptables, nftables)
	var outputs []string

	// 1. ConfigServer Security & Firewall (CSF / LFD)
	csfPath, _ := exec.LookPath("csf")
	if csfPath == "" {
		if _, err := os.Stat("/usr/sbin/csf"); err == nil {
			csfPath = "/usr/sbin/csf"
		} else if _, err := os.Stat("/usr/local/csf/bin/csf"); err == nil {
			csfPath = "/usr/local/csf/bin/csf"
		}
	}
	if csfPath != "" {
		cmd := exec.Command(csfPath, "-d", ip, "Blocked by Sentinel Threat Mitigation")
		out, err := cmd.CombinedOutput()
		if err == nil {
			outputs = append(outputs, fmt.Sprintf("CSF: %s", strings.TrimSpace(string(out))))
		}
	}

	// 2. UFW (Ubuntu/Debian)
	if ufwPath, err := exec.LookPath("ufw"); err == nil {
		cmd := exec.Command(ufwPath, "insert", "1", "deny", "from", ip)
		out, err := cmd.CombinedOutput()
		if err == nil {
			outputs = append(outputs, fmt.Sprintf("UFW: %s", strings.TrimSpace(string(out))))
		}
	}

	// 3. Firewalld (RHEL / AlmaLinux / CentOS / Rocky)
	if fwCmdPath, err := exec.LookPath("firewall-cmd"); err == nil {
		rule := fmt.Sprintf("rule family=\"ipv4\" source address=\"%s\" drop", ip)
		_ = exec.Command(fwCmdPath, "--add-rich-rule", rule, "--permanent").Run()
		_ = exec.Command(fwCmdPath, "--add-rich-rule", rule).Run()
		outputs = append(outputs, "firewalld: rule added")
	}

	// 4. Direct kernel iptables drop
	iptCmd := exec.Command("iptables", "-I", "INPUT", "-s", ip, "-j", "DROP")
	outIpt, errIpt := iptCmd.CombinedOutput()
	if errIpt == nil {
		outputs = append(outputs, "iptables: rule inserted")
	}
	_ = exec.Command("iptables", "-I", "FORWARD", "-s", ip, "-j", "DROP").Run()

	if len(outputs) == 0 && errIpt != nil {
		// Fallback to nftables
		nftCmd := exec.Command("nft", "add", "element", "inet", "filter", "blackhole", fmt.Sprintf("{ %s }", ip))
		outNft, errNft := nftCmd.CombinedOutput()
		if errNft != nil {
			return fmt.Sprintf("iptables error: %s; nft error: %s", outIpt, outNft), errNft
		}
		return string(outNft), nil
	}

	return strings.Join(outputs, " | "), nil
}

func unblockIP(ip string) (string, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return "empty ip", nil
	}

	if runtime.GOOS == "windows" {
		ruleName := fmt.Sprintf("MonitorBlock-%s", ip)
		cmd := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", fmt.Sprintf("name=%s", ruleName))
		out, err := cmd.CombinedOutput()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", fmt.Sprintf("remoteip=%s", ip)).Run()
		return string(out), err
	}

	var outputs []string

	// 1. CSF
	csfPath, _ := exec.LookPath("csf")
	if csfPath == "" {
		if _, err := os.Stat("/usr/sbin/csf"); err == nil {
			csfPath = "/usr/sbin/csf"
		} else if _, err := os.Stat("/usr/local/csf/bin/csf"); err == nil {
			csfPath = "/usr/local/csf/bin/csf"
		}
	}
	if csfPath != "" {
		_ = exec.Command(csfPath, "-dr", ip).Run()
		_ = exec.Command(csfPath, "-tr", ip).Run()
		outputs = append(outputs, "CSF: deny rule removed")
	}

	// 2. UFW
	if ufwPath, err := exec.LookPath("ufw"); err == nil {
		for i := 0; i < 5; i++ {
			if err := exec.Command(ufwPath, "delete", "deny", "from", ip).Run(); err != nil {
				break
			}
		}
		for i := 0; i < 5; i++ {
			if err := exec.Command(ufwPath, "delete", "deny", "to", ip).Run(); err != nil {
				break
			}
		}
		outputs = append(outputs, "UFW: rule removed")
	}

	// 3. Firewalld
	if fwCmdPath, err := exec.LookPath("firewall-cmd"); err == nil {
		rule := fmt.Sprintf("rule family=\"ipv4\" source address=\"%s\" drop", ip)
		_ = exec.Command(fwCmdPath, "--remove-rich-rule", rule, "--permanent").Run()
		_ = exec.Command(fwCmdPath, "--remove-rich-rule", rule).Run()
		outputs = append(outputs, "firewalld: rule removed")
	}

	// 4. iptables (Purge all duplicate rules in INPUT, FORWARD, and OUTPUT)
	for i := 0; i < 10; i++ {
		cmdIn := exec.Command("iptables", "-D", "INPUT", "-s", ip, "-j", "DROP")
		if err := cmdIn.Run(); err != nil {
			break
		}
	}
	for i := 0; i < 10; i++ {
		cmdFwd := exec.Command("iptables", "-D", "FORWARD", "-s", ip, "-j", "DROP")
		if err := cmdFwd.Run(); err != nil {
			break
		}
	}
	for i := 0; i < 10; i++ {
		cmdOut := exec.Command("iptables", "-D", "OUTPUT", "-d", ip, "-j", "DROP")
		if err := cmdOut.Run(); err != nil {
			break
		}
	}
	outputs = append(outputs, "iptables: rules purged")

	return strings.Join(outputs, " | "), nil
}

// cleanCSFAllowSentinelEntries scrubs any mistakenly added Sentinel Trusted Whitelist lines from /etc/csf/csf.allow on startup
func cleanCSFAllowSentinelEntries() {
	if runtime.GOOS != "linux" {
		return
	}
	allowFile := "/etc/csf/csf.allow"
	content, err := os.ReadFile(allowFile)
	if err != nil {
		return
	}
	if !strings.Contains(string(content), "Sentinel Trusted Whitelist") {
		return
	}
	lines := strings.Split(string(content), "\n")
	var newLines []string
	for _, line := range lines {
		if strings.Contains(line, "Sentinel Trusted Whitelist") {
			continue
		}
		newLines = append(newLines, line)
	}
	_ = os.WriteFile(allowFile, []byte(strings.Join(newLines, "\n")), 0600)

	csfPath, _ := exec.LookPath("csf")
	if csfPath == "" {
		if _, err := os.Stat("/usr/sbin/csf"); err == nil {
			csfPath = "/usr/sbin/csf"
		} else if _, err := os.Stat("/usr/local/csf/bin/csf"); err == nil {
			csfPath = "/usr/local/csf/bin/csf"
		}
	}
	if csfPath != "" {
		_ = exec.Command(csfPath, "-r").Run()
	}
}

var (
	quarantineMu      sync.Mutex
	isQuarantinedNode bool
)

func IsNodeQuarantined() bool {
	quarantineMu.Lock()
	defer quarantineMu.Unlock()
	return isQuarantinedNode
}

func quarantineNode(serverIP string) (string, error) {
	quarantineMu.Lock()
	defer quarantineMu.Unlock()

	if runtime.GOOS == "windows" {
		// Clean any previous quarantine rules first
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=SentinelQuarantineIn").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=SentinelQuarantineOut").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=SentinelMgmtIn").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=SentinelMgmtOut").Run()

		// Add allow rules for Sentinel management server
		whitelistMgmtIPs := []string{"127.0.0.1", "91.211.247.217", "78.60.214.7"}
		if serverIP != "" {
			whitelistMgmtIPs = append(whitelistMgmtIPs, strings.TrimSpace(serverIP))
		}
		for _, ip := range whitelistMgmtIPs {
			if ip == "" {
				continue
			}
			_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name=SentinelMgmtIn", "dir=in", "action=allow", fmt.Sprintf("remoteip=%s", ip)).Run()
			_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name=SentinelMgmtOut", "dir=out", "action=allow", fmt.Sprintf("remoteip=%s", ip)).Run()
		}

		// Add block all rule
		_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name=SentinelQuarantineIn", "dir=in", "action=block", "protocol=ANY").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name=SentinelQuarantineOut", "dir=out", "action=block", "protocol=ANY").Run()

		isQuarantinedNode = true
		return "Node network isolated successfully via Windows Firewall (WSS Management Channel Preserved)", nil
	}

	// Linux: Use dedicated iptables chain SENTINEL_QUARANTINE
	// 1. Create chain if not exists
	_ = exec.Command("iptables", "-N", "SENTINEL_QUARANTINE").Run()
	_ = exec.Command("iptables", "-F", "SENTINEL_QUARANTINE").Run()

	// 2. Allow loopback traffic
	_ = exec.Command("iptables", "-A", "SENTINEL_QUARANTINE", "-i", "lo", "-j", "ACCEPT").Run()
	_ = exec.Command("iptables", "-A", "SENTINEL_QUARANTINE", "-o", "lo", "-j", "ACCEPT").Run()

	// 3. Allow established connections to/from Sentinel Management Server
	whitelistMgmtIPs := []string{"127.0.0.1", "91.211.247.217", "78.60.214.7"}
	if serverIP != "" {
		whitelistMgmtIPs = append(whitelistMgmtIPs, strings.TrimSpace(serverIP))
	}
	for _, ip := range whitelistMgmtIPs {
		if ip == "" {
			continue
		}
		_ = exec.Command("iptables", "-A", "SENTINEL_QUARANTINE", "-s", ip, "-j", "ACCEPT").Run()
		_ = exec.Command("iptables", "-A", "SENTINEL_QUARANTINE", "-d", ip, "-j", "ACCEPT").Run()
	}

	// 4. Drop all other traffic in SENTINEL_QUARANTINE
	_ = exec.Command("iptables", "-A", "SENTINEL_QUARANTINE", "-j", "DROP").Run()

	// 5. Insert SENTINEL_QUARANTINE at head of INPUT, OUTPUT, and FORWARD
	_ = exec.Command("iptables", "-D", "INPUT", "-j", "SENTINEL_QUARANTINE").Run()
	_ = exec.Command("iptables", "-I", "INPUT", "1", "-j", "SENTINEL_QUARANTINE").Run()

	_ = exec.Command("iptables", "-D", "OUTPUT", "-j", "SENTINEL_QUARANTINE").Run()
	_ = exec.Command("iptables", "-I", "OUTPUT", "1", "-j", "SENTINEL_QUARANTINE").Run()

	_ = exec.Command("iptables", "-D", "FORWARD", "-j", "SENTINEL_QUARANTINE").Run()
	_ = exec.Command("iptables", "-I", "FORWARD", "1", "-j", "SENTINEL_QUARANTINE").Run()

	isQuarantinedNode = true
	return "Node network isolated successfully via Linux iptables (WSS Management Channel Preserved)", nil
}

func unquarantineNode() (string, error) {
	quarantineMu.Lock()
	defer quarantineMu.Unlock()

	if runtime.GOOS == "windows" {
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=SentinelQuarantineIn").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=SentinelQuarantineOut").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=SentinelMgmtIn").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=SentinelMgmtOut").Run()
		isQuarantinedNode = false
		return "Node unquarantined successfully, firewall restored", nil
	}

	// Linux: remove links and flush chain
	_ = exec.Command("iptables", "-D", "INPUT", "-j", "SENTINEL_QUARANTINE").Run()
	_ = exec.Command("iptables", "-D", "OUTPUT", "-j", "SENTINEL_QUARANTINE").Run()
	_ = exec.Command("iptables", "-D", "FORWARD", "-j", "SENTINEL_QUARANTINE").Run()
	_ = exec.Command("iptables", "-F", "SENTINEL_QUARANTINE").Run()
	_ = exec.Command("iptables", "-X", "SENTINEL_QUARANTINE").Run()

	isQuarantinedNode = false
	return "Node unquarantined successfully, normal network connectivity restored", nil
}

func killProcess(pid int) (string, error) {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("taskkill", "/F", "/PID", strconv.Itoa(pid))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	cmd := exec.Command("kill", "-9", strconv.Itoa(pid))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func rebootSystem() (string, error) {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("shutdown", "/r", "/t", "5")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	cmd := exec.Command("shutdown", "-r", "+1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func execCustomCmd(command string) (string, error) {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", command)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	cmd := exec.Command("bash", "-c", command)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func diagnoseTemperature() (string, error) {
	if runtime.GOOS == "windows" {
		diagScript := `
Write-Host "=== 1. LibreHardwareMonitor / OpenHardwareMonitor ==="
try {
    $ohm = Get-CimInstance -Namespace root/LibreHardwareMonitor -ClassName Sensor -ErrorAction Stop | Where-Object { $_.SensorType -eq 'Temperature' }
    $ohm | Select-Object Name, SensorType, Value | Format-Table -AutoSize | Out-String | Write-Host
} catch { Write-Host "LHM not found: $_" }
try {
    $ohm2 = Get-CimInstance -Namespace root/OpenHardwareMonitor -ClassName Sensor -ErrorAction Stop | Where-Object { $_.SensorType -eq 'Temperature' }
    $ohm2 | Select-Object Name, SensorType, Value | Format-Table -AutoSize | Out-String | Write-Host
} catch { Write-Host "OHM not found: $_" }

Write-Host "=== 2. MSFT_PhysicalDisk Storage Temperatures ==="
try {
    $disks = Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk -ErrorAction SilentlyContinue
    $disks | Select-Object DeviceId, FriendlyName, MediaType, Temperature | Format-Table -AutoSize | Out-String | Write-Host
} catch { Write-Host "MSFT_PhysicalDisk error: $_" }

Write-Host "=== 3. MSAcpi_ThermalZoneTemperature ==="
try {
    $acpi = Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue
    $acpi | Select-Object InstanceName, CurrentTemperature | Format-Table -AutoSize | Out-String | Write-Host
} catch { Write-Host "MSAcpi error: $_" }

Write-Host "=== 4. Performance Counters (Thermal Zone) ==="
try {
    $tp = typeperf "\Thermal Zone Information(*)\Temperature" -sc 1 -ErrorAction SilentlyContinue
    $tp | Out-String | Write-Host
} catch { Write-Host "typeperf error: $_" }

Write-Host "=== 5. Available Temperature WMI Classes ==="
try {
    Get-CimInstance -Namespace root/wmi -List *temp* -ErrorAction SilentlyContinue | Select-Object Name | Out-String | Write-Host
    Get-CimInstance -Namespace root/cimv2 -List *temp* -ErrorAction SilentlyContinue | Select-Object Name | Out-String | Write-Host
    Get-CimInstance -Namespace root/wmi -List *thermal* -ErrorAction SilentlyContinue | Select-Object Name | Out-String | Write-Host
} catch {}
`
		cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", diagScript)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	cmd := exec.Command("bash", "-c", "sensors 2>&1 || cat /sys/class/thermal/thermal_zone*/temp 2>&1 || ls -la /sys/class/hwmon/")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func cleanTempFiles() (string, error) {
	if runtime.GOOS == "windows" {
		cleanScript := `
$ErrorActionPreference = 'SilentlyContinue'
$freedBytes = 0
$deletedCount = 0

$paths = @(
    "$env:TEMP",
    "$env:LOCALAPPDATA\Temp",
    "$env:SystemRoot\Temp",
    "$env:SystemRoot\SoftwareDistribution\Download"
)

# Also check other user temp folders
if (Test-Path "C:\Users") {
    Get-ChildItem -Path "C:\Users" -Directory | ForEach-Object {
        $uTemp = Join-Path $_.FullName "AppData\Local\Temp"
        if (Test-Path $uTemp) {
            $paths += $uTemp
        }
    }
}

foreach ($target in $paths) {
    if (Test-Path $target) {
        Get-ChildItem -Path $target -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | ForEach-Object {
            try {
                $len = $_.Length
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop
                $freedBytes += $len
                $deletedCount++
            } catch {}
        }
        # Try to remove empty subdirectories
        Get-ChildItem -Path $target -Recurse -Directory -Force -ErrorAction SilentlyContinue | Sort-Object -Property FullName -Descending | ForEach-Object {
            try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue } catch {}
        }
    }
}

# Empty Recycle Bin for all drives
try {
    Clear-RecycleBin -Force -ErrorAction SilentlyContinue
} catch {}

$mbFreed = [math]::Round($freedBytes / 1MB, 1)
$gbFreed = [math]::Round($freedBytes / 1GB, 2)
if ($gbFreed -ge 1.0) {
    "Laikinieji failai sėkmingai išvalyti: atlaisvinta $gbFreed GB ($deletedCount failų)"
} else {
    "Laikinieji failai sėkmingai išvalyti: atlaisvinta $mbFreed MB ($deletedCount failų)"
}
`
		cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", cleanScript)
		out, err := cmd.CombinedOutput()
		res := strings.TrimSpace(string(out))
		if res == "" && err != nil {
			return "", err
		}
		return res, nil
	}

	// Linux cleanup
	cleanCmd := `
before=$(df / --output=avail | tail -1)
rm -rf /tmp/* /var/tmp/* 2>/dev/null || true
if command -v apt-get >/dev/null 2>&1; then
    apt-get clean 2>/dev/null || true
fi
if command -v journalctl >/dev/null 2>&1; then
    journalctl --vacuum-time=3d >/dev/null 2>&1 || true
fi
after=$(df / --output=avail | tail -1)
freed_kb=$((after - before))
if [ "$freed_kb" -lt 0 ]; then freed_kb=0; fi
freed_mb=$((freed_kb / 1024))
echo "Laikinieji failai (/tmp, /var/tmp, apt) sėkmingai išvalyti. Atlaisvinta: ~${freed_mb} MB"
`
	cmd := exec.Command("bash", "-c", cleanCmd)
	out, err := cmd.CombinedOutput()
	res := strings.TrimSpace(string(out))
	if res == "" && err != nil {
		return "", err
	}
	return res, nil
}

// SendWakeOnLAN constructs a standard Wake-on-LAN Magic Packet (102 bytes)
// and broadcasts it over UDP to 255.255.255.255:9, :7, and all active subnet broadcast addresses.
func SendWakeOnLAN(macStr string, customBroadcast string) (int, error) {
	macStr = strings.TrimSpace(macStr)
	macStr = strings.ReplaceAll(macStr, "-", ":")
	macStr = strings.ReplaceAll(macStr, ".", ":")

	hw, err := net.ParseMAC(macStr)
	if err != nil {
		return 0, fmt.Errorf("neteisingas MAC adresas '%s': %w", macStr, err)
	}
	if len(hw) != 6 {
		return 0, fmt.Errorf("MAC adresas privalo būti 6 baitų (gauta %d)", len(hw))
	}

	// 6 bytes of 0xFF followed by 16 repetitions of the 6-byte target MAC
	var packet [102]byte
	for i := 0; i < 6; i++ {
		packet[i] = 0xFF
	}
	for i := 0; i < 16; i++ {
		copy(packet[6+i*6:], hw)
	}

	destinations := make([]string, 0, 16)
	// Global broadcasts on both port 9 (standard WoL) and port 7 (echo)
	destinations = append(destinations, "255.255.255.255:9", "255.255.255.255:7")

	if customBroadcast != "" {
		if !strings.Contains(customBroadcast, ":") {
			customBroadcast = customBroadcast + ":9"
		}
		destinations = append(destinations, customBroadcast)
	}

	// Subnet-specific broadcasts from all local interfaces
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				ipnet, ok := addr.(*net.IPNet)
				if !ok || ipnet.IP.To4() == nil {
					continue
				}
				ip := ipnet.IP.To4()
				mask := ipnet.Mask
				if len(mask) == 4 {
					bcast := net.IPv4(
						ip[0]|^mask[0],
						ip[1]|^mask[1],
						ip[2]|^mask[2],
						ip[3]|^mask[3],
					)
					destinations = append(destinations, bcast.String()+":9", bcast.String()+":7")
				}
			}
		}
	}

	sentCount := 0
	for _, dest := range destinations {
		if err := sendSingleMagicPacket(packet[:], dest); err == nil {
			sentCount++
		}
	}

	if sentCount == 0 {
		return 0, fmt.Errorf("nepavyko išsiųsti Magic Packet į jokį nurodytą adresą")
	}

	return sentCount, nil
}

func sendSingleMagicPacket(packet []byte, targetAddr string) error {
	dst, err := net.ResolveUDPAddr("udp4", targetAddr)
	if err != nil {
		return err
	}

	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return err
	}
	defer conn.Close()

	// Send 4 burst packets with minor interval
	for i := 0; i < 4; i++ {
		_, _ = conn.WriteTo(packet, dst)
		time.Sleep(15 * time.Millisecond)
	}
	return nil
}

// EnableWakeOnLAN configures the OS network adapters to wake on Magic Packet
func EnableWakeOnLAN() (string, error) {
	if runtime.GOOS == "windows" {
		psScript := `
# 1. Disable Windows Fast Startup / Hibernation so network card maintains standby power in S5
try {
    & powercfg /h off
} catch {}

# 2. Configure network adapters
$adapters = Get-NetAdapter | Where-Object { $_.Status -ne 'Disabled' -and $_.Virtual -eq $false }
$results = @()
foreach ($adapter in $adapters) {
    $name = $adapter.Name
    
    # Power Management WoL
    try {
        Enable-NetAdapterPowerManagement -Name $name -WakeOnMagicPacket Enabled -ErrorAction SilentlyContinue
        Set-NetAdapterPowerManagement -Name $name -WakeOnMagicPacket Enabled -ErrorAction SilentlyContinue
    } catch {}

    # Advanced registry properties for Intel / Realtek / Broadcom NICs
    $props = @(
        @{ Keyword = "WakeOnLink"; Value = "2" },
        @{ Keyword = "ULPMode"; Value = "0" },
        @{ Keyword = "*WakeOnMagicPacket"; Value = "1" },
        @{ Keyword = "*WakeOnPattern"; Value = "1" },
        @{ Keyword = "WakeUpModeCap"; Value = "3" }
    )
    foreach ($p in $props) {
        try {
            Set-NetAdapterAdvancedProperty -Name $name -RegistryKeyword $p.Keyword -RegistryValue $p.Value -ErrorAction SilentlyContinue
        } catch {}
    }

    try {
        Set-NetAdapterAdvancedProperty -Name $name -DisplayName "Wake on Magic Packet" -DisplayValue "Enabled" -ErrorAction SilentlyContinue
    } catch {}
    try {
        Set-NetAdapterAdvancedProperty -Name $name -DisplayName "Wake on Pattern Match" -DisplayValue "Enabled" -ErrorAction SilentlyContinue
    } catch {}

    $results += "$($name): WoL, WakeOnLink (2), ULPMode (0) ir PowerManagement sėkmingai sukonfigūruoti"
}

$results += "Windows Fast Startup (powercfg /h off): Išjungtas (užtikrintas pilnas S5 budėjimo maitinimas)"

if ($results.Count -eq 0) {
    'Fizinių tinklo adapterių nerasta'
} else {
    $results -join [Environment]::NewLine
}`
		cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", psScript)
		out, err := cmd.CombinedOutput()
		res := strings.TrimSpace(string(out))
		if res == "" && err != nil {
			return "", err
		}
		return res, nil
	}

	// Linux
	linuxScript := `results=""
for iface in $(ip -o link show | awk -F': ' '{print $2}' | grep -v -E '^(lo|docker|veth|br-|tap|tun|wg|tailscale)'); do
    if command -v ethtool >/dev/null 2>&1; then
        if ethtool -s "$iface" wol g 2>/dev/null; then
            results="${results}${iface}: WoL įjungtas (Magic Packet 'g')\n"
        else
            results="${results}${iface}: Nepavyko nustatyti ethtool wol\n"
        fi
    else
        results="ethtool paketas neįdiegtas. Įdiekite: apt install ethtool arba yum install ethtool"
        break
    fi
done
if [ -z "$results" ]; then
    echo "Fizinių tinklo adapterių nerasta."
else
    printf "$results"
fi`
	cmd := exec.Command("bash", "-c", linuxScript)
	out, err := cmd.CombinedOutput()
	res := strings.TrimSpace(string(out))
	if res == "" && err != nil {
		return "", err
	}
	return res, nil
}

func installOSPatches() (string, error) {
	if runtime.GOOS == "windows" {
		psScript := `
$ErrorActionPreference = 'SilentlyContinue'
try {
    $Session = New-Object -ComObject Microsoft.Update.Session
    $Searcher = $Session.CreateUpdateSearcher()
    $SearchResult = $Searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
    if ($SearchResult.Updates.Count -eq 0) {
        return "Sistemoje nėra laukiančių Windows atnaujinimų."
    }
    $UpdatesToDownload = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($Update in $SearchResult.Updates) {
        [void]$UpdatesToDownload.Add($Update)
    }
    $Downloader = $Session.CreateUpdateDownloader()
    $Downloader.Updates = $UpdatesToDownload
    $Downloader.Download()

    $UpdatesToInstall = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($Update in $SearchResult.Updates) {
        if ($Update.IsDownloaded) {
            [void]$UpdatesToInstall.Add($Update)
        }
    }
    $Installer = $Session.CreateUpdateInstaller()
    $Installer.Updates = $UpdatesToInstall
    $InstallResult = $Installer.Install()
    
    $rebootMsg = ""
    if ($InstallResult.RebootRequired) {
        $rebootMsg = " (Būtinas sistemos perkrovimas!)"
    }
    return "Sėkmingai įdiegti " + $UpdatesToInstall.Count + " Windows atnaujinimai." + $rebootMsg
} catch {
    return "Klaida diegiant Windows atnaujinimus: " + $_.Exception.Message
}
`
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psScript)
		out, err := cmd.CombinedOutput()
		res := strings.TrimSpace(string(out))
		if res == "" && err != nil {
			return fmt.Sprintf("Klaida vykdant atnaujinimą: %v", err), err
		}
		return res, nil
	}

	// Linux
	if _, err := exec.LookPath("apt-get"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", "-c", "DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y")
		out, err := cmd.CombinedOutput()
		lines := strings.Split(string(out), "\n")
		summary := "APT atnaujinimai įdiegti sėkmingai."
		for _, l := range lines {
			if strings.Contains(l, "upgraded,") {
				summary = l
			}
		}
		if err != nil {
			return fmt.Sprintf("Apt klaida: %v (%s)", err, strings.TrimSpace(string(out))), err
		}
		return summary, nil
	}

	if _, err := exec.LookPath("dnf"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "dnf", "upgrade", "-y")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Sprintf("DNF klaida: %v (%s)", err, strings.TrimSpace(string(out))), err
		}
		return "DNF atnaujinimai sėkmingai įdiegti.", nil
	}

	return "Nėra palaikomo paketų tvarkyklio šiai sistemai", nil
}

func runSyntheticProbe(targetURL string, timeoutMsStr string) (string, error) {
	targetURL = strings.TrimSpace(targetURL)
	if targetURL == "" {
		return "", fmt.Errorf("missing target url")
	}
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		targetURL = "https://" + targetURL
	}

	timeout := 8 * time.Second
	if tMs, err := strconv.Atoi(timeoutMsStr); err == nil && tMs > 0 {
		timeout = time.Duration(tMs) * time.Millisecond
	}

	res := types.SyntheticProbeResult{
		URL:       targetURL,
		CheckedAt: time.Now().UTC(),
	}

	parsed, err := url.Parse(targetURL)
	var host string
	if err == nil && parsed.Host != "" {
		host = parsed.Host
		if h, _, err := net.SplitHostPort(parsed.Host); err == nil {
			host = h
		}
	} else {
		host = targetURL
	}

	// 1. Measure DNS lookup
	dnsStart := time.Now()
	_, _ = net.LookupIP(host)
	res.DNSLatencyMs = time.Since(dnsStart).Milliseconds()

	// 2. HTTP Request with TLS certificate inspection
	customTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         host,
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: customTransport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Accept redirects and treat initial 301/302 as successful response
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		res.ErrorMessage = err.Error()
		b, _ := json.Marshal(res)
		return string(b), nil
	}
	req.Header.Set("User-Agent", "Sentinel-MultiRegion-Probe/1.9.11")

	httpStart := time.Now()
	resp, err := client.Do(req)
	res.LatencyMs = time.Since(httpStart).Milliseconds()

	if err != nil {
		res.ErrorMessage = err.Error()
		res.IsSuccess = false
		b, _ := json.Marshal(res)
		return string(b), nil
	}
	defer resp.Body.Close()

	res.StatusCode = resp.StatusCode
	res.IsSuccess = resp.StatusCode >= 200 && resp.StatusCode < 400

	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
		if daysLeft < 0 {
			daysLeft = 0
		}
		res.TLSDaysLeft = daysLeft
	}

	outBytes, _ := json.Marshal(res)
	return string(outBytes), nil
}



