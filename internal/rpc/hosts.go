package rpc

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	sentinelBlockStart = "# BEGIN SENTINEL BLOCKED DOMAINS"
	sentinelBlockEnd   = "# END SENTINEL BLOCKED DOMAINS"
)

type HostsInfoResponse struct {
	Path           string    `json:"path"`
	OSType         string    `json:"os_type"`
	Content        string    `json:"content"`
	SizeBytes      int64     `json:"size_bytes"`
	LastModified   time.Time `json:"last_modified"`
	BackupExists   bool      `json:"backup_exists"`
	BackupModified time.Time `json:"backup_modified,omitempty"`
	BlockedCount   int       `json:"blocked_count"`
	BlockedDomains []string  `json:"blocked_domains"`
	RedirectIP     string    `json:"redirect_ip"`
}

func getHostsFilePath() string {
	if runtime.GOOS == "windows" {
		systemRoot := os.Getenv("SystemRoot")
		if systemRoot == "" {
			systemRoot = os.Getenv("windir")
		}
		if systemRoot == "" {
			systemRoot = `C:\Windows`
		}
		return filepath.Join(systemRoot, "System32", "drivers", "etc", "hosts")
	}
	return "/etc/hosts"
}

func getHostsBackupPath() string {
	return getHostsFilePath() + ".bak"
}

func flushDNSCache() (string, error) {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd.exe", "/c", "ipconfig /flushdns")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// Linux / macOS: Try systemd-resolved, resolvectl, or nscd
	var outputs []string
	if _, err := exec.LookPath("resolvectl"); err == nil {
		out, _ := exec.Command("resolvectl", "flush-caches").CombinedOutput()
		if len(out) > 0 {
			outputs = append(outputs, strings.TrimSpace(string(out)))
		}
	} else if _, err := exec.LookPath("systemd-resolve"); err == nil {
		out, _ := exec.Command("systemd-resolve", "--flush-caches").CombinedOutput()
		if len(out) > 0 {
			outputs = append(outputs, strings.TrimSpace(string(out)))
		}
	}

	if _, err := exec.LookPath("nscd"); err == nil {
		out, _ := exec.Command("nscd", "-i", "hosts").CombinedOutput()
		if len(out) > 0 {
			outputs = append(outputs, strings.TrimSpace(string(out)))
		}
	}

	if len(outputs) == 0 {
		return "DNS cache flushed (system hosts reloaded)", nil
	}
	return strings.Join(outputs, "; "), nil
}

func readHostsFile() (*HostsInfoResponse, error) {
	hostsPath := getHostsFilePath()
	backupPath := getHostsBackupPath()

	data, err := os.ReadFile(hostsPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read hosts file at %s: %w", hostsPath, err)
	}

	info, err := os.Stat(hostsPath)
	var sizeBytes int64
	var modTime time.Time
	if err == nil {
		sizeBytes = info.Size()
		modTime = info.ModTime()
	}

	backupExists := false
	var backupModTime time.Time
	if bInfo, bErr := os.Stat(backupPath); bErr == nil {
		backupExists = true
		backupModTime = bInfo.ModTime()
	}

	content := string(data)
	blocked, redirIP := parseSentinelBlockedDomains(content)

	return &HostsInfoResponse{
		Path:           hostsPath,
		OSType:         runtime.GOOS,
		Content:        content,
		SizeBytes:      sizeBytes,
		LastModified:   modTime,
		BackupExists:   backupExists,
		BackupModified: backupModTime,
		BlockedCount:   len(blocked),
		BlockedDomains: blocked,
		RedirectIP:     redirIP,
	}, nil
}

func parseSentinelBlockedDomains(content string) ([]string, string) {
	var domains []string
	redirIP := "0.0.0.0"

	startIdx := strings.Index(content, sentinelBlockStart)
	endIdx := strings.Index(content, sentinelBlockEnd)
	if startIdx == -1 || endIdx == -1 || endIdx <= startIdx {
		return domains, redirIP
	}

	block := content[startIdx+len(sentinelBlockStart) : endIdx]
	scanner := bufio.NewScanner(strings.NewReader(block))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			redirIP = fields[0]
			for _, d := range fields[1:] {
				d = strings.TrimSpace(d)
				if d != "" && !containsString(domains, d) {
					domains = append(domains, d)
				}
			}
		}
	}
	return domains, redirIP
}

func containsString(list []string, item string) bool {
	for _, s := range list {
		if strings.EqualFold(s, item) {
			return true
		}
	}
	return false
}

func createHostsBackup() error {
	hostsPath := getHostsFilePath()
	backupPath := getHostsBackupPath()

	data, err := os.ReadFile(hostsPath)
	if err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		_ = os.Chmod(backupPath, 0666)
	}
	return os.WriteFile(backupPath, data, 0644)
}

func saveHostsFile(content string) (string, error) {
	hostsPath := getHostsFilePath()

	// Ensure backup exists before overwriting
	_ = createHostsBackup()

	// Normalize line endings to LF on Linux or CRLF on Windows
	if runtime.GOOS == "windows" {
		_ = os.Chmod(hostsPath, 0666) // Clear read-only attribute if set
		content = strings.ReplaceAll(content, "\r\n", "\n")
		content = strings.ReplaceAll(content, "\n", "\r\n")
	}

	err := os.WriteFile(hostsPath, []byte(content), 0644)
	if err != nil {
		return "", fmt.Errorf("failed to write %s: %w", hostsPath, err)
	}

	flushOut, _ := flushDNSCache()
	return fmt.Sprintf("Hosts file updated successfully (%d bytes written). %s", len(content), flushOut), nil
}

func blockHostsDomains(domains []string, redirectIP string) (string, error) {
	if redirectIP == "" {
		redirectIP = "0.0.0.0"
	}

	hostsPath := getHostsFilePath()
	data, err := os.ReadFile(hostsPath)
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("failed to read hosts file: %w", err)
	}

	origContent := string(data)

	// Clean and normalize incoming domains
	var cleanDomains []string
	for _, d := range domains {
		d = strings.TrimSpace(strings.ToLower(d))
		d = strings.TrimPrefix(d, "http://")
		d = strings.TrimPrefix(d, "https://")
		if idx := strings.Index(d, "/"); idx != -1 {
			d = d[:idx]
		}
		if idx := strings.Index(d, ":"); idx != -1 {
			d = d[:idx]
		}
		if d == "" || strings.HasPrefix(d, "#") {
			continue
		}
		if !containsString(cleanDomains, d) {
			cleanDomains = append(cleanDomains, d)
		}
	}

	// Build new sentinel block
	var sb strings.Builder
	if len(cleanDomains) > 0 {
		sb.WriteString(sentinelBlockStart)
		sb.WriteString("\n# Managed automatically by Sentinel Fleet Defense - ")
		sb.WriteString(time.Now().UTC().Format(time.RFC3339))
		sb.WriteString("\n")
		for _, dom := range cleanDomains {
			sb.WriteString(fmt.Sprintf("%s\t%s\n", redirectIP, dom))
			// If not starting with www and does not have subdomains, add www variant if not already present
			if !strings.HasPrefix(dom, "www.") && strings.Count(dom, ".") == 1 {
				wwwDom := "www." + dom
				if !containsString(cleanDomains, wwwDom) {
					sb.WriteString(fmt.Sprintf("%s\t%s\n", redirectIP, wwwDom))
				}
			}
		}
		sb.WriteString(sentinelBlockEnd)
		sb.WriteString("\n")
	}

	newBlock := sb.String()

	// Replace existing block or append
	startIdx := strings.Index(origContent, sentinelBlockStart)
	endIdx := strings.Index(origContent, sentinelBlockEnd)

	var finalContent string
	if startIdx != -1 && endIdx != -1 && endIdx > startIdx {
		// Include trailing newline after sentinelBlockEnd if present
		endPos := endIdx + len(sentinelBlockEnd)
		if endPos < len(origContent) && origContent[endPos] == '\n' {
			endPos++
		}
		if endPos < len(origContent) && origContent[endPos] == '\r' {
			endPos++
			if endPos < len(origContent) && origContent[endPos] == '\n' {
				endPos++
			}
		}

		finalContent = origContent[:startIdx] + newBlock + origContent[endPos:]
	} else {
		finalContent = strings.TrimRight(origContent, "\r\n") + "\n\n" + newBlock
	}

	finalContent = strings.TrimSpace(finalContent) + "\n"

	return saveHostsFile(finalContent)
}

func restoreHostsBackup() (string, error) {
	hostsPath := getHostsFilePath()
	backupPath := getHostsBackupPath()

	data, err := os.ReadFile(backupPath)
	if err != nil {
		return "", fmt.Errorf("no backup file found at %s: %w", backupPath, err)
	}

	if runtime.GOOS == "windows" {
		_ = os.Chmod(hostsPath, 0666)
	}

	err = os.WriteFile(hostsPath, data, 0644)
	if err != nil {
		return "", fmt.Errorf("failed to restore hosts file: %w", err)
	}

	flushOut, _ := flushDNSCache()
	return fmt.Sprintf("Successfully restored hosts file from backup (%s). %s", backupPath, flushOut), nil
}
