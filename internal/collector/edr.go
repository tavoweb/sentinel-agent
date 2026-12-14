package collector

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/process"
	"monitor-agent/pkg/types"
)

// ============================================================================
// 1. PROCESS LINEAGE ENGINE (Wiretap-inspired ancestry & suspicious chain check)
// ============================================================================

type lineageCacheItem struct {
	chain     string
	risk      int
	reason    string
	expiresAt time.Time
}

// buildProcessLineage walks parent PIDs (up to 6 levels) and evaluates suspicious ancestry
func (c *Collector) buildProcessLineage(pid int32, procName, cmdline string) (string, int, string) {
	if pid <= 0 {
		return "", 0, ""
	}

	c.edrMu.Lock()
	if c.lineageCache == nil {
		c.lineageCache = make(map[int32]lineageCacheItem)
	}
	if cached, ok := c.lineageCache[pid]; ok && time.Now().Before(cached.expiresAt) {
		c.edrMu.Unlock()
		return cached.chain, cached.risk, cached.reason
	}
	c.edrMu.Unlock()

	names := make([]string, 0, 6)
	curPID := pid
	visited := make(map[int32]bool)

	for depth := 0; depth < 6 && curPID > 0; depth++ {
		if visited[curPID] {
			break
		}
		visited[curPID] = true

		p, err := process.NewProcess(curPID)
		if err != nil {
			if depth == 0 && procName != "" {
				names = append(names, procName)
			}
			break
		}
		n, nerr := p.Name()
		if nerr != nil || n == "" {
			if depth == 0 && procName != "" {
				n = procName
			} else {
				break
			}
		}
		names = append(names, n)

		ppid, perr := p.Ppid()
		if perr != nil || ppid <= 0 || ppid == curPID {
			break
		}
		curPID = ppid
	}

	// Reverse so root ancestor is first: systemd -> php-fpm -> sh -> curl
	for i, j := 0, len(names)-1; i < j; i, j = i+1, j-1 {
		names[i], names[j] = names[j], names[i]
	}

	chain := strings.Join(names, " → ")
	risk, reason := scoreProcessLineage(names, cmdline)

	c.edrMu.Lock()
	if len(c.lineageCache) > 500 {
		c.lineageCache = make(map[int32]lineageCacheItem)
	}
	c.lineageCache[pid] = lineageCacheItem{
		chain:     chain,
		risk:      risk,
		reason:    reason,
		expiresAt: time.Now().Add(30 * time.Second),
	}
	c.edrMu.Unlock()

	return chain, risk, reason
}

func scoreProcessLineage(chain []string, cmdline string) (int, string) {
	if len(chain) == 0 {
		return 0, ""
	}

	lowerChain := make([]string, len(chain))
	for i, n := range chain {
		lowerChain[i] = strings.ToLower(strings.TrimSpace(n))
	}
	leaf := lowerChain[len(lowerChain)-1]
	lowerCmd := strings.ToLower(cmdline)

	hasWebOrOfficeRoot := false
	hasShellMiddle := false
	isNetOrExecLeaf := false

	webOfficeRoots := []string{
		"apache2", "httpd", "nginx", "php-fpm", "php", "litespeed", "lsphp",
		"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe",
		"chrome", "chrome.exe", "msedge.exe", "firefox", "firefox.exe", "mysqld", "mariadbd",
	}
	shells := []string{
		"sh", "bash", "dash", "zsh", "ash", "cmd.exe", "powershell.exe", "pwsh", "pwsh.exe",
		"wscript.exe", "cscript.exe", "mshta.exe",
	}
	netTools := []string{
		"curl", "curl.exe", "wget", "nc", "ncat", "netcat", "socat", "certutil.exe",
		"bitsadmin.exe", "python", "python3", "perl", "ruby", "powershell.exe", "pwsh", "sh", "bash",
	}

	for i, n := range lowerChain {
		if i < len(lowerChain)-1 {
			for _, r := range webOfficeRoots {
				if n == r || strings.HasPrefix(n, r) {
					hasWebOrOfficeRoot = true
				}
			}
		}
		for _, s := range shells {
			if n == s {
				hasShellMiddle = true
			}
		}
	}
	for _, t := range netTools {
		if leaf == t || strings.HasPrefix(leaf, t) {
			isNetOrExecLeaf = true
		}
	}

	// Critical: Web/Office/DB -> Shell -> Network/Download/Exec tool
	if hasWebOrOfficeRoot && hasShellMiddle && isNetOrExecLeaf {
		return 3, "Kritinė procesų grandinė: Web/Office/DB tarnyba paleido komandinę eilutę ir tinklo įrankį"
	}

	// Critical: Encoded powershell or /tmp or /dev/shm execution in cmdline
	if strings.Contains(lowerCmd, "/tmp/") || strings.Contains(lowerCmd, "/dev/shm/") ||
		strings.Contains(lowerCmd, "-enc ") || strings.Contains(lowerCmd, "-encodedcommand") ||
		strings.Contains(lowerCmd, "/dev/tcp/") || strings.Contains(lowerCmd, "base64 -d") {
		return 3, "Įtartinas paleidimas iš laikinojo katalogo arba užkoduota komanda"
	}

	// High: Web/Office directly spawning a network tool or shell
	if hasWebOrOfficeRoot && (hasShellMiddle || isNetOrExecLeaf) {
		return 2, "Web/Office procesas tiesiogiai inicijavo komandinę eilutę arba išorinį įrankį"
	}

	// Medium: Deep shell nesting (>= 4 levels with shell)
	if len(lowerChain) >= 4 && hasShellMiddle && isNetOrExecLeaf {
		return 1, "Gili komandų eilutės grandinė su tinklo aktyvumu"
	}

	return 0, ""
}

// ============================================================================
// 2. PERSISTENCE SURFACE WATCH (systemd, cron, ssh_keys, Windows Run/Tasks)
// ============================================================================

func (c *Collector) collectPersistenceWatch() ([]types.PersistenceEntry, []types.SecurityEvent) {
	c.edrMu.Lock()
	if time.Since(c.lastPersistCheck) < 5*time.Minute && c.cachedPersist != nil {
		out := make([]types.PersistenceEntry, len(c.cachedPersist))
		copy(out, c.cachedPersist)
		c.edrMu.Unlock()
		return out, nil
	}
	c.edrMu.Unlock()

	var entries []types.PersistenceEntry
	if runtime.GOOS == "windows" {
		entries = collectWindowsPersistence()
	} else {
		entries = collectLinuxPersistence()
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].RiskScore != entries[j].RiskScore {
			return entries[i].RiskScore > entries[j].RiskScore
		}
		if entries[i].Source != entries[j].Source {
			return entries[i].Source < entries[j].Source
		}
		return entries[i].Name < entries[j].Name
	})

	// Cap at 150 entries to keep telemetry lightweight
	if len(entries) > 150 {
		entries = entries[:150]
	}

	// Diff against previous scan to emit SecurityEvents on changes
	var events []types.SecurityEvent
	nowMap := make(map[string]types.PersistenceEntry, len(entries))
	for _, e := range entries {
		key := e.Source + "|" + e.Path + "|" + e.Name
		nowMap[key] = e
	}

	c.edrMu.Lock()
	if c.prevPersistMap != nil {
		// Detect NEW and MODIFIED
		for k, cur := range nowMap {
			prev, existed := c.prevPersistMap[k]
			if !existed {
				sev := "medium"
				if cur.RiskScore >= 4 {
					sev = "critical"
				} else if cur.RiskScore >= 2 {
					sev = "high"
				}
				events = append(events, types.SecurityEvent{
					EventType: "persistence_added",
					Service:   cur.Source,
					Count:     1,
					Severity:  sev,
					Message:   fmt.Sprintf("Naujas auto-start įrašas (%s): %s → %s", cur.Source, cur.Name, truncateEDRSafe(cur.Target, 120)),
					Timestamp: time.Now().UTC(),
				})
			} else if prev.SHA256 != cur.SHA256 {
				events = append(events, types.SecurityEvent{
					EventType: "persistence_modified",
					Service:   cur.Source,
					Count:     1,
					Severity:  "high",
					Message:   fmt.Sprintf("Pakeistas auto-start įrašas (%s): %s (%s)", cur.Source, cur.Name, cur.Path),
					Timestamp: time.Now().UTC(),
				})
			}
		}
		// Detect DELETED
		for k, old := range c.prevPersistMap {
			if _, exists := nowMap[k]; !exists {
				events = append(events, types.SecurityEvent{
					EventType: "persistence_deleted",
					Service:   old.Source,
					Count:     1,
					Severity:  "info",
					Message:   fmt.Sprintf("Pašalintas auto-start įrašas (%s): %s", old.Source, old.Name),
					Timestamp: time.Now().UTC(),
				})
			}
		}
	}
	c.prevPersistMap = nowMap
	c.cachedPersist = entries
	c.lastPersistCheck = time.Now()
	c.edrMu.Unlock()

	return entries, events
}

func collectLinuxPersistence() []types.PersistenceEntry {
	var out []types.PersistenceEntry

	// 1. Custom systemd unit files in /etc/systemd/system
	if units, err := filepath.Glob("/etc/systemd/system/*.service"); err == nil {
		for _, p := range units {
			info, err := os.Lstat(p)
			if err != nil || info.IsDir() || (info.Mode()&os.ModeSymlink != 0) {
				continue
			}
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			execStart := ""
			sc := bufio.NewScanner(strings.NewReader(string(data)))
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if strings.HasPrefix(line, "ExecStart=") {
					execStart = strings.TrimPrefix(line, "ExecStart=")
					break
				}
			}
			score, reason := scorePersistenceTarget("systemd", execStart, string(data))
			out = append(out, types.PersistenceEntry{
				Source:     "systemd",
				Name:       filepath.Base(p),
				Path:       p,
				Target:     truncateEDRSafe(execStart, 220),
				SHA256:     shortSHA256(data),
				RiskScore:  score,
				RiskReason: reason,
			})
		}
	}

	// 2. Cron files (/etc/crontab, /etc/cron.d/*, /var/spool/cron/crontabs/*, /var/spool/cron/*)
	cronFiles := []string{"/etc/crontab", "/etc/rc.local"}
	for _, glob := range []string{"/etc/cron.d/*", "/var/spool/cron/crontabs/*", "/var/spool/cron/*"} {
		if matches, err := filepath.Glob(glob); err == nil {
			cronFiles = append(cronFiles, matches...)
		}
	}
	seenCron := make(map[string]bool)
	for _, p := range cronFiles {
		if seenCron[p] {
			continue
		}
		seenCron[p] = true
		info, err := os.Stat(p)
		if err != nil || info.IsDir() || info.Size() > 512*1024 {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var activeLines []string
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "SHELL=") || strings.HasPrefix(l, "PATH=") || strings.HasPrefix(l, "MAILTO=") {
				continue
			}
			activeLines = append(activeLines, l)
		}
		if len(activeLines) == 0 {
			continue
		}
		joined := strings.Join(activeLines, " | ")
		score, reason := scorePersistenceTarget("cron", joined, string(data))
		out = append(out, types.PersistenceEntry{
			Source:     "cron",
			Name:       filepath.Base(p),
			Path:       p,
			Target:     truncateEDRSafe(joined, 240),
			SHA256:     shortSHA256(data),
			RiskScore:  score,
			RiskReason: reason,
		})
	}

	// 3. SSH authorized_keys (/root/.ssh/authorized_keys + /home/*/.ssh/authorized_keys)
	sshPaths := []string{"/root/.ssh/authorized_keys"}
	if homeKeys, err := filepath.Glob("/home/*/.ssh/authorized_keys"); err == nil {
		sshPaths = append(sshPaths, homeKeys...)
	}
	for _, p := range sshPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		keyCount := 0
		var comments []string
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			keyCount++
			fields := strings.Fields(l)
			if len(fields) >= 3 {
				comments = append(comments, fields[len(fields)-1])
			}
		}
		if keyCount == 0 {
			continue
		}
		userLabel := "root"
		if strings.HasPrefix(p, "/home/") {
			parts := strings.Split(strings.TrimPrefix(p, "/home/"), "/")
			if len(parts) > 0 {
				userLabel = parts[0]
			}
		}
		targetDesc := fmt.Sprintf("%d SSH raktai (%s)", keyCount, truncateEDRSafe(strings.Join(comments, ", "), 160))
		out = append(out, types.PersistenceEntry{
			Source:    "ssh_key",
			Name:      "SSH raktai (" + userLabel + ")",
			Path:      p,
			Target:    targetDesc,
			SHA256:    shortSHA256(data),
			RiskScore: 0,
		})
	}

	return out
}

func collectWindowsPersistence() []types.PersistenceEntry {
	var out []types.PersistenceEntry

	// 1. Registry Run & RunOnce keys via reg query (zero CGO, fast)
	regKeys := []string{
		`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`,
		`HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`,
		`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
		`HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`,
	}
	for _, rk := range regKeys {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		cmd := exec.CommandContext(ctx, "reg", "query", rk)
		raw, err := cmd.Output()
		cancel()
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(strings.ToUpper(line), "HKEY_") {
				continue
			}
			// Format: Name    REG_SZ    Value
			idx := strings.Index(line, "REG_")
			if idx <= 0 {
				continue
			}
			name := strings.TrimSpace(line[:idx])
			rest := strings.TrimSpace(line[idx:])
			parts := strings.SplitN(rest, " ", 2)
			val := ""
			if len(parts) == 2 {
				val = strings.TrimSpace(parts[1])
			}
			if name == "" || val == "" {
				continue
			}
			score, reason := scorePersistenceTarget("win_registry_run", val, val)
			out = append(out, types.PersistenceEntry{
				Source:     "win_registry_run",
				Name:       name,
				Path:       rk,
				Target:     truncateEDRSafe(val, 220),
				SHA256:     shortSHA256([]byte(rk + "|" + name + "|" + val)),
				RiskScore:  score,
				RiskReason: reason,
			})
		}
	}

	// 2. Startup folders
	startupDirs := []string{
		`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`,
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		startupDirs = append(startupDirs, filepath.Join(appData, `Microsoft\Windows\Start Menu\Programs\Startup`))
	}
	for _, dir := range startupDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, de := range entries {
			if de.IsDir() || strings.EqualFold(de.Name(), "desktop.ini") {
				continue
			}
			full := filepath.Join(dir, de.Name())
			data, _ := os.ReadFile(full)
			score, reason := scorePersistenceTarget("win_startup", full, string(data))
			out = append(out, types.PersistenceEntry{
				Source:     "win_startup",
				Name:       de.Name(),
				Path:       full,
				Target:     full,
				SHA256:     shortSHA256(data),
				RiskScore:  score,
				RiskReason: reason,
			})
		}
	}

	return out
}

func scorePersistenceTarget(source, target, raw string) (int, string) {
	low := strings.ToLower(target + " " + raw)
	score := 0
	var reasons []string

	if strings.Contains(low, "/tmp/") || strings.Contains(low, "/dev/shm/") || strings.Contains(low, "/var/tmp/") ||
		strings.Contains(low, `\temp\`) || strings.Contains(low, `\appdata\local\temp\`) {
		score += 4
		reasons = append(reasons, "Paleidimas iš laikinojo katalogo (/tmp ar Temp)")
	}
	if strings.Contains(low, "powershell") && (strings.Contains(low, "-enc") || strings.Contains(low, "encodedcommand") || strings.Contains(low, "downloadstring") || strings.Contains(low, "iex")) {
		score += 5
		reasons = append(reasons, "Užkoduota arba iš tinklo siunčiama PowerShell komanda")
	}
	if (strings.Contains(low, "curl ") || strings.Contains(low, "wget ")) && (strings.Contains(low, "| sh") || strings.Contains(low, "| bash") || strings.Contains(low, "|sh")) {
		score += 5
		reasons = append(reasons, "Nuotolinio skripto vykdymas (curl/wget | sh)")
	}
	if strings.Contains(low, "/dev/tcp/") || strings.Contains(low, "base64 -d") || strings.Contains(low, "nc -e") || strings.Contains(low, "xmrig") || strings.Contains(low, "minerd") {
		score += 5
		reasons = append(reasons, "Potencialus backdoor / reverse shell / kriptokasybos skriptas")
	}
	return score, strings.Join(reasons, "; ")
}

func shortSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:12])
}

func truncateEDRSafe(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
