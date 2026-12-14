package collector

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"monitor-agent/pkg/types"

	"github.com/shirou/gopsutil/v3/disk"
)

var (
	darwinBootSecRe  = regexp.MustCompile(`sec\s*=\s*(\d+)`)
	darwinCPUIdleRe  = regexp.MustCompile(`([\d.]+)%\s*idle`)
	darwinSwapUsedRe = regexp.MustCompile(`total\s*=\s*([\d.]+)([MGK])\s+used\s*=\s*([\d.]+)([MGK])`)
	darwinPageSizeRe = regexp.MustCompile(`page size of (\d+) bytes`)
	darwinBattTempRe = regexp.MustCompile(`"Temperature"\s*=\s*(\d+)`)
)

func runCmdTimeout(timeout time.Duration, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func collectDarwinOSInfo() (osVer string, kernelVer string, bootTime uint64, uptime uint64) {
	prodName := runCmdTimeout(2*time.Second, "sw_vers", "-productName")
	prodVer := runCmdTimeout(2*time.Second, "sw_vers", "-productVersion")
	if prodName == "" {
		prodName = "macOS"
	}
	if prodVer != "" {
		osVer = fmt.Sprintf("%s %s", prodName, prodVer)
	} else {
		osVer = prodName
	}

	kernelVer = runCmdTimeout(2*time.Second, "uname", "-r")

	bootRaw := runCmdTimeout(2*time.Second, "sysctl", "-n", "kern.boottime")
	if m := darwinBootSecRe.FindStringSubmatch(bootRaw); len(m) == 2 {
		if sec, err := strconv.ParseUint(m[1], 10, 64); err == nil && sec > 0 {
			bootTime = sec
			nowSec := uint64(time.Now().Unix())
			if nowSec > sec {
				uptime = nowSec - sec
			}
		}
	}
	return osVer, kernelVer, bootTime, uptime
}

func collectDarwinCPUInfo() (model string, physCores int, logCores int) {
	model = runCmdTimeout(2*time.Second, "sysctl", "-n", "machdep.cpu.brand_string")
	if model == "" {
		// Fallback on some Apple Silicon VMs
		model = runCmdTimeout(2*time.Second, "sysctl", "-n", "hw.model")
	}
	if pStr := runCmdTimeout(2*time.Second, "sysctl", "-n", "hw.physicalcpu"); pStr != "" {
		physCores, _ = strconv.Atoi(pStr)
	}
	if lStr := runCmdTimeout(2*time.Second, "sysctl", "-n", "hw.logicalcpu"); lStr != "" {
		logCores, _ = strconv.Atoi(lStr)
	}
	if logCores <= 0 {
		logCores = runtime.NumCPU()
	}
	if physCores <= 0 {
		physCores = logCores
	}
	return model, physCores, logCores
}

func collectDarwinCPUPercent(logicalCores int) (float64, []float64) {
	if logicalCores <= 0 {
		logicalCores = runtime.NumCPU()
	}
	if logicalCores <= 0 {
		logicalCores = 1
	}

	var totalPct float64
	gotTop := false

	// Primary: `top -l 2 -n 0 -s 1` gives true kernel+user delta on second sample
	topOut := runCmdTimeout(2500*time.Millisecond, "top", "-l", "2", "-n", "0", "-s", "1")
	if topOut != "" {
		lines := strings.Split(topOut, "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if strings.Contains(lines[i], "CPU usage:") {
				if m := darwinCPUIdleRe.FindStringSubmatch(lines[i]); len(m) == 2 {
					if idle, err := strconv.ParseFloat(m[1], 64); err == nil {
						totalPct = math.Max(0, math.Min(100, math.Round((100.0-idle)*10)/10))
						gotTop = true
						break
					}
				}
			}
		}
	}

	// Fallback: sum `ps -A -o %cpu=` across all processes
	if !gotTop {
		psOut := runCmdTimeout(2*time.Second, "ps", "-A", "-o", "%cpu=")
		if psOut != "" {
			var sum float64
			for _, line := range strings.Split(psOut, "\n") {
				s := strings.TrimSpace(strings.ReplaceAll(line, ",", "."))
				if v, err := strconv.ParseFloat(s, 64); err == nil && v > 0 {
					sum += v
				}
			}
			totalPct = math.Max(0, math.Min(100, math.Round((sum/float64(logicalCores))*10)/10))
		}
	}

	cores := make([]float64, logicalCores)
	for i := range cores {
		cores[i] = totalPct
	}
	return totalPct, cores
}

func collectDarwinLoadAvg() (float64, float64, float64) {
	raw := runCmdTimeout(2*time.Second, "sysctl", "-n", "vm.loadavg")
	raw = strings.Trim(raw, "{} \t\r\n")
	fields := strings.Fields(raw)
	if len(fields) >= 3 {
		l1, _ := strconv.ParseFloat(strings.ReplaceAll(fields[0], ",", "."), 64)
		l5, _ := strconv.ParseFloat(strings.ReplaceAll(fields[1], ",", "."), 64)
		l15, _ := strconv.ParseFloat(strings.ReplaceAll(fields[2], ",", "."), 64)
		return l1, l5, l15
	}
	return 0, 0, 0
}

func parseDarwinUnitBytes(valStr, unit string) uint64 {
	v, err := strconv.ParseFloat(valStr, 64)
	if err != nil || v <= 0 {
		return 0
	}
	switch strings.ToUpper(unit) {
	case "G":
		return uint64(v * 1024 * 1024 * 1024)
	case "M":
		return uint64(v * 1024 * 1024)
	case "K":
		return uint64(v * 1024)
	}
	return uint64(v)
}

func collectDarwinMemory(base types.MemoryStats) types.MemoryStats {
	out := base

	if out.Total == 0 {
		if memStr := runCmdTimeout(2*time.Second, "sysctl", "-n", "hw.memsize"); memStr != "" {
			if tot, err := strconv.ParseUint(memStr, 10, 64); err == nil && tot > 0 {
				out.Total = tot
			}
		}
	}

	vmOut := runCmdTimeout(2*time.Second, "vm_stat")
	if vmOut != "" && out.Total > 0 {
		pageSize := uint64(4096)
		if m := darwinPageSizeRe.FindStringSubmatch(vmOut); len(m) == 2 {
			if ps, err := strconv.ParseUint(m[1], 10, 64); err == nil && ps > 0 {
				pageSize = ps
			}
		}

		parsePages := func(line string) uint64 {
			idx := strings.Index(line, ":")
			if idx < 0 {
				return 0
			}
			val := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line[idx+1:]), "."))
			n, _ := strconv.ParseUint(val, 10, 64)
			return n
		}

		var active, wired, compressed, fileBacked uint64
		for _, line := range strings.Split(vmOut, "\n") {
			lower := strings.ToLower(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(lower, "pages active:"):
				active = parsePages(line)
			case strings.HasPrefix(lower, "pages wired down:"):
				wired = parsePages(line)
			case strings.HasPrefix(lower, "pages occupied by compressor:"):
				compressed = parsePages(line)
			case strings.HasPrefix(lower, "file-backed pages:"):
				fileBacked = parsePages(line)
			}
		}

		used := (active + wired + compressed) * pageSize
		if used > 0 && used <= out.Total {
			out.Used = used
			out.Free = out.Total - used
			out.UsedPercent = math.Round((float64(used)/float64(out.Total))*1000) / 10
		}
		if fileBacked > 0 {
			out.Cached = fileBacked * pageSize
		}
	}

	swapRaw := runCmdTimeout(2*time.Second, "sysctl", "-n", "vm.swapusage")
	if m := darwinSwapUsedRe.FindStringSubmatch(swapRaw); len(m) == 5 {
		out.SwapTotal = parseDarwinUnitBytes(m[1], m[2])
		out.SwapUsed = parseDarwinUnitBytes(m[3], m[4])
		if out.SwapTotal > 0 {
			out.SwapPercent = math.Round((float64(out.SwapUsed)/float64(out.SwapTotal))*1000) / 10
		}
	}

	commitTotal := out.Total + out.SwapTotal
	commitUsed := out.Used + out.SwapUsed
	if commitTotal > 0 {
		out.CommitTotal = commitTotal
		out.CommitUsed = commitUsed
		out.CommitPercent = math.Round((float64(commitUsed)/float64(commitTotal))*1000) / 10
	}

	return out
}

func collectDarwinDisks(totalTempSize uint64) []types.DiskMount {
	var disks []types.DiskMount
	dfOut := runCmdTimeout(3*time.Second, "df", "-kP")
	if dfOut == "" {
		return disks
	}

	seenRoot := false
	lines := strings.Split(dfOut, "\n")
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		dev := fields[0]
		if !strings.HasPrefix(dev, "/dev/") {
			continue
		}
		totalKB, err1 := strconv.ParseUint(fields[1], 10, 64)
		availKB, err2 := strconv.ParseUint(fields[3], 10, 64)
		if err1 != nil || err2 != nil || totalKB == 0 {
			continue
		}
		mount := strings.Join(fields[5:], " ")

		// Include primary root `/` and external `/Volumes/*` drives (skip internal APFS helper volumes)
		isRoot := mount == "/"
		isExternalVolume := strings.HasPrefix(mount, "/Volumes/") &&
			!strings.HasPrefix(mount, "/Volumes/Recovery") &&
			!strings.HasPrefix(mount, "/Volumes/Preboot") &&
			!strings.HasPrefix(mount, "/Volumes/VM") &&
			!strings.HasPrefix(mount, "/Volumes/Update") &&
			!strings.Contains(mount, "com.apple.TimeMachine")

		if !isRoot && !isExternalVolume {
			continue
		}
		if isRoot {
			if seenRoot {
				continue
			}
			seenRoot = true
		}

		totalBytes := totalKB * 1024
		freeBytes := availKB * 1024
		var usedBytes uint64
		if totalBytes > freeBytes {
			usedBytes = totalBytes - freeBytes
		}
		pct := math.Round((float64(usedBytes)/float64(totalBytes))*1000) / 10

		var tempSz uint64
		if isRoot {
			tempSz = totalTempSize
		}

		disks = append(disks, types.DiskMount{
			MountPoint:    mount,
			Device:        dev,
			FSType:        "apfs",
			TotalBytes:    totalBytes,
			UsedBytes:     usedBytes,
			FreeBytes:     freeBytes,
			UsagePercent:  pct,
			TempSizeBytes: tempSz,
		})
	}
	return disks
}

func (c *Collector) collectDarwinDiskIO(now time.Time) types.DiskIOStats {
	stats := types.DiskIOStats{}
	out := runCmdTimeout(2*time.Second, "iostat", "-Id", "disk0")
	if out == "" {
		return stats
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 0 {
		return stats
	}
	lastLine := strings.TrimSpace(lines[len(lines)-1])
	fields := strings.Fields(lastLine)
	// Format: KB/t  xfrs  MB
	if len(fields) < 3 {
		return stats
	}
	xfrs, err1 := strconv.ParseUint(fields[1], 10, 64)
	mbFloat, err2 := strconv.ParseFloat(strings.ReplaceAll(fields[2], ",", "."), 64)
	if err1 != nil || err2 != nil {
		return stats
	}
	totalBytes := uint64(mbFloat * 1024 * 1024)

	if prev, ok := c.prevDiskIO["disk0"]; ok && !c.prevDiskTime.IsZero() {
		dt := now.Sub(c.prevDiskTime).Seconds()
		if dt > 0 {
			if totalBytes >= prev.ReadBytes {
				bps := uint64(float64(totalBytes-prev.ReadBytes) / dt)
				// iostat aggregates R+W on macOS without root powermetrics; split evenly or attribute to ReadBytesPerSec
				stats.ReadBytesPerSec = bps / 2
				stats.WriteBytesPerSec = bps - stats.ReadBytesPerSec
			}
			if xfrs >= prev.ReadCount {
				stats.IOPS = uint32(float64(xfrs-prev.ReadCount) / dt)
			}
		}
	}

	if c.prevDiskIO == nil {
		c.prevDiskIO = make(map[string]disk.IOCountersStat)
	}
	c.prevDiskIO["disk0"] = disk.IOCountersStat{
		Name:      "disk0",
		ReadBytes: totalBytes,
		ReadCount: xfrs,
	}
	c.prevDiskTime = now
	return stats
}

func collectDarwinProcesses(limit int) []types.ProcessItem {
	out := runCmdTimeout(3*time.Second, "ps", "-axo", "pid=,pcpu=,pmem=,rss=,user=,comm=")
	if out == "" {
		return nil
	}

	numCPU := float64(runtime.NumCPU())
	if numCPU <= 0 {
		numCPU = 1.0
	}

	var allItems []types.ProcessItem
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		pid64, err := strconv.ParseInt(fields[0], 10, 32)
		if err != nil || pid64 <= 0 {
			continue
		}
		cpuRaw, _ := strconv.ParseFloat(strings.ReplaceAll(fields[1], ",", "."), 64)
		memPct, _ := strconv.ParseFloat(strings.ReplaceAll(fields[2], ",", "."), 32)
		rssKB, _ := strconv.ParseUint(fields[3], 10, 64)
		user := fields[4]
		comm := strings.Join(fields[5:], " ")
		name := filepath.Base(comm)
		if name == "" || name == "." || name == "/" {
			name = comm
		}

		cpuNorm := math.Min(100.0, math.Round((cpuRaw/numCPU)*10)/10)

		allItems = append(allItems, types.ProcessItem{
			PID:        int32(pid64),
			Name:       name,
			Username:   user,
			CPUPercent: cpuNorm,
			MemBytes:   rssKB * 1024,
			MemPercent: float32(memPct),
		})
	}

	sort.Slice(allItems, func(i, j int) bool {
		if allItems[i].CPUPercent != allItems[j].CPUPercent {
			return allItems[i].CPUPercent > allItems[j].CPUPercent
		}
		return allItems[i].MemBytes > allItems[j].MemBytes
	})

	if limit > 0 && len(allItems) > limit {
		return allItems[:limit]
	}
	return allItems
}

var (
	cachedDarwinGPU     types.GPUStats
	cachedDarwinGPUDone bool
)

func collectDarwinGPU() types.GPUStats {
	if cachedDarwinGPUDone {
		return cachedDarwinGPU
	}
	out := runCmdTimeout(4*time.Second, "system_profiler", "SPDisplaysDataType")
	if out != "" {
		var model, cores string
		for _, line := range strings.Split(out, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "Chipset Model:") {
				model = strings.TrimSpace(strings.TrimPrefix(trimmed, "Chipset Model:"))
			} else if strings.HasPrefix(trimmed, "Total Number of Cores:") && cores == "" {
				cores = strings.TrimSpace(strings.TrimPrefix(trimmed, "Total Number of Cores:"))
			}
		}
		if model != "" {
			if cores != "" {
				model = fmt.Sprintf("%s (%s-Core GPU)", model, cores)
			}
			cachedDarwinGPU = types.GPUStats{
				Available: true,
				Model:     model,
			}
		}
	}
	cachedDarwinGPUDone = true
	return cachedDarwinGPU
}

func collectDarwinSensors(addSensor func(name, sType string, temp float64)) {
	// Read AppleSmartBattery temperature (centi-Celsius, e.g. 3120 -> 31.2°C) available on all MacBooks without external binaries
	ioregOut := runCmdTimeout(2*time.Second, "ioreg", "-r", "-n", "AppleSmartBattery")
	if m := darwinBattTempRe.FindStringSubmatch(ioregOut); len(m) == 2 {
		if raw, err := strconv.ParseFloat(m[1], 64); err == nil && raw > 1000 && raw < 10000 {
			tempC := raw / 100.0
			// Add slightly offset SoC estimate & chassis sensor so primary temperature gauge shows Mac thermal state
			addSensor("Apple System / SoC Thermal", "cpu", tempC)
		}
	}

	// Optional: if osx-cpu-temp or smctemp is installed via Homebrew
	if path, err := exec.LookPath("smctemp"); err == nil {
		if out := runCmdTimeout(2*time.Second, path, "-c"); out != "" {
			if t, err := strconv.ParseFloat(strings.TrimSpace(out), 64); err == nil && t > 15 && t < 120 {
				addSensor("Apple SMC CPU Die", "cpu", t)
			}
		}
	}
}

func collectDarwinDiskHealth() []types.PhysicalDiskHealth {
	out := runCmdTimeout(3*time.Second, "diskutil", "info", "/")
	if out == "" {
		return nil
	}
	var model, proto, smart, devNode string
	solidState := true
	for _, line := range strings.Split(out, "\n") {
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:idx]))
		v := strings.TrimSpace(line[idx+1:])
		switch k {
		case "device / media name":
			model = v
		case "device node":
			devNode = v
		case "protocol":
			proto = v
		case "smart status":
			smart = v
		case "solid state":
			if strings.EqualFold(v, "no") {
				solidState = false
			}
		}
	}
	if model == "" {
		model = "Apple Internal Storage"
	}
	if devNode == "" {
		devNode = "/dev/disk0"
	}
	mediaType := "SSD"
	if !solidState {
		mediaType = "HDD"
	} else if strings.Contains(strings.ToLower(proto), "fabric") || strings.Contains(strings.ToLower(proto), "nvme") || strings.Contains(strings.ToLower(proto), "pci") {
		mediaType = "NVMe"
	}

	health := "Healthy"
	predictedFail := false
	if strings.Contains(strings.ToLower(smart), "fail") {
		health = "Critical"
		predictedFail = true
	}

	return []types.PhysicalDiskHealth{
		{
			Device:           devNode,
			Model:            model,
			MediaType:        mediaType,
			HealthStatus:     health,
			LifeRemainingPct: 100.0,
			PredictedFailure: predictedFail,
		},
	}
}

func collectDarwinNetworkSockets(nodeKey string) ([]types.ListeningPortItem, []types.NetworkFlowItem) {
	var listening []types.ListeningPortItem
	var flows []types.NetworkFlowItem

	out := runCmdTimeout(3*time.Second, "lsof", "-nP", "-iTCP")
	if out == "" {
		return listening, flows
	}

	now := time.Now().UTC()
	seenListen := make(map[string]bool)

	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		procName := fields[0]
		pid64, _ := strconv.ParseInt(fields[1], 10, 32)
		user := fields[2]

		state := ""
		addrPart := fields[len(fields)-1]
		if strings.HasPrefix(addrPart, "(") && strings.HasSuffix(addrPart, ")") {
			state = strings.Trim(addrPart, "()")
			addrPart = fields[len(fields)-2]
		}

		if state == "LISTEN" {
			host, portStr, ok := splitHostPortLoose(addrPart)
			if !ok {
				continue
			}
			portNum, _ := strconv.ParseUint(portStr, 10, 32)
			if portNum == 0 {
				continue
			}
			if host == "*" || host == "" {
				host = "0.0.0.0"
			}
			key := fmt.Sprintf("tcp:%s:%d:%s", host, portNum, procName)
			if seenListen[key] {
				continue
			}
			seenListen[key] = true
			isPublic := host == "0.0.0.0" || host == "::" || !isInternalOrPrivateIPString(host)
			listening = append(listening, types.ListeningPortItem{
				Port:        uint32(portNum),
				Proto:       "tcp",
				ProcessName: procName,
				PID:         int32(pid64),
				BindIP:      host,
				IsPublic:    isPublic,
			})
		} else if strings.Contains(addrPart, "->") && len(flows) < 60 {
			parts := strings.SplitN(addrPart, "->", 2)
			srcHost, srcPortStr, ok1 := splitHostPortLoose(parts[0])
			dstHost, dstPortStr, ok2 := splitHostPortLoose(parts[1])
			if !ok1 || !ok2 {
				continue
			}
			if (srcHost == "127.0.0.1" && dstHost == "127.0.0.1") || (srcHost == "::1" && dstHost == "::1") {
				continue
			}
			srcPort, _ := strconv.ParseUint(srcPortStr, 10, 16)
			dstPort, _ := strconv.ParseUint(dstPortStr, 10, 16)
			if state == "" {
				state = "ESTABLISHED"
			}
			flows = append(flows, types.NetworkFlowItem{
				Timestamp:   now,
				NodeID:      nodeKey,
				PID:         uint32(pid64),
				ProcessName: procName,
				User:        user,
				SrcIP:       srcHost,
				SrcPort:     uint16(srcPort),
				DestIP:      dstHost,
				DestPort:    uint16(dstPort),
				Protocol:    "TCP",
				State:       state,
			})
		}
	}

	return listening, flows
}

func splitHostPortLoose(s string) (string, string, bool) {
	idx := strings.LastIndex(s, ":")
	if idx <= 0 || idx >= len(s)-1 {
		return "", "", false
	}
	host := strings.Trim(s[:idx], "[]")
	port := s[idx+1:]
	return host, port, true
}
