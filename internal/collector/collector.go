package collector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"monitor-agent/internal/rpc"
	"monitor-agent/pkg/types"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/shirou/gopsutil/v3/load"
	"github.com/shirou/gopsutil/v3/mem"
	netutil "github.com/shirou/gopsutil/v3/net"
	"github.com/shirou/gopsutil/v3/process"
)

type Collector struct {
	nodeKey              string
	customName           string
	groupName            string
	environment          string
	enrollmentTok        string
	tags                 []string
	prevNetIO            map[string]netutil.IOCountersStat
	prevDiskIO           map[string]disk.IOCountersStat
	prevNetTime          time.Time
	prevDiskTime         time.Time
	cachedPublicIP       string
	lastPublicIPCheck    time.Time
	cachedCPUModel       string
	cachedCPUCores       int
	cachedCPUThreads     int
	cachedSensors        []types.ThermalSensor
	lastSensorCheck      time.Time
	sensorRunning        bool
	sensorMu             sync.Mutex
	cachedTempSizeTotal  uint64
	cachedMountTempSizes map[string]uint64
	lastTempCheck        time.Time
	tempCheckRunning     bool
	tempMu               sync.Mutex
	logOffsets           map[string]int64
	logOffsetsMu         sync.Mutex
	prevProcCPUTimes     map[int32]float64
	prevProcTime         time.Time
	cachedDiskHealth     []types.PhysicalDiskHealth
	lastDiskHealthCheck  time.Time
	diskHealthRunning    bool
	diskHealthMu         sync.Mutex
	cachedPendingUpdates []string
	lastPatchCheck       time.Time
	patchCheckRunning    bool
	patchMu              sync.Mutex
	prevListeningPorts   map[string]bool
	portsMu              sync.Mutex
	cachedFlows          []types.NetworkFlowItem
	lastFlowCheck        time.Time
	flowRunning          bool
	flowMu               sync.Mutex
	procInfoCache        map[int32]procCacheItem
	fimHashes            map[string]string
	fimMu                sync.Mutex
	lastWinAuthCheck     time.Time
	cachedWinLogins      []types.AuthLoginItem
	cachedWinEvents      []types.SecurityEvent
	cachedWinFailedAuth  int
	winAuthMu            sync.Mutex
	edrMu                sync.Mutex
	lineageCache         map[int32]lineageCacheItem
	lastPersistCheck     time.Time
	cachedPersist        []types.PersistenceEntry
	prevPersistMap       map[string]types.PersistenceEntry
	mu                   sync.Mutex
}

type procCacheItem struct {
	name      string
	cmdline   string
	user      string
	cachedAt  time.Time
}

func NewCollector(nodeKey, customName, groupName, environment, enrollmentTok string, tags []string) *Collector {
	if nodeKey == "" {
		hInfo, err := host.Info()
		if err == nil && hInfo.HostID != "" {
			nodeKey = hInfo.HostID
		} else {
			nodeKey = getMacOrHostname()
		}
	}
	coll := &Collector{
		nodeKey:              nodeKey,
		customName:           customName,
		groupName:            groupName,
		environment:          environment,
		enrollmentTok:        enrollmentTok,
		tags:                 tags,
		prevNetIO:            make(map[string]netutil.IOCountersStat),
		prevDiskIO:           make(map[string]disk.IOCountersStat),
		cachedMountTempSizes: make(map[string]uint64),
		logOffsets:           make(map[string]int64),
		prevProcCPUTimes:     make(map[int32]float64),
		prevProcTime:         time.Now(),
		prevListeningPorts:   make(map[string]bool),
		procInfoCache:        make(map[int32]procCacheItem),
		fimHashes:            make(map[string]string),
		tempCheckRunning:     true,
	}
	go coll.runTempSizeCheck()
	go coll.runDiskHealthCheck()
	go coll.runPatchCheck()
	return coll
}

func (c *Collector) TriggerTempCheck() {
	c.tempMu.Lock()
	if !c.tempCheckRunning {
		c.tempCheckRunning = true
		go c.runTempSizeCheck()
	}
	c.tempMu.Unlock()
}

func (c *Collector) GetNodeKey() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nodeKey
}

func getMacOrHostname() string {
	interfaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range interfaces {
			if len(iface.HardwareAddr) > 0 && (iface.Flags&net.FlagLoopback == 0) {
				return iface.HardwareAddr.String()
			}
		}
	}
	hn, _ := os.Hostname()
	if hn != "" {
		return hn
	}
	return fmt.Sprintf("node-%d", time.Now().UnixNano())
}

func (c *Collector) getPublicIP() string {
	if time.Since(c.lastPublicIPCheck) < 3*time.Minute && c.cachedPublicIP != "" {
		return c.cachedPublicIP
	}

	c.lastPublicIPCheck = time.Now()
	endpoints := []string{
		"https://api.ipify.org",
		"https://icanhazip.com",
		"https://ifconfig.me/ip",
		"https://checkip.amazonaws.com",
	}

	go func() {
		client := http.Client{Timeout: 2 * time.Second}
		for _, ep := range endpoints {
			resp, err := client.Get(ep)
			if err == nil {
				b, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err == nil {
					clean := strings.TrimSpace(string(b))
					if ip := net.ParseIP(clean); ip != nil && ip.To4() != nil {
						c.mu.Lock()
						c.cachedPublicIP = clean
						c.mu.Unlock()
						return
					}
				}
			}
		}
	}()

	return c.cachedPublicIP
}

const AgentVersion = "1.9.37"

func (c *Collector) getCPUInfo() (string, int, int) {
	if c.cachedCPUModel != "" && c.cachedCPUCores > 0 {
		return c.cachedCPUModel, c.cachedCPUCores, c.cachedCPUThreads
	}

	if runtime.GOOS == "darwin" {
		m, pCores, lCores := collectDarwinCPUInfo()
		if m == "" {
			m = fmt.Sprintf("Apple %s (%d Cores)", runtime.GOARCH, lCores)
		}
		c.cachedCPUModel = m
		c.cachedCPUCores = pCores
		c.cachedCPUThreads = lCores
		return m, pCores, lCores
	}

	logicalCores := runtime.NumCPU()
	var modelName string
	var physicalCores int

	// 1. Try cpu.Counts(false) to get actual physical core count (works reliably on both Windows & Linux)
	if counts, err := cpu.Counts(false); err == nil && counts > 0 {
		physicalCores = counts
	}

	// 2. Query cpu.Info() for ModelName and fallback physical cores (on non-Windows platforms)
	cpuInfoList, err := cpu.Info()
	if err == nil && len(cpuInfoList) > 0 {
		modelName = strings.TrimSpace(cpuInfoList[0].ModelName)
		// Note: On Windows, cpuInfoList[0].Cores contains NumberOfLogicalProcessors (threads),
		// so only use cpuInfoList[0].Cores on Linux / non-Windows when physicalCores is still 0.
		if runtime.GOOS != "windows" && physicalCores <= 0 && cpuInfoList[0].Cores > 0 {
			physicalCores = int(cpuInfoList[0].Cores)
		}
	}

	// 3. Linux-specific procfs parsing fallback
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
			lines := strings.Split(string(data), "\n")
			for _, l := range lines {
				if strings.HasPrefix(l, "model name") && modelName == "" {
					parts := strings.Split(l, ":")
					if len(parts) > 1 {
						modelName = strings.TrimSpace(parts[1])
					}
				}
				if strings.HasPrefix(l, "cpu cores") && physicalCores <= 0 {
					parts := strings.Split(l, ":")
					if len(parts) > 1 {
						if cores, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil {
							physicalCores = cores
						}
					}
				}
			}
		}
	}

	// 4. Windows-specific fallback if physicalCores is still 0
	if runtime.GOOS == "windows" && physicalCores <= 0 {
		cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", "(Get-CimInstance Win32_Processor | Measure-Object -Property NumberOfCores -Sum).Sum")
		if out, err := cmd.Output(); err == nil {
			if cores, err := strconv.Atoi(strings.TrimSpace(string(out))); err == nil && cores > 0 {
				physicalCores = cores
			}
		}
	}

	if physicalCores <= 0 {
		physicalCores = logicalCores
	}
	if logicalCores <= 0 {
		logicalCores = physicalCores
	}
	if physicalCores > logicalCores {
		physicalCores = logicalCores
	}
	if modelName == "" {
		modelName = fmt.Sprintf("%s (%d Cores)", runtime.GOARCH, logicalCores)
	}

	c.cachedCPUModel = modelName
	c.cachedCPUCores = physicalCores
	c.cachedCPUThreads = logicalCores

	return modelName, physicalCores, logicalCores
}

func (c *Collector) Collect() (*types.TelemetryPayload, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()

	// 1. Host & System Info
	hInfo, _ := host.Info()
	hostname, _ := os.Hostname()

	var uptimeSec uint64
	var bootTimeSec uint64
	var kernelVer string
	var osVersionStr string
	if hInfo != nil {
		uptimeSec = hInfo.Uptime
		bootTimeSec = hInfo.BootTime
		kernelVer = hInfo.KernelVersion
		osVersionStr = strings.TrimSpace(fmt.Sprintf("%s %s", hInfo.Platform, hInfo.PlatformVersion))
	}
	if runtime.GOOS == "darwin" {
		dOSVer, dKern, dBoot, dUp := collectDarwinOSInfo()
		if dOSVer != "" {
			osVersionStr = dOSVer
		}
		if kernelVer == "" && dKern != "" {
			kernelVer = dKern
		}
		if bootTimeSec == 0 && dBoot > 0 {
			bootTimeSec = dBoot
		}
		if uptimeSec == 0 && dUp > 0 {
			uptimeSec = dUp
		}
	}
	if osVersionStr == "" {
		osVersionStr = runtime.GOOS
	}

	// CPU Info
	cpuModel, cpuCores, cpuThreads := c.getCPUInfo()

	// Comprehensive Network & Interface Discovery
	netDetails, primaryLANIP, tailscaleIP, vpnIP, primaryMAC := c.collectDetailedInterfaces(now)

	publicIP := c.getPublicIP()

	nodeName := c.customName
	if nodeName == "" {
		nodeName = hostname
	}

	effectiveNodeIP := primaryLANIP
	if (effectiveNodeIP == "" || effectiveNodeIP == "127.0.0.1" || strings.HasPrefix(effectiveNodeIP, "127.")) && publicIP != "" && publicIP != "127.0.0.1" && !strings.HasPrefix(publicIP, "127.") {
		effectiveNodeIP = publicIP
	}

	nodeInfo := types.NodeInfo{
		NodeKey:       c.nodeKey,
		Hostname:      hostname,
		Name:          nodeName,
		GroupName:     c.groupName,
		Environment:   c.environment,
		OSType:        runtime.GOOS,
		OSVersion:     osVersionStr,
		IPAddress:     effectiveNodeIP,
		MACAddress:    primaryMAC,
		AgentVersion:  AgentVersion,
		EnrollmentTok: c.enrollmentTok,
		Tags:          c.tags,
		IsQuarantined: rpc.IsNodeQuarantined(),
	}

	pendingUpdates, lastPatchCheck := c.getPendingUpdates()
	sysInfo := types.SystemInfo{
		UptimeSeconds:       uptimeSec,
		BootTime:            bootTimeSec,
		CPUModel:            cpuModel,
		CPUCores:            cpuCores,
		CPUThreads:          cpuThreads,
		KernelVersion:       kernelVer,
		Arch:                runtime.GOARCH,
		PublicIP:            publicIP,
		LANIP:               primaryLANIP,
		TailscaleIP:         tailscaleIP,
		VPNIP:               vpnIP,
		PendingUpdatesCount: len(pendingUpdates),
		PendingUpdates:      pendingUpdates,
		LastPatchCheck:      lastPatchCheck,
	}

	// 2. CPU Stats
	cpuPercentages, _ := cpu.Percent(time.Duration(500)*time.Millisecond, true)
	var totalCPU float64
	if len(cpuPercentages) > 0 {
		var sum float64
		for _, p := range cpuPercentages {
			sum += p
		}
		totalCPU = sum / float64(len(cpuPercentages))
	} else if runtime.GOOS == "darwin" {
		totalCPU, cpuPercentages = collectDarwinCPUPercent(cpuThreads)
	}

	var load1, load5, load15 float64
	if runtime.GOOS != "windows" {
		lInfo, err := load.Avg()
		if err == nil && lInfo != nil {
			load1 = lInfo.Load1
			load5 = lInfo.Load5
			load15 = lInfo.Load15
		} else if runtime.GOOS == "darwin" {
			load1, load5, load15 = collectDarwinLoadAvg()
		}
	}

	// 6. GPU Stats (Auto-detection) - compute early so sensors include GPU
	gpuStats := collectGPUStats()

	// Hardware Thermal Sensors Discovery
	sensors := c.collectAllThermalSensors(gpuStats)
	cpuTemp := calculatePrimaryCPUTemperature(sensors)

	cpuStats := types.CPUStats{
		UsagePercent: totalCPU,
		Cores:        cpuPercentages,
		Load1:        load1,
		Load5:        load5,
		Load15:       load15,
		Temperature:  cpuTemp,
		ModelName:    cpuModel,
	}

	// 3. Memory
	vMem, _ := mem.VirtualMemory()
	sMem, _ := mem.SwapMemory()
	memStats := types.MemoryStats{}
	if vMem != nil {
		memStats.Total = vMem.Total
		memStats.Used = vMem.Used
		memStats.Free = vMem.Free
		memStats.Cached = vMem.Cached
		memStats.UsedPercent = vMem.UsedPercent
	}
	if sMem != nil {
		memStats.SwapTotal = sMem.Total
		memStats.SwapUsed = sMem.Used
		memStats.SwapPercent = sMem.UsedPercent
	}
	// Virtual Memory / Commit Charge Calculation
	commitTotal := memStats.Total + memStats.SwapTotal
	commitUsed := memStats.Used + memStats.SwapUsed
	var commitPercent float64
	if commitTotal > 0 {
		commitPercent = math.Round((float64(commitUsed)/float64(commitTotal))*1000) / 10
	}
	memStats.CommitTotal = commitTotal
	memStats.CommitUsed = commitUsed
	memStats.CommitPercent = commitPercent
	if runtime.GOOS == "darwin" {
		memStats = collectDarwinMemory(memStats)
	}

	// 4. Disks & Mounts
	mountTempSizes, totalTempSize := c.getTempSizes()

	disks := []types.DiskMount{}
	if runtime.GOOS == "darwin" {
		disks = collectDarwinDisks(totalTempSize)
	}
	partitions, _ := disk.Partitions(false)
	if len(disks) > 0 && runtime.GOOS == "darwin" {
		partitions = nil
	}
	for _, p := range partitions {
		// Ignore virtual/snap mounts on linux and optical/ISO virtual drives (CDFS/UDF/ISO9660) on Windows/Linux
		fsLower := strings.ToLower(strings.TrimSpace(p.Fstype))
		if strings.HasPrefix(p.Mountpoint, "/var/lib/docker") ||
			strings.HasPrefix(p.Mountpoint, "/snap") ||
			strings.HasPrefix(p.Device, "/dev/loop") ||
			fsLower == "cdfs" ||
			fsLower == "iso9660" ||
			fsLower == "udf" ||
			fsLower == "squashfs" {
			continue
		}
		u, err := disk.Usage(p.Mountpoint)
		if err == nil && u.Total > 0 {
			var tempSize uint64
			mpClean := strings.TrimSuffix(p.Mountpoint, "\\")
			mpCleanSlash := strings.TrimSuffix(p.Mountpoint, "/")
			if sz, ok := mountTempSizes[p.Mountpoint]; ok {
				tempSize = sz
			} else if sz, ok := mountTempSizes[mpClean]; ok {
				tempSize = sz
			} else if sz, ok := mountTempSizes[mpCleanSlash]; ok {
				tempSize = sz
			} else if sz, ok := mountTempSizes[strings.ToUpper(p.Mountpoint)]; ok {
				tempSize = sz
			} else if sz, ok := mountTempSizes[strings.ToUpper(mpClean)]; ok {
				tempSize = sz
			} else if sz, ok := mountTempSizes[strings.ToLower(p.Mountpoint)]; ok {
				tempSize = sz
			} else if sz, ok := mountTempSizes[strings.ToLower(mpClean)]; ok {
				tempSize = sz
			}

			// If tempSize is still 0 and this is the root / system partition or only 1 partition exists
			if tempSize == 0 && totalTempSize > 0 {
				if len(partitions) == 1 || strings.EqualFold(mpClean, "C:") || p.Mountpoint == "/" {
					tempSize = totalTempSize
				}
			}

			disks = append(disks, types.DiskMount{
				MountPoint:    p.Mountpoint,
				Device:        p.Device,
				FSType:        p.Fstype,
				TotalBytes:    u.Total,
				UsedBytes:     u.Used,
				FreeBytes:     u.Free,
				UsagePercent:  math.Round(u.UsedPercent*10) / 10,
				TempSizeBytes: tempSize,
			})
		}
	}

	// Disk IO & Latency
	diskIOStats := types.DiskIOStats{}
	if runtime.GOOS == "darwin" {
		diskIOStats = c.collectDarwinDiskIO(now)
	} else {
		currentDiskIO, err := disk.IOCounters()
		if err == nil && len(c.prevDiskIO) > 0 && !c.prevDiskTime.IsZero() {
			dt := now.Sub(c.prevDiskTime).Seconds()
			if dt > 0 {
				var rBytes, wBytes uint64
				var rCount, wCount uint64
				var rTime, wTime uint64
				for k, curr := range currentDiskIO {
					if prev, ok := c.prevDiskIO[k]; ok {
						if curr.ReadBytes >= prev.ReadBytes {
							rBytes += curr.ReadBytes - prev.ReadBytes
						}
						if curr.WriteBytes >= prev.WriteBytes {
							wBytes += curr.WriteBytes - prev.WriteBytes
						}
						if curr.ReadCount >= prev.ReadCount {
							rCount += curr.ReadCount - prev.ReadCount
						}
						if curr.WriteCount >= prev.WriteCount {
							wCount += curr.WriteCount - prev.WriteCount
						}
						if curr.ReadTime >= prev.ReadTime {
							rTime += curr.ReadTime - prev.ReadTime
						}
						if curr.WriteTime >= prev.WriteTime {
							wTime += curr.WriteTime - prev.WriteTime
						}
					}
				}
				diskIOStats.ReadBytesPerSec = uint64(float64(rBytes) / dt)
				diskIOStats.WriteBytesPerSec = uint64(float64(wBytes) / dt)
				diskIOStats.IOPS = uint32(float64(rCount+wCount) / dt)

				totalOps := rCount + wCount
				if totalOps > 0 {
					diskIOStats.ResponseTimeMs = math.Round((float64(rTime+wTime)/float64(totalOps))*10) / 10
				}
				diskIOStats.QueueLength = math.Round((float64(rTime+wTime)/(dt*1000.0))*100) / 100
			}
		}
		c.prevDiskIO = currentDiskIO
		c.prevDiskTime = now
	}

	// 5. Total Network Rates
	var totalRxBps, totalTxBps uint64
	netInterfaces := make([]types.NetInterfaceStats, 0, len(netDetails))
	for _, iface := range netDetails {
		if iface.Type != "loopback" && iface.Type != "docker" {
			totalRxBps += iface.RxBps
			totalTxBps += iface.TxBps
		}
		netInterfaces = append(netInterfaces, types.NetInterfaceStats{
			Name:      iface.Name,
			RxBytes:   iface.RxBytes,
			TxBytes:   iface.TxBytes,
			RxBps:     iface.RxBps,
			TxBps:     iface.TxBps,
			RxPackets: iface.RxPackets,
			TxPackets: iface.TxPackets,
			RxErrors:  iface.RxErrors,
			TxErrors:  iface.TxErrors,
		})
	}

	// 7. Top Processes
	topProcesses := c.collectTopProcesses(40)

	// 9. Process-Level Network Flows (Safing Socket Binding) & EDR Persistence Watch
	networkFlows := c.collectProcessNetworkFlows()
	secTelemetry := c.collectSecurityTelemetry()
	secTelemetry.NetworkFlows = networkFlows
	persistEntries, persistEvents := c.collectPersistenceWatch()
	secTelemetry.PersistenceEntries = persistEntries
	if len(persistEvents) > 0 {
		secTelemetry.Events = append(secTelemetry.Events, persistEvents...)
	}

	lagIndicators := c.detectLagIndicators(cpuStats.UsagePercent, cpuStats.Temperature, memStats, diskIOStats, topProcesses)

	payload := &types.TelemetryPayload{
		Timestamp:          now,
		Node:               nodeInfo,
		System:             sysInfo,
		CPU:                cpuStats,
		Memory:             memStats,
		Disks:              disks,
		DiskHealth:         c.getPhysicalDiskHealth(),
		DiskIO:             diskIOStats,
		Network:            netInterfaces,
		Interfaces:         netDetails,
		TotalNetRxBps:      totalRxBps,
		TotalNetTxBps:      totalTxBps,
		GPU:                gpuStats,
		Sensors:            sensors,
		LagIndicators:      lagIndicators,
		TotalTempSizeBytes: totalTempSize,
		Security:           secTelemetry,
		TopProcesses:       topProcesses,
		NetworkFlows:       networkFlows,
	}

	return payload, nil
}

func (c *Collector) collectDetailedInterfaces(now time.Time) ([]types.NetInterfaceDetail, string, string, string, string) {
	var details []types.NetInterfaceDetail
	var primaryLANIP string
	var tailscaleIP string
	var vpnIP string
	var primaryMAC string

	dt := now.Sub(c.prevNetTime).Seconds()
	currentIO, _ := netutil.IOCounters(true)
	ioMap := make(map[string]netutil.IOCountersStat)
	for _, ioStat := range currentIO {
		ioMap[ioStat.Name] = ioStat
	}

	tsCliIP := getTailscaleIP()
	if tsCliIP != "" {
		tailscaleIP = tsCliIP
	}

	type lanCandidate struct {
		ip    string
		mac   string
		score int
	}
	var lanCandidates []lanCandidate

	interfaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range interfaces {
			isUp := iface.Flags&net.FlagUp != 0
			isLoopback := iface.Flags&net.FlagLoopback != 0

			var ipList []string
			addrs, _ := iface.Addrs()
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip != nil {
					ipList = append(ipList, ip.String())
				}
			}

			// Determine interface type
			ifaceLower := strings.ToLower(iface.Name)
			ifaceType := "lan"
			if isLoopback || ifaceLower == "lo" || strings.Contains(ifaceLower, "loopback") {
				ifaceType = "loopback"
			} else if strings.Contains(ifaceLower, "tailscale") || strings.Contains(ifaceLower, "ts0") || strings.Contains(ifaceLower, "ts-") {
				ifaceType = "tailscale"
			} else if strings.Contains(ifaceLower, "wg") || strings.Contains(ifaceLower, "wireguard") || strings.Contains(ifaceLower, "tun") || strings.Contains(ifaceLower, "tap") || strings.Contains(ifaceLower, "openvpn") || strings.Contains(ifaceLower, "nord") || strings.Contains(ifaceLower, "proton") {
				ifaceType = "vpn"
			} else if strings.Contains(ifaceLower, "wlan") || strings.Contains(ifaceLower, "wi-fi") || strings.Contains(ifaceLower, "wireless") || strings.Contains(ifaceLower, "wifi") {
				ifaceType = "wifi"
			} else if strings.Contains(ifaceLower, "docker") || strings.Contains(ifaceLower, "br-") || strings.Contains(ifaceLower, "veth") || strings.Contains(ifaceLower, "cni") || strings.Contains(ifaceLower, "flannel") {
				ifaceType = "docker"
			} else if strings.Contains(ifaceLower, "hyper-v") || strings.Contains(ifaceLower, "vmware") || strings.Contains(ifaceLower, "virtualbox") || strings.HasPrefix(ifaceLower, "awdl") || strings.HasPrefix(ifaceLower, "llw") || strings.HasPrefix(ifaceLower, "anpi") || strings.HasPrefix(ifaceLower, "gif") || strings.HasPrefix(ifaceLower, "stf") {
				ifaceType = "virtual"
			}

			// Compute throughput
			var rxBps, txBps uint64
			var rxBytes, txBytes, rxPackets, txPackets uint64
			var rxErrors, txErrors uint32
			if ioStat, ok := ioMap[iface.Name]; ok {
				rxBytes = ioStat.BytesRecv
				txBytes = ioStat.BytesSent
				rxPackets = ioStat.PacketsRecv
				txPackets = ioStat.PacketsSent
				rxErrors = uint32(ioStat.Errin)
				txErrors = uint32(ioStat.Errout)

				if prev, ok := c.prevNetIO[iface.Name]; ok && dt > 0 {
					if ioStat.BytesRecv >= prev.BytesRecv {
						rxBps = uint64(float64(ioStat.BytesRecv-prev.BytesRecv) * 8 / dt)
					}
					if ioStat.BytesSent >= prev.BytesSent {
						txBps = uint64(float64(ioStat.BytesSent-prev.BytesSent) * 8 / dt)
					}
				}
			}

			// Check IPs
			for _, ipStr := range ipList {
				ip := net.ParseIP(ipStr)
				if ip == nil || ip.To4() == nil || ip.IsLoopback() {
					continue
				}

				// Check Tailscale CGNAT 100.64.0.0/10
				isTailscaleCGNAT := ip[12] == 100 && (ip[13] >= 64 && ip[13] <= 127)

				if ifaceType == "tailscale" || isTailscaleCGNAT {
					ifaceType = "tailscale"
					if tailscaleIP == "" {
						tailscaleIP = ipStr
					}
					continue // STRICTLY DO NOT CONSIDER FOR LAN IP
				}

				if ifaceType == "vpn" {
					if vpnIP == "" {
						vpnIP = ipStr
					}
					continue // STRICTLY DO NOT CONSIDER FOR LAN IP
				}

				if ifaceType == "docker" || ifaceType == "loopback" {
					continue // STRICTLY DO NOT CONSIDER FOR LAN IP
				}

				// Skip APIPA 169.254.x.x
				if ip.IsLinkLocalUnicast() || strings.HasPrefix(ipStr, "169.254.") {
					continue
				}

				// Legitimate candidate for physical LAN IP or Public Interface IP
				isPrivate := isRFC1918(ip)
				score := 10
				if isPrivate {
					score += 20 // preference for RFC1918 internal LAN if both exist
				}
				if ifaceType == "lan" {
					score += 50 // Ethernet preference
				} else if ifaceType == "wifi" {
					score += 30 // Wi-Fi
				}
				if isUp {
					score += 20
				}
				if len(iface.HardwareAddr) > 0 {
					score += 10
				}
				if rxBytes+txBytes > 0 {
					score += 15
				}
				if rxBps+txBps > 0 {
					score += 15
				}

				lanCandidates = append(lanCandidates, lanCandidate{
					ip:    ipStr,
					mac:   iface.HardwareAddr.String(),
					score: score,
				})
			}

			// Attach Tailscale IP if this is tailscale adapter and ipList was empty
			if ifaceType == "tailscale" && len(ipList) == 0 && tailscaleIP != "" {
				ipList = append(ipList, tailscaleIP)
			}

			details = append(details, types.NetInterfaceDetail{
				Name:        iface.Name,
				IPAddresses: ipList,
				MACAddress:  iface.HardwareAddr.String(),
				Type:        ifaceType,
				IsUp:        isUp,
				RxBytes:     rxBytes,
				TxBytes:     txBytes,
				RxBps:       rxBps,
				TxBps:       txBps,
				RxPackets:   rxPackets,
				TxPackets:   txPackets,
				RxErrors:    rxErrors,
				TxErrors:    txErrors,
			})
		}
	}

	// Select best candidate for primary LAN IP
	if len(lanCandidates) > 0 {
		sort.Slice(lanCandidates, func(i, j int) bool {
			return lanCandidates[i].score > lanCandidates[j].score
		})
		primaryLANIP = lanCandidates[0].ip
		primaryMAC = lanCandidates[0].mac
	}

	if primaryLANIP == "" || primaryLANIP == "127.0.0.1" {
		c.mu.Lock()
		cachedPub := c.cachedPublicIP
		c.mu.Unlock()
		if cachedPub != "" && cachedPub != "127.0.0.1" && !strings.HasPrefix(cachedPub, "127.") {
			primaryLANIP = cachedPub
		} else {
			primaryLANIP = "127.0.0.1"
		}
	}

	c.prevNetIO = ioMap
	c.prevNetTime = now

	return details, primaryLANIP, tailscaleIP, vpnIP, primaryMAC
}


func getTailscaleIP() string {
	cmd := exec.Command("tailscale", "ip", "-4")
	out, err := cmd.Output()
	if err == nil {
		ip := strings.TrimSpace(string(out))
		if net.ParseIP(ip) != nil {
			return ip
		}
	}
	if runtime.GOOS == "windows" {
		tsPath := `C:\Program Files\Tailscale\tailscale.exe`
		if _, err := os.Stat(tsPath); err == nil {
			cmd2 := exec.Command(tsPath, "ip", "-4")
			out2, err2 := cmd2.Output()
			if err2 == nil {
				ip := strings.TrimSpace(string(out2))
				if net.ParseIP(ip) != nil {
					return ip
				}
			}
		}
	}
	return ""
}

func isRFC1918(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// 10.0.0.0/8
	if ip4[0] == 10 {
		return true
	}
	// 172.16.0.0/12
	if ip4[0] == 172 && (ip4[1] >= 16 && ip4[1] <= 31) {
		return true
	}
	// 192.168.0.0/16
	if ip4[0] == 192 && ip4[1] == 168 {
		return true
	}
	return false
}

func collectGPUStats() types.GPUStats {
	cmd := exec.Command("nvidia-smi", "--query-gpu=name,utilization.gpu,memory.total,memory.used,temperature.gpu,fan.speed", "--format=csv,noheader,nounits")
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	if err == nil {
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) > 0 && lines[0] != "" {
			parts := strings.Split(lines[0], ",")
			if len(parts) >= 5 {
				name := strings.TrimSpace(parts[0])
				util, _ := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
				memTotalMB, _ := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
				memUsedMB, _ := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64)
				temp, _ := strconv.ParseFloat(strings.TrimSpace(parts[4]), 64)
				var fan float64
				if len(parts) >= 6 {
					fan, _ = strconv.ParseFloat(strings.TrimSpace(parts[5]), 64)
				}
				return types.GPUStats{
					Available:      true,
					Model:          name,
					Utilization:    util,
					VRAMTotalBytes: memTotalMB * 1024 * 1024,
					VRAMUsedBytes:  memUsedMB * 1024 * 1024,
					Temperature:    temp,
					FanSpeed:       fan,
				}
			}
		}
	}

	if runtime.GOOS == "darwin" {
		return collectDarwinGPU()
	}

	return types.GPUStats{
		Available: false,
	}
}

func (c *Collector) collectTopProcesses(limit int) []types.ProcessItem {
	if runtime.GOOS == "darwin" {
		return collectDarwinProcesses(limit)
	}
	pids, err := process.Pids()
	if err != nil {
		return nil
	}

	now := time.Now()
	dt := now.Sub(c.prevProcTime).Seconds()
	if dt <= 0 {
		dt = 1.0
	}

	newProcCPUTimes := make(map[int32]float64, len(pids))
	numCPU := float64(runtime.NumCPU())
	if numCPU <= 0 {
		numCPU = 1.0
	}

	allItems := make([]types.ProcessItem, 0, len(pids))
	for _, pid := range pids {
		p, err := process.NewProcess(pid)
		if err != nil {
			continue
		}
		name, _ := p.Name()
		if name == "" {
			continue
		}
		username, _ := p.Username()
		memInfo, _ := p.MemoryInfo()
		memPct, _ := p.MemoryPercent()

		var memBytes uint64
		if memInfo != nil {
			memBytes = memInfo.RSS
		}

		var cpuPct float64
		t, err := p.Times()
		if err == nil && t != nil {
			totalTime := t.User + t.System
			newProcCPUTimes[pid] = totalTime
			if prevTotal, ok := c.prevProcCPUTimes[pid]; ok && totalTime >= prevTotal {
				// Process CPU load across CPU cores
				cpuPct = ((totalTime - prevTotal) / dt) * 100.0 / numCPU
				if cpuPct < 0 {
					cpuPct = 0
				}
				if cpuPct > 100.0 {
					cpuPct = 100.0
				}
			}
		}

		allItems = append(allItems, types.ProcessItem{
			PID:        pid,
			Name:       name,
			Username:   username,
			CPUPercent: math.Round(cpuPct*10) / 10,
			MemBytes:   memBytes,
			MemPercent: memPct,
		})
	}

	c.prevProcCPUTimes = newProcCPUTimes
	c.prevProcTime = now

	// 1. Sort by CPU load descending
	cpuSorted := make([]types.ProcessItem, len(allItems))
	copy(cpuSorted, allItems)
	sort.Slice(cpuSorted, func(i, j int) bool {
		if cpuSorted[i].CPUPercent != cpuSorted[j].CPUPercent {
			return cpuSorted[i].CPUPercent > cpuSorted[j].CPUPercent
		}
		return cpuSorted[i].MemBytes > cpuSorted[j].MemBytes
	})

	// 2. Sort by Memory usage descending
	memSorted := make([]types.ProcessItem, len(allItems))
	copy(memSorted, allItems)
	sort.Slice(memSorted, func(i, j int) bool {
		if memSorted[i].MemBytes != memSorted[j].MemBytes {
			return memSorted[i].MemBytes > memSorted[j].MemBytes
		}
		return memSorted[i].CPUPercent > memSorted[j].CPUPercent
	})

	// Merge top CPU consumers + top Memory consumers without duplicates
	seen := make(map[int32]bool)
	var finalItems []types.ProcessItem

	// Take top CPU hogs (up to 25)
	for i := 0; i < len(cpuSorted) && i < 25; i++ {
		item := cpuSorted[i]
		if !seen[item.PID] {
			seen[item.PID] = true
			finalItems = append(finalItems, item)
		}
	}

	// Take top Memory hogs (up to 25)
	for i := 0; i < len(memSorted) && i < 25; i++ {
		item := memSorted[i]
		if !seen[item.PID] {
			seen[item.PID] = true
			finalItems = append(finalItems, item)
		}
	}

	// Order final list: highest CPU first, then highest RAM
	sort.Slice(finalItems, func(i, j int) bool {
		if finalItems[i].CPUPercent != finalItems[j].CPUPercent {
			return finalItems[i].CPUPercent > finalItems[j].CPUPercent
		}
		return finalItems[i].MemBytes > finalItems[j].MemBytes
	})

	if limit > 0 && len(finalItems) > limit {
		return finalItems[:limit]
	}
	return finalItems
}

func (c *Collector) collectAllThermalSensors(gpu types.GPUStats) []types.ThermalSensor {
	c.sensorMu.Lock()
	needRefresh := time.Since(c.lastSensorCheck) >= 15*time.Second
	isFirstTime := len(c.cachedSensors) == 0 && c.lastSensorCheck.IsZero()
	if !needRefresh || c.sensorRunning {
		res := make([]types.ThermalSensor, len(c.cachedSensors))
		copy(res, c.cachedSensors)
		c.sensorMu.Unlock()
		return res
	}
	c.sensorRunning = true
	c.sensorMu.Unlock()

	doProbe := func() {
		sensors := c.probeThermalSensors(gpu)
		c.sensorMu.Lock()
		if len(sensors) > 0 {
			// Merge/update cached sensors so transient WMI drops don't wipe out known sensors
			sensorMap := make(map[string]types.ThermalSensor)
			for _, s := range c.cachedSensors {
				sensorMap[s.Name] = s
			}
			for _, s := range sensors {
				sensorMap[s.Name] = s
			}
			merged := make([]types.ThermalSensor, 0, len(sensorMap))
			for _, s := range sensorMap {
				merged = append(merged, s)
			}
			c.cachedSensors = merged
		}
		c.lastSensorCheck = time.Now()
		c.sensorRunning = false
		c.sensorMu.Unlock()
	}

	if isFirstTime {
		doProbe()
		c.sensorMu.Lock()
		res := make([]types.ThermalSensor, len(c.cachedSensors))
		copy(res, c.cachedSensors)
		c.sensorMu.Unlock()
		return res
	}

	go doProbe()

	c.sensorMu.Lock()
	res := make([]types.ThermalSensor, len(c.cachedSensors))
	copy(res, c.cachedSensors)
	c.sensorMu.Unlock()
	return res
}

func (c *Collector) probeThermalSensors(gpu types.GPUStats) []types.ThermalSensor {
	var sensors []types.ThermalSensor
	seen := make(map[string]bool)

	addSensor := func(name, sType string, temp float64) {
		if temp < 10 || temp > 125 {
			return
		}
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		key := fmt.Sprintf("%s:%s", sType, name)
		if seen[key] {
			return
		}
		seen[key] = true
		sensors = append(sensors, types.ThermalSensor{
			Name:        name,
			Type:        sType,
			Temperature: math.Round(temp*10) / 10.0,
		})
	}

	// 1. Linux /sys/class/hwmon & /sys/class/thermal
	if runtime.GOOS == "darwin" {
		collectDarwinSensors(addSensor)
	}
	if runtime.GOOS == "linux" {
		hwmonDirs, _ := os.ReadDir("/sys/class/hwmon")
		for _, d := range hwmonDirs {
			hwmonPath := "/sys/class/hwmon/" + d.Name()
			nameBytes, _ := os.ReadFile(hwmonPath + "/name")
			devName := strings.ToLower(strings.TrimSpace(string(nameBytes)))
			if devName == "" {
				devName = d.Name()
			}

			// Categorize hwmon device
			defaultType := "system"
			if strings.Contains(devName, "coretemp") || strings.Contains(devName, "k10temp") ||
				strings.Contains(devName, "zenpower") || strings.Contains(devName, "cpu") ||
				strings.Contains(devName, "soc") {
				defaultType = "cpu"
			} else if strings.Contains(devName, "nvme") || strings.Contains(devName, "drivetemp") {
				defaultType = "storage"
			} else if strings.Contains(devName, "amdgpu") || strings.Contains(devName, "nouveau") || strings.Contains(devName, "nvidia") {
				defaultType = "gpu"
			} else if strings.Contains(devName, "pch") || strings.Contains(devName, "acpi") || strings.Contains(devName, "nct") || strings.Contains(devName, "it87") {
				defaultType = "motherboard"
			}

			entries, _ := os.ReadDir(hwmonPath)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "temp") && strings.HasSuffix(e.Name(), "_input") {
					prefix := strings.TrimSuffix(e.Name(), "_input")
					valBytes, err := os.ReadFile(hwmonPath + "/" + e.Name())
					if err == nil {
						if mdeg, err := strconv.ParseFloat(strings.TrimSpace(string(valBytes)), 64); err == nil && mdeg > 0 {
							c := mdeg
							if mdeg > 1000 {
								c = mdeg / 1000.0
							}

							sensorLabel := ""
							labelBytes, err := os.ReadFile(hwmonPath + "/" + prefix + "_label")
							if err == nil {
								sensorLabel = strings.TrimSpace(string(labelBytes))
							}

							sensorName := sensorLabel
							if sensorName == "" {
								sensorName = fmt.Sprintf("%s %s", devName, prefix)
							} else if !strings.Contains(strings.ToLower(sensorName), devName) && defaultType != "cpu" {
								sensorName = fmt.Sprintf("%s (%s)", sensorName, devName)
							}

							sType := defaultType
							lowerName := strings.ToLower(sensorName)
							if strings.Contains(lowerName, "core") || strings.Contains(lowerName, "package") || strings.Contains(lowerName, "tctl") || strings.Contains(lowerName, "tdie") {
								sType = "cpu"
							} else if strings.Contains(lowerName, "composite") || strings.Contains(lowerName, "drive") || strings.Contains(lowerName, "nvme") {
								sType = "storage"
							}

							addSensor(sensorName, sType, c)
						}
					}
				}
			}
		}

		// Linux thermal zones
		tzDirs, _ := os.ReadDir("/sys/class/thermal")
		for _, d := range tzDirs {
			if strings.HasPrefix(d.Name(), "thermal_zone") {
				tzPath := "/sys/class/thermal/" + d.Name()
				valBytes, err := os.ReadFile(tzPath + "/temp")
				if err == nil {
					if mdeg, err := strconv.ParseFloat(strings.TrimSpace(string(valBytes)), 64); err == nil && mdeg > 0 {
						c := mdeg
						if mdeg > 1000 {
							c = mdeg / 1000.0
						}
						typeBytes, _ := os.ReadFile(tzPath + "/type")
						zType := strings.TrimSpace(string(typeBytes))
						if zType == "" {
							zType = d.Name()
						}
						sType := "system"
						lowerType := strings.ToLower(zType)
						if strings.Contains(lowerType, "pkg") || strings.Contains(lowerType, "cpu") || strings.Contains(lowerType, "soc") {
							sType = "cpu"
						} else if strings.Contains(lowerType, "acpi") {
							sType = "motherboard"
						}
						addSensor(zType, sType, c)
					}
				}
			}
		}
	}

	// 2. Windows Sensors (Lightweight & 0-process overhead via LHM web server)
	if runtime.GOOS == "windows" {
		probeLHMWebServer(addSensor)
	}

	// 3. Attach GPU Sensor if available
	if gpu.Available && gpu.Temperature > 0 {
		gpuName := gpu.Model
		if gpuName == "" {
			gpuName = "GPU"
		}
		addSensor(gpuName, "gpu", gpu.Temperature)
	}

	return sensors
}

type lhmNode struct {
	Text     string    `json:"Text"`
	Value    string    `json:"Value"`
	Children []lhmNode `json:"Children"`
}

func parseLHMTemp(valStr string) (float64, bool) {
	clean := strings.TrimSpace(strings.ReplaceAll(valStr, "°C", ""))
	clean = strings.TrimSpace(strings.ReplaceAll(clean, ",", "."))
	if v, err := strconv.ParseFloat(clean, 64); err == nil && v >= 10 && v <= 125 {
		return v, true
	}
	return 0, false
}

func probeLHMWebServer(addSensor func(string, string, float64)) {
	client := http.Client{Timeout: 800 * time.Millisecond}
	resp, err := client.Get("http://127.0.0.1:8085/data.json")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return
	}

	var root lhmNode
	if err := json.Unmarshal(body, &root); err != nil {
		return
	}

	var walk func(node lhmNode, parentCat string)
	walk = func(node lhmNode, parentCat string) {
		cat := parentCat
		tLower := strings.ToLower(node.Text)
		if strings.Contains(tLower, "temperatures") || strings.Contains(tLower, "temperature") {
			cat = "temperature"
		}

		if node.Value != "" && (cat == "temperature" || strings.Contains(node.Value, "°C")) {
			if tempVal, ok := parseLHMTemp(node.Value); ok {
				sType := "system"
				if strings.Contains(tLower, "cpu") || strings.Contains(tLower, "core") || strings.Contains(tLower, "package") || strings.Contains(tLower, "tctl") || strings.Contains(tLower, "tdie") {
					sType = "cpu"
				} else if strings.Contains(tLower, "gpu") || strings.Contains(tLower, "hot spot") || strings.Contains(tLower, "memory") {
					sType = "gpu"
				} else if strings.Contains(tLower, "drive") || strings.Contains(tLower, "ssd") || strings.Contains(tLower, "hdd") || strings.Contains(tLower, "nvme") {
					sType = "storage"
				} else if strings.Contains(tLower, "motherboard") || strings.Contains(tLower, "vrm") || strings.Contains(tLower, "chipset") || strings.Contains(tLower, "pch") {
					sType = "motherboard"
				}
				addSensor(node.Text, sType, tempVal)
			}
		}

		for _, ch := range node.Children {
			walk(ch, cat)
		}
	}

	walk(root, "")
}

func calculatePrimaryCPUTemperature(sensors []types.ThermalSensor) float64 {
	var primaryCPUTemps []float64
	var fallbackCPUTemps []float64

	for _, s := range sensors {
		if s.Type == "cpu" {
			nameLower := strings.ToLower(s.Name)
			if strings.Contains(nameLower, "package") || strings.Contains(nameLower, "tctl") ||
				strings.Contains(nameLower, "tdie") || strings.Contains(nameLower, "cpu core") ||
				strings.Contains(nameLower, "core 0") || strings.Contains(nameLower, "core (") {
				primaryCPUTemps = append(primaryCPUTemps, s.Temperature)
			} else if !strings.Contains(nameLower, "acpi") && !strings.Contains(nameLower, "thermal zone") {
				fallbackCPUTemps = append(fallbackCPUTemps, s.Temperature)
			}
		}
	}

	if len(primaryCPUTemps) > 0 {
		var sum float64
		for _, v := range primaryCPUTemps {
			sum += v
		}
		return math.Round((sum/float64(len(primaryCPUTemps)))*10) / 10.0
	}

	if len(fallbackCPUTemps) > 0 {
		var sum float64
		for _, v := range fallbackCPUTemps {
			sum += v
		}
		return math.Round((sum/float64(len(fallbackCPUTemps)))*10) / 10.0
	}

	return collectCPUTemperatureFallback()
}

func collectCPUTemperatureFallback() float64 {
	// Try gopsutil host sensors as last resort for real CPU keys
	temps, err := host.SensorsTemperatures()
	if err == nil && len(temps) > 0 {
		var cpuTemps []float64
		for _, t := range temps {
			k := strings.ToLower(t.SensorKey)
			if (strings.Contains(k, "core") || strings.Contains(k, "package") || strings.Contains(k, "k10temp") ||
				strings.Contains(k, "zenpower") || strings.Contains(k, "tctl") || strings.Contains(k, "tdie") ||
				strings.Contains(k, "x86_pkg_temp")) && !strings.Contains(k, "acpitz") {
				if t.Temperature >= 15 && t.Temperature <= 125 {
					cpuTemps = append(cpuTemps, t.Temperature)
				}
			}
		}
		if len(cpuTemps) > 0 {
			var sum float64
			for _, v := range cpuTemps {
				sum += v
			}
			return math.Round((sum/float64(len(cpuTemps)))*10) / 10.0
		}
	}
	return 0
}

var (
	sshFailedRegex        = regexp.MustCompile(`Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)`)
	sshAcceptedRegex      = regexp.MustCompile(`Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)`)
	eximAuthRegex         = regexp.MustCompile(`login authenticator failed for (?:H=.*)?\[(\d+\.\d+\.\d+\.\d+)\]: 535 Incorrect authentication data \(set_id=(\S+)\)`)
	dovecotAuthRegex      = regexp.MustCompile(`(?:auth-worker|imap-login|pop3-login): (?:Disconnected|Aborted login|Authentication failure) \(auth failed, \d+ attempts in \d+ secs\): user=<(\S+)>, method=PLAIN, rip=(\d+\.\d+\.\d+\.\d+)`)
	lfdBlockRegex         = regexp.MustCompile(`(?:Blocked in csf|Permanent Block|Temporary Block|LF_DISTATTACK|failed smtpauth|failed sshd).*\[?(\d+\.\d+\.\d+\.\d+)\]?`)
	fail2banRegex         = regexp.MustCompile(`\[(\S+)\] (?:Ban|Restore Ban) (\d+\.\d+\.\d+\.\d+)`)
	crowdsecScenarioRegex = regexp.MustCompile(`(?i)(?:Ip\s+|ip\s+|address\s+)?(\d+\.\d+\.\d+\.\d+).*?(?:performed|triggered\s+scenario|scenario=)\s*['"]?([a-zA-Z0-9_\-/\.]+)`)
	crowdsecBanRegex      = regexp.MustCompile(`(?i)(?:decision\s+'?ban'?\s+on\s+ip|adding\s+'?ban'?\s+for|ban\s+added\s+for|Adding\s+rule\s+for)\s*\[?(\d+\.\d+\.\d+\.\d+)\]?`)
	webExploitRegex       = regexp.MustCompile(`(?:client:\s*|^)(\d+\.\d+\.\d+\.\d+).*?(?:request:\s*)?"(?:GET|POST|HEAD|PUT)\s+/(wp-login\.php|xmlrpc\.php|\.env|phpmyadmin|setup\.cgi|\.git|eval-stdin\.php|\.aws|c99\.php|r57\.php|alfa\.php|wso\.php|shell\.php|config\.php\.bak)`)
	webSQLiRegex          = regexp.MustCompile(`(?:client:\s*|^)(\d+\.\d+\.\d+\.\d+).*?(?:request:\s*)?"(?:GET|POST)\s+.*?(\b(?:union\s+select|information_schema|sys\.databases|etc/passwd|<script|base64_decode|eval\()\b)`)
	webAccessWPRegex      = regexp.MustCompile(`^(\d+\.\d+\.\d+\.\d+)\s+.*?"POST\s+/(?:xmlrpc\.php|wp-login\.php)`)
	ftpFailedRegex        = regexp.MustCompile(`(?:pure-ftpd|proftpd|vsftpd).*?(?:Authentication failed|Failed login|incorrect password|no such user).*?\[?(\d+\.\d+\.\d+\.\d+)\]?.*?for user:?\s*(\S+)`)
	winIPRegex            = regexp.MustCompile(`(?:Source Network Address|IP Address|Client IP):\s+(\d+\.\d+\.\d+\.\d+)`)
	winUserRegex          = regexp.MustCompile(`(?:Account Name|Target User Name|User|Account For Which Logon Failed:[\s\S]*?Account Name):\s+(\S+)`)
	winPSBypassRegex      = regexp.MustCompile(`(?i)(?:-enc\b|-encodedcommand\b|-executionpolicy\s+bypass\b|mimikatz\b|downloadstring\b|downloadfile\b|iex\s*\()`)
	winShadowDeleteRegex  = regexp.MustCompile(`(?i)(?:vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete\s+catalog)`)
)

func (c *Collector) readLogIncremental(path string) []byte {
	c.logOffsetsMu.Lock()
	defer c.logOffsetsMu.Unlock()

	if c.logOffsets == nil {
		c.logOffsets = make(map[string]int64)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil || stat.Size() == 0 {
		return nil
	}

	lastOffset, exists := c.logOffsets[path]
	if !exists {
		// First time opening log: read only the last 8KB to catch recent active events
		if stat.Size() > 8192 {
			lastOffset = stat.Size() - 8192
		} else {
			lastOffset = 0
		}
	} else if stat.Size() < lastOffset {
		// File was rotated or truncated
		lastOffset = 0
	}

	if stat.Size() <= lastOffset {
		c.logOffsets[path] = stat.Size()
		return nil
	}

	bytesToRead := stat.Size() - lastOffset
	if bytesToRead > 128*1024 {
		// Limit to 128KB per iteration to avoid huge memory spikes
		lastOffset = stat.Size() - 128*1024
		bytesToRead = 128 * 1024
	}

	buf := make([]byte, bytesToRead)
	n, err := f.ReadAt(buf, lastOffset)
	if err != nil && err != io.EOF {
		return nil
	}

	c.logOffsets[path] = lastOffset + int64(n)
	return buf[:n]
}

func isInternalOrPrivateIPString(ipStr string) bool {
	clean := strings.TrimSpace(ipStr)
	if clean == "" || clean == "127.0.0.1" || clean == "::1" || clean == "0.0.0.0" || clean == "localhost" || strings.HasPrefix(clean, "::") {
		return true
	}
	if host, _, err := net.SplitHostPort(clean); err == nil {
		clean = host
	}
	ip := net.ParseIP(clean)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() || isRFC1918(ip) {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && (ip4[1] >= 64 && ip4[1] <= 127) {
			return true
		}
		// Whitelist infrastructure / proxy / domain / server WAN IPs
		if ip4[0] == 91 && ip4[1] == 211 && ip4[2] == 247 && ip4[3] == 217 { // monitor.tweb.lt / reverse proxy
			return true
		}
		if ip4[0] == 78 && ip4[1] == 60 && ip4[2] == 214 && ip4[3] == 7 { // Server network WAN IP
			return true
		}
	}
	return false
}

func isCommonOutboundPort(port uint32) bool {
	return port == 80 || port == 443 || port == 53 || port == 123 || port == 8080 || port == 8443 || port == 9000 || port == 993 || port == 587
}

func (c *Collector) collectProcessNetworkFlows() []types.NetworkFlowItem {
	c.flowMu.Lock()
	if time.Since(c.lastFlowCheck) < 12*time.Second && len(c.cachedFlows) > 0 {
		flows := make([]types.NetworkFlowItem, len(c.cachedFlows))
		copy(flows, c.cachedFlows)
		c.flowMu.Unlock()
		return flows
	}
	c.flowMu.Unlock()

	var flows []types.NetworkFlowItem
	now := time.Now().UTC()
	isQuar := rpc.IsNodeQuarantined()

	// 1. Query network connections with PID associations (TCP established/listen & active UDP)
	tcpConns, _ := netutil.Connections("tcp")
	udpConns, _ := netutil.Connections("udp")
	conns := make([]netutil.ConnectionStat, 0, len(tcpConns)+len(udpConns))
	conns = append(conns, tcpConns...)
	conns = append(conns, udpConns...)

	if len(conns) == 0 {
		if runtime.GOOS == "darwin" {
			_, dFlows := collectDarwinNetworkSockets(c.nodeKey)
			c.flowMu.Lock()
			c.cachedFlows = dFlows
			c.lastFlowCheck = time.Now()
			c.flowMu.Unlock()
			return dFlows
		}
		return flows
	}

	getProcInfo := func(pid int32) (string, string, string) {
		if pid <= 0 {
			return "system/kernel", "", "root"
		}
		c.flowMu.Lock()
		if item, ok := c.procInfoCache[pid]; ok && time.Since(item.cachedAt) < 2*time.Minute {
			c.flowMu.Unlock()
			return item.name, item.cmdline, item.user
		}
		c.flowMu.Unlock()

		var pName, pCmd, pUser string
		if runtime.GOOS == "linux" {
			if commBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
				pName = strings.TrimSpace(string(commBytes))
			}
			if cmdBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
				pCmd = strings.TrimSpace(strings.ReplaceAll(string(cmdBytes), "\x00", " "))
			}
			if statusBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
				for _, line := range strings.Split(string(statusBytes), "\n") {
					if strings.HasPrefix(line, "Uid:") {
						fields := strings.Fields(line)
						if len(fields) >= 2 {
							uidStr := fields[1]
							if uidStr == "0" {
								pUser = "root"
							} else if uidStr == "1000" {
								pUser = "admin"
							} else if uidStr == "33" || uidStr == "48" {
								pUser = "www-data"
							} else {
								pUser = "uid:" + uidStr
							}
						}
						break
					}
				}
			}
		}

		if pName == "" || pCmd == "" {
			if p, err := process.NewProcess(pid); err == nil {
				if pName == "" {
					pName, _ = p.Name()
				}
				if pCmd == "" {
					pCmd, _ = p.Cmdline()
				}
				if pUser == "" {
					pUser, _ = p.Username()
				}
			}
		}

		if pName == "" {
			pName = fmt.Sprintf("pid_%d", pid)
		}
		if pUser == "" {
			pUser = "root"
		}

		c.flowMu.Lock()
		c.procInfoCache[pid] = procCacheItem{name: pName, cmdline: pCmd, user: pUser, cachedAt: time.Now()}
		c.flowMu.Unlock()
		return pName, pCmd, pUser
	}

	for _, conn := range conns {
		srcIP := conn.Laddr.IP
		srcPort := uint16(conn.Laddr.Port)
		destIP := conn.Raddr.IP
		destPort := uint16(conn.Raddr.Port)

		// Filter out internal localhost chatter to conserve CPU and bandwidth
		if (srcIP == "127.0.0.1" && destIP == "127.0.0.1") || (srcIP == "::1" && destIP == "::1") {
			continue
		}
		if srcIP == "" && destIP == "" {
			continue
		}

		proto := "TCP"
		if conn.Type == 2 {
			proto = "UDP"
		}

		state := strings.ToUpper(conn.Status)
		if state == "" {
			if proto == "UDP" {
				state = "UDP_ACTIVE"
			} else {
				state = "ESTABLISHED"
			}
		}

		pName, pCmd, pUser := getProcInfo(conn.Pid)
		pChain, lRisk, lReason := c.buildProcessLineage(conn.Pid, pName, pCmd)

		isBlocked := false
		if isQuar && destIP != "" && !isInternalOrPrivateIPString(destIP) && destIP != "127.0.0.1" && destIP != "91.211.247.217" && destIP != "78.60.214.7" {
			isBlocked = true
		}

		flow := types.NetworkFlowItem{
			Timestamp:     now,
			NodeID:        c.nodeKey,
			PID:           uint32(conn.Pid),
			ProcessName:   pName,
			Cmdline:       pCmd,
			ParentChain:   pChain,
			LineageRisk:   lRisk,
			LineageReason: lReason,
			User:          pUser,
			SrcIP:         srcIP,
			SrcPort:       srcPort,
			DestIP:        destIP,
			DestPort:      destPort,
			Protocol:      proto,
			State:         state,
			CountryCode:   "",
			IsBlocked:     isBlocked,
		}

		flows = append(flows, flow)
		if len(flows) >= 60 {
			break
		}
	}

	c.flowMu.Lock()
	c.cachedFlows = flows
	c.lastFlowCheck = time.Now()
	c.flowMu.Unlock()

	return flows
}

func (c *Collector) collectSecurityTelemetry() types.SecurityStats {
	stats := types.SecurityStats{
		Events:         make([]types.SecurityEvent, 0),
		ListeningPorts: make([]types.ListeningPortItem, 0),
		AuthLogins:     make([]types.AuthLoginItem, 0),
		FIMEvents:      make([]types.FIMEventItem, 0),
	}

	// 1. Connection analysis via gopsutil
	conns, err := netutil.Connections("tcp")
	if err == nil {
		stats.ActiveTCPConnections = len(conns)
		inboundIPCounts := make(map[string]int)
		inboundProbePorts := make(map[string]map[uint32]bool)
		synByIP := make(map[string]int)
		dbProbeIPs := make(map[string]uint32)

		for _, conn := range conns {
			st := strings.ToUpper(conn.Status)
			remoteIP := conn.Raddr.IP

			if remoteIP == "" || isInternalOrPrivateIPString(remoteIP) || remoteIP == c.cachedPublicIP {
				continue
			}

			// If the remote port is a standard web/outbound port, this is outgoing traffic from local client
			if isCommonOutboundPort(conn.Raddr.Port) {
				continue
			}

			if st == "SYN_RECV" {
				stats.SynRecvConnections++
				synByIP[remoteIP]++
			} else if st == "TIME_WAIT" {
				stats.TimeWaitConnections++
			}

			// Inbound connection tracking
			if conn.Laddr.Port <= 32768 && conn.Raddr.Port > 1024 {
				inboundIPCounts[remoteIP]++
				if !isCommonOutboundPort(conn.Laddr.Port) {
					if inboundProbePorts[remoteIP] == nil {
						inboundProbePorts[remoteIP] = make(map[uint32]bool)
					}
					inboundProbePorts[remoteIP][conn.Laddr.Port] = true
				}

				// Check unauthorized database port probes from public internet
				if conn.Laddr.Port == 3306 || conn.Laddr.Port == 5432 || conn.Laddr.Port == 6379 || conn.Laddr.Port == 27017 {
					dbProbeIPs[remoteIP] = conn.Laddr.Port
				}
			}
		}

		// Detect SYN Floods (> 15 active half-open SYN_RECV connections from same external IP)
		for ip, count := range synByIP {
			if count >= 15 {
				stats.Events = append(stats.Events, types.SecurityEvent{
					SourceIP:  ip,
					EventType: "syn_flood",
					Service:   "TCP Network",
					Count:     count,
					Severity:  "critical",
					Message:   fmt.Sprintf("%d active half-open SYN_RECV connections", count),
					Timestamp: time.Now().UTC(),
				})
			}
		}

		// Detect Port Scans (> 8 distinct non-standard local ports probed by external IP)
		for ip, ports := range inboundProbePorts {
			if len(ports) >= 8 {
				stats.Events = append(stats.Events, types.SecurityEvent{
					SourceIP:  ip,
					EventType: "port_scan",
					Service:   "TCP Port Probe",
					Count:     len(ports),
					Severity:  "high",
					Message:   fmt.Sprintf("Probing %d distinct closed/service ports", len(ports)),
					Timestamp: time.Now().UTC(),
				})
			}
		}

		// Detect Database Probes from Public Internet
		for ip, port := range dbProbeIPs {
			svc := "MySQL (3306)"
			if port == 5432 {
				svc = "PostgreSQL (5432)"
			} else if port == 6379 {
				svc = "Redis Cache (6379)"
			} else if port == 27017 {
				svc = "MongoDB (27017)"
			}
			stats.Events = append(stats.Events, types.SecurityEvent{
				SourceIP:   ip,
				EventType:  "database_exposure_probe",
				Service:    svc,
				TargetPort: int(port),
				Count:      1,
				Severity:   "high",
				Message:    fmt.Sprintf("Direct external connection probe to internal database service on port %d", port),
				Timestamp:  time.Now().UTC(),
			})
		}
	}

	// 2. Listening Ports & Port Exposure Diff Detection
	c.collectListeningPorts(&stats)

	// 3. File Integrity Monitoring (FIM via SHA256)
	c.collectFIM(&stats)

	// 4. Suspicious Process & Crypto-Miner Heuristics
	c.collectSuspiciousProcesses(&stats)

	// 5. DNS Service Sentinel & Port 53 Monitoring
	c.collectDNSServiceStats(&stats)

	// 6. Comprehensive Multi-Service & OS-Specific Log & System Scanning
	if runtime.GOOS == "linux" {
		c.collectLinuxAuthAndSecurityEvents(&stats)
	} else if runtime.GOOS == "windows" {
		c.collectWindowsAuthEvents(&stats)
	}

	return stats
}

func (c *Collector) collectListeningPorts(stats *types.SecurityStats) {
	c.portsMu.Lock()
	defer c.portsMu.Unlock()

	var ports []types.ListeningPortItem
	currentPortsMap := make(map[string]bool)
	seenPortItem := make(map[string]bool)

	// Collect TCP listening connections
	tcpConns, err := netutil.Connections("tcp")
	if err == nil {
		for _, conn := range tcpConns {
			if strings.ToUpper(conn.Status) == "LISTEN" && conn.Laddr.Port > 0 {
				bindIP := conn.Laddr.IP
				if bindIP == "" {
					bindIP = "0.0.0.0"
				}
				isPublic := bindIP == "0.0.0.0" || bindIP == "::" || !isInternalOrPrivateIPString(bindIP)

				procName := ""
				if conn.Pid > 0 {
					if p, err := process.NewProcess(conn.Pid); err == nil {
						procName, _ = p.Name()
					}
				}

				dedupKey := fmt.Sprintf("tcp:%s:%d:%s", bindIP, conn.Laddr.Port, procName)
				if seenPortItem[dedupKey] {
					continue
				}
				seenPortItem[dedupKey] = true

				portKey := fmt.Sprintf("tcp:%s:%d", bindIP, conn.Laddr.Port)
				currentPortsMap[portKey] = true

				// Check for newly exposed public port (diff detection)
				if len(c.prevListeningPorts) > 0 && !c.prevListeningPorts[portKey] && isPublic {
					stats.Events = append(stats.Events, types.SecurityEvent{
						SourceIP:   "127.0.0.1",
						EventType:  "new_exposed_port",
						Service:    procName,
						TargetPort: int(conn.Laddr.Port),
						Count:      1,
						Severity:   "warning",
						Message:    fmt.Sprintf("New listening port exposed on %s:%d (%s, PID %d)", bindIP, conn.Laddr.Port, procName, conn.Pid),
						Timestamp:  time.Now().UTC(),
					})
				}

				ports = append(ports, types.ListeningPortItem{
					Port:        conn.Laddr.Port,
					Proto:       "tcp",
					ProcessName: procName,
					PID:         conn.Pid,
					BindIP:      bindIP,
					IsPublic:    isPublic,
				})
			}
		}
	}

	// Collect UDP listening connections
	udpConns, err := netutil.Connections("udp")
	if err == nil {
		for _, conn := range udpConns {
			// Only include well-known or named listening UDP sockets, skip ephemeral high-port client sockets without PID
			if conn.Laddr.Port > 0 {
				bindIP := conn.Laddr.IP
				if bindIP == "" {
					bindIP = "0.0.0.0"
				}
				isPublic := bindIP == "0.0.0.0" || bindIP == "::" || !isInternalOrPrivateIPString(bindIP)

				procName := ""
				if conn.Pid > 0 {
					if p, err := process.NewProcess(conn.Pid); err == nil {
						procName, _ = p.Name()
					}
				}

				// Skip unnamed ephemeral high UDP ports
				if conn.Laddr.Port > 32768 && procName == "" {
					continue
				}

				dedupKey := fmt.Sprintf("udp:%s:%d:%s", bindIP, conn.Laddr.Port, procName)
				if seenPortItem[dedupKey] {
					continue
				}
				seenPortItem[dedupKey] = true

				portKey := fmt.Sprintf("udp:%s:%d", bindIP, conn.Laddr.Port)
				currentPortsMap[portKey] = true

				ports = append(ports, types.ListeningPortItem{
					Port:        conn.Laddr.Port,
					Proto:       "udp",
					ProcessName: procName,
					PID:         conn.Pid,
					BindIP:      bindIP,
					IsPublic:    isPublic,
				})
			}
		}
	}

	c.prevListeningPorts = currentPortsMap
	if len(ports) == 0 && runtime.GOOS == "darwin" {
		ports, _ = collectDarwinNetworkSockets(c.nodeKey)
	}
	stats.ListeningPorts = ports
}

func (c *Collector) collectFIM(stats *types.SecurityStats) {
	c.fimMu.Lock()
	defer c.fimMu.Unlock()

	var targetFiles []string
	if runtime.GOOS == "linux" {
		targetFiles = []string{
			"/etc/passwd",
			"/etc/shadow",
			"/etc/sudoers",
			"/etc/hosts",
			"/etc/crontab",
			"/root/.ssh/authorized_keys",
			"/etc/ssh/sshd_config",
		}
	} else if runtime.GOOS == "windows" {
		sysDrive := os.Getenv("SystemDrive")
		if sysDrive == "" {
			sysDrive = "C:"
		}
		targetFiles = []string{
			filepath.Join(sysDrive, `\Windows\System32\drivers\etc\hosts`),
		}
	}

	var fimEvents []types.FIMEventItem
	now := time.Now().UTC()

	for _, p := range targetFiles {
		data, err := os.ReadFile(p)
		if err != nil {
			// If previously existed and now deleted
			if prevHash, exists := c.fimHashes[p]; exists && prevHash != "" {
				fimEvents = append(fimEvents, types.FIMEventItem{
					FilePath:  p,
					Status:    "deleted",
					Timestamp: now,
					Details:   "Monitored critical system file was deleted",
				})
				stats.Events = append(stats.Events, types.SecurityEvent{
					SourceIP:  "127.0.0.1",
					EventType: "file_integrity_changed",
					Service:   "File Integrity Monitor",
					Count:     1,
					Severity:  "critical",
					Message:   fmt.Sprintf("Critical system file deleted: %s", p),
					Timestamp: now,
				})
				delete(c.fimHashes, p)
			}
			continue
		}

		h := sha256.Sum256(data)
		hashStr := hex.EncodeToString(h[:])

		prevHash, exists := c.fimHashes[p]
		if exists && prevHash != "" && prevHash != hashStr {
			fimEvents = append(fimEvents, types.FIMEventItem{
				FilePath:  p,
				Status:    "modified",
				SHA256:    hashStr,
				Timestamp: now,
				Details:   fmt.Sprintf("SHA256 hash changed from %s to %s", prevHash[:8], hashStr[:8]),
			})
			stats.Events = append(stats.Events, types.SecurityEvent{
				SourceIP:  "127.0.0.1",
				EventType: "file_integrity_changed",
				Service:   "File Integrity Monitor",
				Count:     1,
				Severity:  "critical",
				Message:   fmt.Sprintf("Critical system file modified: %s (SHA256: %s...)", p, hashStr[:12]),
				Timestamp: now,
			})
		}
		c.fimHashes[p] = hashStr
	}

	stats.FIMEvents = fimEvents
}

func (c *Collector) collectSuspiciousProcesses(stats *types.SecurityStats) {
	procs, err := process.Processes()
	if err != nil {
		return
	}

	minerKeywords := []string{
		"xmrig", "kdevtmpfsi", "kinsing", "minerd", "cryptonight",
		"stratum+tcp://", "stratum+ssl://", "pool.minexmr.com",
		"xmr-eu.nanopool.org", "gulf.moneroocean.stream", "--donate-level",
	}

	for _, p := range procs {
		pName, _ := p.Name()
		lowName := strings.ToLower(pName)
		cmdline, _ := p.Cmdline()
		lowCmd := strings.ToLower(cmdline)
		exePath, _ := p.Exe()

		// 1. Check Crypto Miner signatures
		isMiner := false
		for _, kw := range minerKeywords {
			if strings.Contains(lowName, kw) || strings.Contains(lowCmd, kw) {
				isMiner = true
				break
			}
		}
		if isMiner {
			stats.Events = append(stats.Events, types.SecurityEvent{
				SourceIP:  "127.0.0.1",
				EventType: "crypto_miner_detected",
				Service:   "Process Threat Guard",
				Count:     1,
				Severity:  "critical",
				Message:   fmt.Sprintf("Known cryptocurrency miner process identified: %s (PID %d)", pName, p.Pid),
				Timestamp: time.Now().UTC(),
			})
			continue
		}

		// 2. Suspicious temporary directory executions
		if exePath != "" {
			if strings.HasPrefix(exePath, "/tmp/") || strings.HasPrefix(exePath, "/dev/shm/") || strings.HasPrefix(exePath, "/var/tmp/") {
				stats.Events = append(stats.Events, types.SecurityEvent{
					SourceIP:  "127.0.0.1",
					EventType: "suspicious_process_detected",
					Service:   "Process Security",
					Count:     1,
					Severity:  "critical",
					Message:   fmt.Sprintf("Suspicious binary running from temporary storage: %s (PID %d: %s)", exePath, p.Pid, pName),
					Timestamp: time.Now().UTC(),
				})
				continue
			}
		}

		// 3. Linux deleted running binaries check (/proc/<pid>/exe -> (deleted))
		// Avoid false positives from package manager updates in standard system directories
		if runtime.GOOS == "linux" {
			linkTarget, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", p.Pid))
			if err == nil && strings.Contains(linkTarget, "(deleted)") {
				cleanTarget := strings.TrimSpace(strings.ReplaceAll(linkTarget, "(deleted)", ""))
				isSystemDir := strings.HasPrefix(cleanTarget, "/usr/bin/") ||
					strings.HasPrefix(cleanTarget, "/usr/sbin/") ||
					strings.HasPrefix(cleanTarget, "/usr/lib/") ||
					strings.HasPrefix(cleanTarget, "/bin/") ||
					strings.HasPrefix(cleanTarget, "/sbin/") ||
					strings.HasPrefix(cleanTarget, "/lib/") ||
					strings.HasPrefix(cleanTarget, "/lib64/")

				isKnownDaemon := strings.Contains(lowName, "agent") ||
					strings.Contains(lowName, "systemd") ||
					strings.Contains(lowName, "crowdsec") ||
					strings.Contains(lowName, "sshd") ||
					strings.Contains(lowName, "login") ||
					strings.Contains(lowName, "agetty") ||
					strings.Contains(lowName, "bash") ||
					strings.Contains(lowName, "zsh") ||
					strings.Contains(lowName, "sh") ||
					strings.Contains(lowName, "dbus") ||
					strings.Contains(lowName, "polkit") ||
					strings.Contains(lowName, "cron") ||
					strings.Contains(lowName, "rsyslog") ||
					strings.Contains(lowName, "fail2ban")

				// Flag ONLY if running from non-system directories or if suspicious path
				if !isSystemDir || (!isKnownDaemon && (strings.HasPrefix(cleanTarget, "/tmp") || strings.HasPrefix(cleanTarget, "/dev/shm") || strings.HasPrefix(cleanTarget, "/var/tmp") || strings.HasPrefix(cleanTarget, "/root") || strings.HasPrefix(cleanTarget, "/home"))) {
					stats.Events = append(stats.Events, types.SecurityEvent{
						SourceIP:  "127.0.0.1",
						EventType: "suspicious_process_detected",
						Service:   "Process Security",
						Count:     1,
						Severity:  "high",
						Message:   fmt.Sprintf("Process running with deleted executable binary on disk: %s (PID %d, %s)", linkTarget, p.Pid, pName),
						Timestamp: time.Now().UTC(),
					})
				}
			}
		}
	}
}

func (c *Collector) collectDNSServiceStats(stats *types.SecurityStats) {
	port53Listening := false
	port5380Listening := false
	for _, lp := range stats.ListeningPorts {
		if lp.Port == 53 && lp.BindIP != "127.0.0.53" {
			port53Listening = true
		}
		if lp.Port == 5380 {
			port5380Listening = true
		}
	}

	procs, err := process.Processes()
	dnsProcessFound := false
	detectedDNSName := ""
	if err == nil {
		for _, p := range procs {
			pName, _ := p.Name()
			lowName := strings.ToLower(pName)
			cmdLine, _ := p.Cmdline()
			lowCmd := strings.ToLower(cmdLine)

			// Technitium DNS Server (.NET Core / DnsServerApp)
			if strings.Contains(lowName, "dnsserverapp") || strings.Contains(lowCmd, "dnsserverapp") || strings.Contains(lowCmd, "technitium") || strings.Contains(lowCmd, "/etc/dns/") {
				dnsProcessFound = true
				detectedDNSName = "Technitium DNS Server"
				break
			}

			// BIND9
			if lowName == "named" || lowName == "named.exe" || lowName == "bind9" {
				dnsProcessFound = true
				detectedDNSName = "BIND9 (named)"
				break
			}

			// PowerDNS
			if lowName == "pdns_server" || lowName == "pdns" {
				dnsProcessFound = true
				detectedDNSName = "PowerDNS Authoritative"
				break
			}

			// CoreDNS
			if lowName == "coredns" || lowName == "coredns.exe" {
				dnsProcessFound = true
				detectedDNSName = "CoreDNS"
				break
			}

			// Unbound
			if lowName == "unbound" || lowName == "unbound.exe" {
				dnsProcessFound = true
				detectedDNSName = "Unbound DNS"
				break
			}

			// dnsmasq & Pi-hole
			if lowName == "dnsmasq" {
				dnsProcessFound = true
				detectedDNSName = "dnsmasq"
				break
			}
			if lowName == "pihole-ftl" {
				dnsProcessFound = true
				detectedDNSName = "Pi-hole FTL"
				break
			}
		}
	}

	if dnsProcessFound || port5380Listening {
		if detectedDNSName == "" && port5380Listening {
			detectedDNSName = "Technitium DNS Server"
		}
		stats.DNS = &types.DNSServiceStats{
			ServiceRunning:  true,
			ServiceName:     detectedDNSName,
			Port53Listening: port53Listening,
		}
	}
}

func (c *Collector) collectLinuxAuthAndSecurityEvents(stats *types.SecurityStats) {
	// 1. SSH Auth Logs
	authLogPaths := []string{"/var/log/auth.log", "/var/log/secure"}
	var authData []byte
	for _, p := range authLogPaths {
		if data := c.readLogIncremental(p); len(data) > 0 {
			authData = data
			break
		}
	}
	if len(authData) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		cmd := exec.CommandContext(ctx, "journalctl", "-u", "ssh", "-n", "20", "--since", "10 seconds ago", "--no-pager", "--output=cat")
		out, err := cmd.Output()
		cancel()
		if err == nil && len(out) > 0 {
			authData = out
		}
	}
	if len(authData) > 0 {
		// Failed SSH Logins
		matches := sshFailedRegex.FindAllStringSubmatch(string(authData), -1)
		for _, m := range matches {
			if len(m) >= 3 {
				user := m[1]
				ip := m[2]
				if !isInternalOrPrivateIPString(ip) {
					stats.FailedAuthAttempts++
					stats.AuthLogins = append(stats.AuthLogins, types.AuthLoginItem{
						Timestamp: time.Now().UTC(),
						Username:  user,
						SourceIP:  ip,
						Service:   "ssh",
						Success:   false,
						Message:   "Failed password/publickey",
					})
					stats.Events = append(stats.Events, types.SecurityEvent{
						SourceIP:   ip,
						EventType:  "ssh_brute_force",
						Service:    "SSH",
						TargetUser: user,
						TargetPort: 22,
						Count:      1,
						Message:    fmt.Sprintf("Failed SSH authentication for '%s'", user),
						Severity:   "high",
						Timestamp:  time.Now().UTC(),
					})
				}
			}
		}

		// Successful SSH Logins
		matchesAcc := sshAcceptedRegex.FindAllStringSubmatch(string(authData), -1)
		for _, m := range matchesAcc {
			if len(m) >= 3 {
				user := m[1]
				ip := m[2]
				stats.AuthLogins = append(stats.AuthLogins, types.AuthLoginItem{
					Timestamp: time.Now().UTC(),
					Username:  user,
					SourceIP:  ip,
					Service:   "ssh",
					Success:   true,
					Message:   "Accepted login",
				})
				stats.Events = append(stats.Events, types.SecurityEvent{
					SourceIP:   ip,
					EventType:  "auth_login_success",
					Service:    "SSH",
					TargetUser: user,
					TargetPort: 22,
					Count:      1,
					Message:    fmt.Sprintf("Successful SSH login for '%s'", user),
					Severity:   "info",
					Timestamp:  time.Now().UTC(),
				})
			}
		}
	}

	// 2. Mail Server Logs (Exim4, Dovecot, Postfix)
	mailLogPaths := []string{"/var/log/exim4/mainlog", "/var/log/exim/mainlog", "/var/log/exim_mainlog", "/var/log/mail.log", "/var/log/maillog"}
	for _, p := range mailLogPaths {
		if data := c.readLogIncremental(p); len(data) > 0 {
			for _, m := range eximAuthRegex.FindAllStringSubmatch(string(data), -1) {
				if len(m) >= 3 {
					ip := m[1]
					user := m[2]
					if !isInternalOrPrivateIPString(ip) {
						stats.FailedAuthAttempts++
						stats.Events = append(stats.Events, types.SecurityEvent{
							SourceIP:   ip,
							EventType:  "smtp_auth_brute_force",
							Service:    "SMTP (Exim)",
							TargetUser: user,
							TargetPort: 25,
							Count:      1,
							Message:    fmt.Sprintf("535 Incorrect authentication data for account [%s]", user),
							Severity:   "critical",
							Timestamp:  time.Now().UTC(),
						})
					}
				}
			}
			for _, m := range dovecotAuthRegex.FindAllStringSubmatch(string(data), -1) {
				if len(m) >= 3 {
					user := m[1]
					ip := m[2]
					if !isInternalOrPrivateIPString(ip) {
						stats.FailedAuthAttempts++
						stats.Events = append(stats.Events, types.SecurityEvent{
							SourceIP:   ip,
							EventType:  "imap_brute_force",
							Service:    "IMAP/POP3 (Dovecot)",
							TargetUser: user,
							TargetPort: 993,
							Count:      1,
							Message:    fmt.Sprintf("Failed IMAP/POP3 login for account [%s]", user),
							Severity:   "high",
							Timestamp:  time.Now().UTC(),
						})
					}
				}
			}
		}
	}

	// 3. Outgoing Mail Queue Spike Check (Spam Outbreak)
	spoolPaths := []string{"/var/spool/exim/input", "/var/spool/exim4/input", "/var/spool/postfix/active", "/var/spool/postfix/deferred"}
	for _, sp := range spoolPaths {
		if f, err := os.Open(sp); err == nil {
			names, _ := f.Readdirnames(150)
			f.Close()
			if len(names) >= 120 {
				stats.Events = append(stats.Events, types.SecurityEvent{
					SourceIP:  "127.0.0.1",
					EventType: "outgoing_spam_outbreak",
					Service:   "Mail Transfer Agent (Spool)",
					Count:     len(names),
					Severity:  "critical",
					Message:   fmt.Sprintf("High outgoing mail spool surge (%d+ pending items in %s) - possible compromised script or account", len(names), sp),
					Timestamp: time.Now().UTC(),
				})
				break
			}
		}
	}

	// 4. Firewall & Security Daemons (CSF/LFD & Fail2Ban)
	if data := c.readLogIncremental("/var/log/lfd.log"); len(data) > 0 {
		for _, m := range lfdBlockRegex.FindAllStringSubmatch(string(data), -1) {
			if len(m) >= 2 {
				ip := m[1]
				if !isInternalOrPrivateIPString(ip) {
					stats.Events = append(stats.Events, types.SecurityEvent{
						SourceIP:  ip,
						EventType: "lfd_firewall_block",
						Service:   "LFD/CSF Firewall",
						Count:     1,
						Message:   "Blocked by LFD (Distributed attack / Brute-force threshold exceeded)",
						Severity:  "critical",
						Timestamp: time.Now().UTC(),
					})
				}
			}
		}
	}

	if data := c.readLogIncremental("/var/log/fail2ban.log"); len(data) > 0 {
		for _, m := range fail2banRegex.FindAllStringSubmatch(string(data), -1) {
			if len(m) >= 3 {
				jail := m[1]
				ip := m[2]
				if !isInternalOrPrivateIPString(ip) {
					stats.Events = append(stats.Events, types.SecurityEvent{
						SourceIP:  ip,
						EventType: "fail2ban_block",
						Service:   fmt.Sprintf("Fail2Ban (%s)", jail),
						Count:     1,
						Message:   fmt.Sprintf("Banned in Fail2Ban jail [%s]", jail),
						Severity:  "high",
						Timestamp: time.Now().UTC(),
					})
				}
			}
		}
	}

	// 4b. CrowdSecurity / CrowdSec EDR Engine & Bouncer logs
	crowdsecLogs := []string{
		"/var/log/crowdsec.log",
		"/var/log/crowdsec-firewall-bouncer.log",
		"/var/log/crowdsec/crowdsec.log",
		"/var/log/crowdsec_api.log",
	}
	for _, csLog := range crowdsecLogs {
		if data := c.readLogIncremental(csLog); len(data) > 0 {
			content := string(data)
			for _, m := range crowdsecBanRegex.FindAllStringSubmatch(content, -1) {
				if len(m) >= 2 {
					ip := m[1]
					if !isInternalOrPrivateIPString(ip) {
						stats.Events = append(stats.Events, types.SecurityEvent{
							SourceIP:  ip,
							EventType: "crowdsec_ban",
							Service:   "CrowdSec EDR",
							Count:     1,
							Message:   "Banned by CrowdSec Decision (Active Remediation / Firewall Bouncer)",
							Severity:  "critical",
							Timestamp: time.Now().UTC(),
						})
					}
				}
			}
			for _, m := range crowdsecScenarioRegex.FindAllStringSubmatch(content, -1) {
				if len(m) >= 3 {
					ip := m[1]
					scenario := m[2]
					if !isInternalOrPrivateIPString(ip) {
						stats.Events = append(stats.Events, types.SecurityEvent{
							SourceIP:  ip,
							EventType: "crowdsec_alert",
							Service:   fmt.Sprintf("CrowdSec (%s)", scenario),
							Count:     1,
							Message:   fmt.Sprintf("CrowdSec Scenario Triggered: %s", scenario),
							Severity:  "high",
							Timestamp: time.Now().UTC(),
						})
					}
				}
			}
		}
	}

	// 5. FTP Auth Logs (Pure-FTPd / ProFTPD)
	ftpLogPaths := []string{"/var/log/pureftpd.log", "/var/log/proftpd/proftpd.log", "/var/log/messages", "/var/log/secure"}
	for _, p := range ftpLogPaths {
		if data := c.readLogIncremental(p); len(data) > 0 {
			for _, m := range ftpFailedRegex.FindAllStringSubmatch(string(data), -1) {
				if len(m) >= 3 {
					ip := m[1]
					user := m[2]
					if !isInternalOrPrivateIPString(ip) {
						stats.FailedAuthAttempts++
						stats.Events = append(stats.Events, types.SecurityEvent{
							SourceIP:   ip,
							EventType:  "ftp_brute_force",
							Service:    "FTP Server",
							TargetUser: user,
							TargetPort: 21,
							Count:      1,
							Message:    fmt.Sprintf("Failed FTP authentication for user '%s'", user),
							Severity:   "high",
							Timestamp:  time.Now().UTC(),
						})
					}
				}
			}
		}
	}

	// 6. Web Exploit, SQL Injection & WordPress Brute-Force Scanners
	webLogPaths := []string{
		"/var/log/nginx/error.log",
		"/var/log/nginx/access.log",
		"/var/log/apache2/error.log",
		"/var/log/apache2/access.log",
		"/var/log/httpd/error_log",
		"/var/log/httpd/access_log",
	}
	for _, p := range webLogPaths {
		if data := c.readLogIncremental(p); len(data) > 0 {
			strData := string(data)
			// Web Exploit & Vulnerability Probing
			for _, m := range webExploitRegex.FindAllStringSubmatch(strData, -1) {
				if len(m) >= 3 {
					ip := m[1]
					uri := m[2]
					if !isInternalOrPrivateIPString(ip) {
						evType := "web_exploit_probe"
						if strings.Contains(uri, "wp-login") || strings.Contains(uri, "xmlrpc") {
							evType = "wordpress_brute_force"
						}
						stats.Events = append(stats.Events, types.SecurityEvent{
							SourceIP:   ip,
							EventType:  evType,
							Service:    "Web Server",
							TargetPort: 443,
							Count:      1,
							Message:    fmt.Sprintf("Vulnerability probe or brute-force targeting '/%s'", uri),
							Severity:   "high",
							Timestamp:  time.Now().UTC(),
						})
					}
				}
			}
			// SQL Injection Probes
			for _, m := range webSQLiRegex.FindAllStringSubmatch(strData, -1) {
				if len(m) >= 3 {
					ip := m[1]
					pattern := m[2]
					if !isInternalOrPrivateIPString(ip) {
						stats.Events = append(stats.Events, types.SecurityEvent{
							SourceIP:   ip,
							EventType:  "sql_injection_probe",
							Service:    "Web App Firewall",
							TargetPort: 443,
							Count:      1,
							Message:    fmt.Sprintf("SQL injection probe detected: '%s'", pattern),
							Severity:   "critical",
							Timestamp:  time.Now().UTC(),
						})
					}
				}
			}
		}
	}

	// 7. System Integrity Check (Non-root UID 0 in /etc/passwd)
	if passwdData, err := os.ReadFile("/etc/passwd"); err == nil {
		lines := strings.Split(string(passwdData), "\n")
		for _, l := range lines {
			parts := strings.Split(l, ":")
			if len(parts) >= 3 && parts[2] == "0" && parts[0] != "root" {
				stats.Events = append(stats.Events, types.SecurityEvent{
					SourceIP:  "127.0.0.1",
					EventType: "root_privilege_escalation",
					Service:   "System Security",
					Count:     1,
					Severity:  "critical",
					Message:   fmt.Sprintf("Backdoor account with root UID 0 detected in /etc/passwd: '%s'", parts[0]),
					Timestamp: time.Now().UTC(),
				})
			}
		}
	}
}

func (c *Collector) collectWindowsAuthEvents(stats *types.SecurityStats) {
	c.winAuthMu.Lock()
	defer c.winAuthMu.Unlock()

	if time.Since(c.lastWinAuthCheck) < 25*time.Second {
		stats.FailedAuthAttempts += c.cachedWinFailedAuth
		stats.AuthLogins = append(stats.AuthLogins, c.cachedWinLogins...)
		stats.Events = append(stats.Events, c.cachedWinEvents...)
		return
	}

	c.lastWinAuthCheck = time.Now()
	var newLogins []types.AuthLoginItem
	var newEvents []types.SecurityEvent
	var failedAuthCount int

	// 1. RDP / Windows Logon Failed (EventID 4625)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	cmd := exec.CommandContext(ctx, "wevtutil", "qe", "Security", "/q:*[System[(EventID=4625)]]", "/c:5", "/rd:true", "/f:text")
	out, err := cmd.Output()
	cancel()
	if err == nil && len(out) > 0 {
		targetUser := "unknown"
		if userMatches := winUserRegex.FindStringSubmatch(string(out)); len(userMatches) >= 2 {
			targetUser = userMatches[1]
		}

		matches := winIPRegex.FindAllStringSubmatch(string(out), -1)
		for _, m := range matches {
			if len(m) >= 2 {
				ip := m[1]
				if !isInternalOrPrivateIPString(ip) {
					failedAuthCount++
					newLogins = append(newLogins, types.AuthLoginItem{
						Timestamp: time.Now().UTC(),
						Username:  targetUser,
						SourceIP:  ip,
						Service:   "rdp",
						Success:   false,
						Message:   "Failed logon (EventID 4625)",
					})
					newEvents = append(newEvents, types.SecurityEvent{
						SourceIP:   ip,
						EventType:  "rdp_brute_force",
						Service:    "Windows RDP/Logon",
						TargetUser: targetUser,
						TargetPort: 3389,
						Count:      1,
						Message:    fmt.Sprintf("EventID 4625 Failed Logon for account '%s'", targetUser),
						Severity:   "high",
						Timestamp:  time.Now().UTC(),
					})
				}
			}
		}
	}

	// 1b. RDP / Windows Logon Success (EventID 4624)
	ctxSucc, cancelSucc := context.WithTimeout(context.Background(), 2*time.Second)
	cmdSucc := exec.CommandContext(ctxSucc, "wevtutil", "qe", "Security", "/q:*[System[(EventID=4624)] and EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='3']]", "/c:3", "/rd:true", "/f:text")
	outSucc, errSucc := cmdSucc.Output()
	cancelSucc()
	if errSucc == nil && len(outSucc) > 0 {
		user := "unknown"
		if m := winUserRegex.FindStringSubmatch(string(outSucc)); len(m) >= 2 {
			user = m[1]
		}
		matches := winIPRegex.FindAllStringSubmatch(string(outSucc), -1)
		for _, m := range matches {
			if len(m) >= 2 {
				ip := m[1]
				if !isInternalOrPrivateIPString(ip) {
					newLogins = append(newLogins, types.AuthLoginItem{
						Timestamp: time.Now().UTC(),
						Username:  user,
						SourceIP:  ip,
						Service:   "rdp",
						Success:   true,
						Message:   fmt.Sprintf("Successful Remote Logon (EventID 4624) for user '%s'", user),
					})
				}
			}
		}
	}

	// 2. Windows Defender Malware Detection (EventID 1116 or 1117)
	ctxDef, cancelDef := context.WithTimeout(context.Background(), 2*time.Second)
	cmdDef := exec.CommandContext(ctxDef, "wevtutil", "qe", "Microsoft-Windows-Windows Defender/Operational", "/q:*[System[(EventID=1116 or EventID=1117)]]", "/c:3", "/rd:true", "/f:text")
	outDef, errDef := cmdDef.Output()
	cancelDef()
	if errDef == nil && len(outDef) > 0 {
		newEvents = append(newEvents, types.SecurityEvent{
			SourceIP:  "127.0.0.1",
			EventType: "defender_malware_alert",
			Service:   "Windows Defender",
			Count:     1,
			Severity:  "critical",
			Message:   "Windows Defender detected malware, trojan, or spyware on this system",
			Timestamp: time.Now().UTC(),
		})
	}

	// 3. Defender Real-Time Protection Disabled (EventID 5001)
	ctxProt, cancelProt := context.WithTimeout(context.Background(), 2*time.Second)
	cmdProt := exec.CommandContext(ctxProt, "wevtutil", "qe", "Microsoft-Windows-Windows Defender/Operational", "/q:*[System[(EventID=5001)]]", "/c:1", "/rd:true", "/f:text")
	outProt, errProt := cmdProt.Output()
	cancelProt()
	if errProt == nil && len(outProt) > 0 {
		newEvents = append(newEvents, types.SecurityEvent{
			SourceIP:  "127.0.0.1",
			EventType: "defender_protection_disabled",
			Service:   "Windows Defender",
			Count:     1,
			Severity:  "critical",
			Message:   "Windows Defender Real-Time Protection was disabled by an adversary or script",
			Timestamp: time.Now().UTC(),
		})
	}

	// 4. Suspicious PowerShell Script Block Logging (EventID 4104)
	ctxPS, cancelPS := context.WithTimeout(context.Background(), 2*time.Second)
	cmdPS := exec.CommandContext(ctxPS, "wevtutil", "qe", "Microsoft-Windows-PowerShell/Operational", "/q:*[System[(EventID=4104)]]", "/c:5", "/rd:true", "/f:text")
	outPS, errPS := cmdPS.Output()
	cancelPS()
	if errPS == nil && len(outPS) > 0 {
		strPS := string(outPS)
		if winPSBypassRegex.MatchString(strPS) {
			newEvents = append(newEvents, types.SecurityEvent{
				SourceIP:  "127.0.0.1",
				EventType: "suspicious_powershell_script",
				Service:   "PowerShell Engine",
				Count:     1,
				Severity:  "critical",
				Message:   "Suspicious encoded, bypass, or download PowerShell command execution detected",
				Timestamp: time.Now().UTC(),
			})
		}
	}

	// 5. Privilege Escalation: User Created or Added to Administrators (EventID 4720, 4728, 4732)
	ctxPriv, cancelPriv := context.WithTimeout(context.Background(), 2*time.Second)
	cmdPriv := exec.CommandContext(ctxPriv, "wevtutil", "qe", "Security", "/q:*[System[(EventID=4720 or EventID=4728 or EventID=4732)]]", "/c:3", "/rd:true", "/f:text")
	outPriv, errPriv := cmdPriv.Output()
	cancelPriv()
	if errPriv == nil && len(outPriv) > 0 {
		user := "New Account"
		if m := winUserRegex.FindStringSubmatch(string(outPriv)); len(m) >= 2 {
			user = m[1]
		}
		newEvents = append(newEvents, types.SecurityEvent{
			SourceIP:  "127.0.0.1",
			EventType: "windows_privilege_escalation",
			Service:   "Windows Security",
			Count:     1,
			Severity:  "critical",
			Message:   fmt.Sprintf("Privilege escalation: User '%s' created or added to Administrators group", user),
			Timestamp: time.Now().UTC(),
		})
	}

	// 6. New Suspicious Windows Service Installed (EventID 7045)
	ctxSvc, cancelSvc := context.WithTimeout(context.Background(), 2*time.Second)
	cmdSvc := exec.CommandContext(ctxSvc, "wevtutil", "qe", "System", "/q:*[System[(EventID=7045)]]", "/c:2", "/rd:true", "/f:text")
	outSvc, errSvc := cmdSvc.Output()
	cancelSvc()
	if errSvc == nil && len(outSvc) > 0 {
		newEvents = append(newEvents, types.SecurityEvent{
			SourceIP:  "127.0.0.1",
			EventType: "new_service_installed",
			Service:   "Service Control Manager",
			Count:     1,
			Severity:  "high",
			Message:   "New Windows background service was installed into the system",
			Timestamp: time.Now().UTC(),
		})
	}

	// 7. Check Ransomware Shadow Copy Deletion Commands in running processes
	procs, err := process.Processes()
	if err == nil {
		for _, p := range procs {
			cmdline, err := p.Cmdline()
			if err == nil && cmdline != "" {
				if winShadowDeleteRegex.MatchString(cmdline) {
					newEvents = append(newEvents, types.SecurityEvent{
						SourceIP:  "127.0.0.1",
						EventType: "ransomware_shadow_deletion",
						Service:   "Ransomware Defense",
						Count:     1,
						Severity:  "critical",
						Message:   fmt.Sprintf("Ransomware activity detected: Volume Shadow Copy deletion attempted (%s)", cmdline),
						Timestamp: time.Now().UTC(),
					})
					break
				}
			}
		}
	}

	c.cachedWinFailedAuth = failedAuthCount
	c.cachedWinLogins = newLogins
	c.cachedWinEvents = newEvents

	stats.FailedAuthAttempts += failedAuthCount
	stats.AuthLogins = append(stats.AuthLogins, newLogins...)
	stats.Events = append(stats.Events, newEvents...)
}

func (c *Collector) getTempSizes() (map[string]uint64, uint64) {
	c.tempMu.Lock()
	needRun := (time.Since(c.lastTempCheck) > 60*time.Second) || c.lastTempCheck.IsZero()
	isRunning := c.tempCheckRunning
	res := make(map[string]uint64)
	for k, v := range c.cachedMountTempSizes {
		res[k] = v
	}
	total := c.cachedTempSizeTotal
	if needRun && !isRunning {
		c.tempCheckRunning = true
		go c.runTempSizeCheck()
	}
	c.tempMu.Unlock()
	return res, total
}

func (c *Collector) runTempSizeCheck() {
	defer func() {
		c.tempMu.Lock()
		c.tempCheckRunning = false
		c.lastTempCheck = time.Now()
		c.tempMu.Unlock()
	}()

	mountSizes := make(map[string]uint64)
	var totalTemp uint64

	if runtime.GOOS == "windows" {
		var cDriveTotal uint64
		visited := make(map[string]bool)

		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = "C:\\Windows"
		}
		sysDrive := os.Getenv("SystemDrive")
		if sysDrive == "" {
			sysDrive = "C:"
		}

		// 1. Prioritize Current User Temp & AppData Temp (Gigabytes of cache live here)
		userPaths := []string{}
		if envTemp := os.Getenv("TEMP"); envTemp != "" {
			userPaths = append(userPaths, envTemp)
		}
		if envTmp := os.Getenv("TMP"); envTmp != "" {
			userPaths = append(userPaths, envTmp)
		}
		if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
			userPaths = append(userPaths, filepath.Join(localApp, "Temp"))
			userPaths = append(userPaths, filepath.Join(localApp, "CrashDumps"))
			userPaths = append(userPaths, filepath.Join(localApp, "Microsoft", "Windows", "INetCache"))
		}
		if userProf := os.Getenv("USERPROFILE"); userProf != "" {
			userPaths = append(userPaths, filepath.Join(userProf, "AppData", "Local", "Temp"))
			userPaths = append(userPaths, filepath.Join(userProf, "AppData", "Local", "CrashDumps"))
		}

		for _, p := range userPaths {
			pNorm := strings.ToLower(filepath.Clean(p))
			if pNorm != "" && !visited[pNorm] {
				visited[pNorm] = true
				cDriveTotal += fastDirSize(p, 8*time.Second)
			}
		}

		// 2. System Level Temp Folders
		sysPaths := []string{
			filepath.Join(sysRoot, "Temp"),
			filepath.Join(sysRoot, "SoftwareDistribution", "Download"),
			filepath.Join(sysRoot, "Prefetch"),
			filepath.Join(sysDrive, "Temp"),
			filepath.Join(sysDrive, "tmp"),
			"C:\\Temp",
			"C:\\tmp",
			"C:\\Windows\\Temp",
			"C:\\Windows\\SoftwareDistribution\\Download",
		}

		for _, p := range sysPaths {
			pNorm := strings.ToLower(filepath.Clean(p))
			if pNorm != "" && !visited[pNorm] {
				visited[pNorm] = true
				cDriveTotal += fastDirSize(p, 8*time.Second)
			}
		}

		// 3. Other Users on System
		usersDir := filepath.Join(sysDrive, "Users")
		if uEntries, err := os.ReadDir(usersDir); err == nil {
			for _, u := range uEntries {
				uName := u.Name()
				if uName != "Public" && uName != "Default" && uName != "All Users" && uName != "Default User" {
					uTemp := filepath.Join(usersDir, uName, "AppData", "Local", "Temp")
					uNorm := strings.ToLower(filepath.Clean(uTemp))
					if !visited[uNorm] {
						visited[uNorm] = true
						cDriveTotal += fastDirSize(uTemp, 5*time.Second)
					}
				}
			}
		}

		// 4. Recycle Bin
		recycleBin := filepath.Join(sysDrive, "$Recycle.Bin")
		rNorm := strings.ToLower(filepath.Clean(recycleBin))
		if !visited[rNorm] {
			visited[rNorm] = true
			cDriveTotal += fastDirSize(recycleBin, 5*time.Second)
		}

		mountSizes["C:"] = cDriveTotal
		mountSizes["C:\\"] = cDriveTotal
		mountSizes["c:"] = cDriveTotal
		mountSizes["c:\\"] = cDriveTotal
		totalTemp += cDriveTotal

		// Check other drives D..Z for $Recycle.Bin & Temp
		for drive := 'D'; drive <= 'Z'; drive++ {
			dRoot := fmt.Sprintf("%c:", drive)
			var dSize uint64

			dPaths := []string{
				fmt.Sprintf("%c:\\$Recycle.Bin", drive),
				fmt.Sprintf("%c:\\Temp", drive),
				fmt.Sprintf("%c:\\tmp", drive),
			}
			for _, dp := range dPaths {
				dSize += fastDirSize(dp, 4*time.Second)
			}

			if dSize > 0 {
				mountSizes[dRoot] = dSize
				mountSizes[dRoot+"\\"] = dSize
				mountSizes[strings.ToLower(dRoot)] = dSize
				mountSizes[strings.ToLower(dRoot)+"\\"] = dSize
				totalTemp += dSize
			}
		}
	} else {
		// Linux / Unix temp locations
		var rootTemp uint64
		linuxPaths := []string{
			"/tmp",
			"/var/tmp",
			"/var/cache/apt/archives",
			"/var/log/journal",
		}
		for _, lp := range linuxPaths {
			rootTemp += fastDirSize(lp, 5*time.Second)
		}

		// User cache if home is available
		if home := os.Getenv("HOME"); home != "" {
			rootTemp += fastDirSize(filepath.Join(home, ".cache"), 5*time.Second)
		}

		if rootTemp == 0 {
			// Linux fallback command
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			cmd := exec.CommandContext(ctx, "bash", "-c", "du -sb /tmp /var/tmp /var/cache/apt/archives 2>/dev/null | awk '{s+=$1} END {print s}'")
			out, err := cmd.Output()
			cancel()
			if err == nil {
				if sz, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64); err == nil {
					rootTemp = sz
				}
			}
		}

		mountSizes["/"] = rootTemp
		totalTemp += rootTemp
	}

	c.tempMu.Lock()
	c.cachedMountTempSizes = mountSizes
	c.cachedTempSizeTotal = totalTemp
	c.tempMu.Unlock()
}

func fastDirSize(root string, timeout time.Duration) uint64 {
	if root == "" {
		return 0
	}
	fi, err := os.Stat(root)
	if err != nil || !fi.IsDir() {
		return 0
	}

	deadline := time.Now().Add(timeout)
	var total uint64
	var count int

	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip inaccessible files/subdirs without aborting
		}
		if time.Now().After(deadline) || count > 30000 {
			return fs.SkipAll
		}
		// Avoid recursive directory symlinks / junctions
		if d.IsDir() {
			if path != root && (d.Type()&fs.ModeSymlink != 0) {
				return fs.SkipDir
			}
			return nil
		}
		count++
		if info, err := d.Info(); err == nil {
			total += uint64(info.Size())
		} else if fi, err2 := os.Stat(path); err2 == nil {
			total += uint64(fi.Size())
		}
		return nil
	})
	return total
}



func (c *Collector) detectLagIndicators(cpuPercent float64, cpuTemp float64, memStats types.MemoryStats, diskIO types.DiskIOStats, topProcs []types.ProcessItem) []types.LagIndicator {
	var indicators []types.LagIndicator

	// 1. Disk Latency Lag
	if diskIO.ResponseTimeMs >= 150.0 {
		indicators = append(indicators, types.LagIndicator{
			Name:     "Kritinė disko delsa",
			Reason:   "Diskas atsako itin lėtai, kompiuteris gali stipriai strigti arba užšalti",
			Severity: "critical",
			Value:    fmt.Sprintf("%.1f ms", diskIO.ResponseTimeMs),
		})
	} else if diskIO.ResponseTimeMs >= 45.0 {
		indicators = append(indicators, types.LagIndicator{
			Name:     "Padidėjusi disko delsa",
			Reason:   "Disko atsako laikas viršija normą (>45ms), galimas programų vėlavimas",
			Severity: "warning",
			Value:    fmt.Sprintf("%.1f ms", diskIO.ResponseTimeMs),
		})
	}

	// 2. Disk Queue Overload
	if diskIO.QueueLength >= 4.0 {
		indicators = append(indicators, types.LagIndicator{
			Name:     "Disko užklausų eilė",
			Reason:   "Diskas perkrautas I/O užklausomis, susidariusi didelė laukimo eilė",
			Severity: "warning",
			Value:    fmt.Sprintf("%.1f ops", diskIO.QueueLength),
		})
	}

	// 3. Virtual Memory / Commit Saturation (Paging)
	if memStats.CommitPercent >= 92.0 {
		indicators = append(indicators, types.LagIndicator{
			Name:     "Virtualios atminties perpildymas",
			Reason:   "RAM ir Pagefile beveik pilni (Commit >92%), sistema aktyviai naudoja diską vietoje RAM",
			Severity: "critical",
			Value:    fmt.Sprintf("%.1f%%", memStats.CommitPercent),
		})
	} else if memStats.UsedPercent >= 94.0 {
		indicators = append(indicators, types.LagIndicator{
			Name:     "Trūksta operatyviosios atminties",
			Reason:   "Fizinė RAM atmintis užpildyta >94%",
			Severity: "warning",
			Value:    fmt.Sprintf("%.1f%%", memStats.UsedPercent),
		})
	}

	// 4. Thermal Throttling
	if cpuTemp >= 85.0 {
		indicators = append(indicators, types.LagIndicator{
			Name:     "Terminis droseliavimas (Throttling)",
			Reason:   "CPU temperatūra kritinė (>85°C), procesorius automatiškai mažina taktinį dažnį",
			Severity: "critical",
			Value:    fmt.Sprintf("%.1f°C", cpuTemp),
		})
	} else if cpuTemp >= 78.0 {
		indicators = append(indicators, types.LagIndicator{
			Name:     "Aukšta procesoriaus temperatūra",
			Reason:   "CPU temperatūra pakilusi (>78°C)",
			Severity: "warning",
			Value:    fmt.Sprintf("%.1f°C", cpuTemp),
		})
	}

	// 5. Total CPU Saturation
	if cpuPercent >= 95.0 {
		indicators = append(indicators, types.LagIndicator{
			Name:     "100% CPU apkrova",
			Reason:   "Procesoriaus branduoliai pilnai užkrauti",
			Severity: "critical",
			Value:    fmt.Sprintf("%.1f%%", cpuPercent),
		})
	}

	// 6. Background Windows / Linux Resource Hog Detection
	knownHogs := map[string]string{
		"tiworker.exe":         "Windows Update diegimas fone",
		"trustedinstaller.exe": "Windows komponentų diegimas",
		"searchindexer.exe":    "Windows Search failų indeksavimas",
		"msmpeng.exe":          "Windows Defender antivirusinis skenavimas",
		"audiodg.exe":          "Windows Audio apdorojimo nutekėjimas",
		"sysmain":              "Windows Superfetch/SysMain disko indeksavimas",
		"tracker-miner-fs":     "Linux failų indeksavimo servisas",
		"tracker-miner-fs-3":   "Linux failų indeksavimo servisas",
	}

	for _, p := range topProcs {
		pNameLower := strings.ToLower(p.Name)
		if reason, ok := knownHogs[pNameLower]; ok {
			if p.CPUPercent >= 12.0 || p.MemPercent >= 15.0 || p.MemBytes > 1024*1024*1024 {
				val := fmt.Sprintf("CPU: %.1f%%", p.CPUPercent)
				if p.MemPercent >= 10.0 {
					val += fmt.Sprintf(", RAM: %.1f%%", p.MemPercent)
				}
				indicators = append(indicators, types.LagIndicator{
					Name:     fmt.Sprintf("Foninis procesas: %s", p.Name),
					Reason:   reason,
					Severity: "warning",
					Value:    val,
				})
			}
		}
	}

	return indicators
}

func (c *Collector) getPhysicalDiskHealth() []types.PhysicalDiskHealth {
	c.diskHealthMu.Lock()
	defer c.diskHealthMu.Unlock()
	return c.cachedDiskHealth
}

func (c *Collector) getPendingUpdates() ([]string, time.Time) {
	c.patchMu.Lock()
	defer c.patchMu.Unlock()
	return c.cachedPendingUpdates, c.lastPatchCheck
}

func (c *Collector) runDiskHealthCheck() {
	for {
		health := c.collectPhysicalDiskHealthInternal()
		c.diskHealthMu.Lock()
		c.cachedDiskHealth = health
		c.lastDiskHealthCheck = time.Now()
		c.diskHealthMu.Unlock()

		time.Sleep(90 * time.Second)
	}
}

func (c *Collector) runPatchCheck() {
	for {
		updates := c.collectPendingUpdatesInternal()
		c.patchMu.Lock()
		c.cachedPendingUpdates = updates
		c.lastPatchCheck = time.Now()
		c.patchMu.Unlock()

		time.Sleep(10 * time.Minute)
	}
}

func (c *Collector) collectPhysicalDiskHealthInternal() []types.PhysicalDiskHealth {
	results := make([]types.PhysicalDiskHealth, 0)

	if runtime.GOOS == "windows" {
		psScript := `
$output = @()
try {
    $disks = Get-CimInstance -ClassName MSFT_PhysicalDisk -Namespace ROOT/Microsoft/Windows/Storage -ErrorAction SilentlyContinue
    if ($disks) {
        foreach ($d in $disks) {
            $media = "SSD"
            if ($d.MediaType -eq 3) { $media = "HDD" }
            elseif ($d.MediaType -eq 4) { $media = "SSD" }
            elseif ($d.BusType -eq 17) { $media = "NVMe" }

            $health = "Healthy"
            if ($d.HealthStatus -eq 1) { $health = "Warning" }
            elseif ($d.HealthStatus -eq 2) { $health = "Critical" }

            $life = 100.0
            # Check wear percentage if available
            $wear = $null
            try {
                $wear = (Get-StorageReliabilityCounter -PhysicalDisk $d -ErrorAction SilentlyContinue).Wear
            } catch {}
            if ($wear -ne $null -and $wear -ge 0 -and $wear -le 100) {
                $life = [math]::Max(0.0, 100.0 - [double]$wear)
            }

            $temp = 0.0
            if ($d.Temperature -and $d.Temperature -gt 0 -and $d.Temperature -lt 150) {
                $temp = [double]$d.Temperature
            }

            $output += [PSCustomObject]@{
                Device = "Disk " + $d.DeviceId
                Model = $d.FriendlyName
                MediaType = $media
                HealthStatus = $health
                LifeRemainingPct = $life
                Temperature = $temp
                PowerOnHours = 0
                BadSectors = 0
                PredictedFailure = ($health -ne "Healthy")
            }
        }
    }
} catch {}

if ($output.Count -eq 0) {
    try {
        $wDisks = Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue
        foreach ($wd in $wDisks) {
            $h = "Healthy"
            if ($wd.Status -and $wd.Status -ne "OK") { $h = "Warning" }
            $m = "HDD"
            if ($wd.Model -match "SSD|NVMe|NVC|Optane|Micron|Samsung") { $m = "SSD" }
            if ($wd.Model -match "NVMe") { $m = "NVMe" }
            $output += [PSCustomObject]@{
                Device = $wd.DeviceID
                Model = $wd.Model
                MediaType = $m
                HealthStatus = $h
                LifeRemainingPct = 100.0
                Temperature = 0.0
                PowerOnHours = 0
                BadSectors = 0
                PredictedFailure = ($h -ne "Healthy")
            }
        }
    } catch {}
}

$output | ConvertTo-Json -Compress
`
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psScript)
		out, err := cmd.CombinedOutput()
		if err == nil {
			var list []types.PhysicalDiskHealth
			if err := json.Unmarshal(out, &list); err == nil {
				return list
			}
			var single types.PhysicalDiskHealth
			if err := json.Unmarshal(out, &single); err == nil && single.Model != "" {
				return []types.PhysicalDiskHealth{single}
			}
		}
		return results
	}

	if runtime.GOOS == "darwin" {
		return collectDarwinDiskHealth()
	}

	// Linux S.M.A.R.T. / Sysfs Disk Collector
	// 1. First probe block devices via /sys/block/
	entries, err := os.ReadDir("/sys/block")
	if err == nil {
		for _, entry := range entries {
			devName := entry.Name()
			// Skip virtual / software / ZFS zvol / loop block devices
			if strings.HasPrefix(devName, "loop") ||
				strings.HasPrefix(devName, "ram") ||
				strings.HasPrefix(devName, "sr") ||
				strings.HasPrefix(devName, "zd") ||
				strings.HasPrefix(devName, "zram") ||
				strings.HasPrefix(devName, "dm-") ||
				strings.HasPrefix(devName, "md") ||
				strings.HasPrefix(devName, "nbd") ||
				strings.HasPrefix(devName, "rbd") ||
				strings.HasPrefix(devName, "nullb") ||
				strings.HasPrefix(devName, "drbd") {
				continue
			}

			// Only process physical or standard virtual disks: sd*, nvme*, vd*, hd*, xvd*, mmcblk*
			if !strings.HasPrefix(devName, "sd") &&
				!strings.HasPrefix(devName, "nvme") &&
				!strings.HasPrefix(devName, "vd") &&
				!strings.HasPrefix(devName, "hd") &&
				!strings.HasPrefix(devName, "xvd") &&
				!strings.HasPrefix(devName, "mmcblk") {
				continue
			}
			// Skip NVMe partitions (e.g. nvme0n1p1)
			if strings.HasPrefix(devName, "nvme") && strings.Contains(devName, "p") {
				continue
			}

			devPath := "/dev/" + devName
			mediaType := "HDD"
			rotBytes, rErr := os.ReadFile(fmt.Sprintf("/sys/block/%s/queue/rotational", devName))
			if rErr == nil && strings.TrimSpace(string(rotBytes)) == "0" {
				mediaType = "SSD"
			}
			if strings.HasPrefix(devName, "nvme") {
				mediaType = "NVMe"
			}

			model := devName
			modelBytes, mErr := os.ReadFile(fmt.Sprintf("/sys/block/%s/device/model", devName))
			if mErr == nil {
				model = strings.TrimSpace(string(modelBytes))
			} else {
				// Try nvme model
				if strings.HasPrefix(devName, "nvme") {
					parts := strings.Split(devName, "n")
					if len(parts) > 0 {
						nvmeCtrl := parts[0]
						mBytes, err2 := os.ReadFile(fmt.Sprintf("/sys/class/nvme/%s/model", nvmeCtrl))
						if err2 == nil {
							model = strings.TrimSpace(string(mBytes))
						}
					}
				}
			}

			healthStatus := "Healthy"
			lifeRemaining := 100.0
			var temp float64
			var badSectors uint64
			var smartErrors []string
			var predictedFailure bool

			// Try smartctl if installed with a strict 2-second timeout context
			if smartctlPath, err := exec.LookPath("smartctl"); err == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				cmd := exec.CommandContext(ctx, smartctlPath, "-H", "-A", "-j", devPath)
				out, err := cmd.CombinedOutput()
				cancel()
				if err == nil || len(out) > 0 {
					var sData struct {
						SmartStatus struct {
							Passed bool `json:"passed"`
						} `json:"smart_status"`
						Temperature struct {
							Current float64 `json:"current"`
						} `json:"temperature"`
						NVMeSmartHealthLog struct {
							CriticalWarning  int     `json:"critical_warning"`
							Temperature      float64 `json:"temperature"`
							PercentageUsed   float64 `json:"percentage_used"`
							PowerOnHours     uint64  `json:"power_on_hours"`
							MediaErrors      uint64  `json:"media_errors"`
						} `json:"nvme_smart_health_information_log"`
						AtaSmartAttributes struct {
							Table []struct {
								ID         int    `json:"id"`
								Name       string `json:"name"`
								Value      int    `json:"value"`
								Worst      int    `json:"worst"`
								RawValue   uint64 `json:"raw_value"`
								FailedNow  bool   `json:"failed_now"`
							} `json:"table"`
						} `json:"ata_smart_attributes"`
					}

					if err := json.Unmarshal(out, &sData); err == nil {
						if !sData.SmartStatus.Passed && sData.SmartStatus.Passed != false {
							// Status evaluated
						}
						if sData.Temperature.Current > 0 {
							temp = sData.Temperature.Current
						}
						if sData.NVMeSmartHealthLog.Temperature > 0 {
							temp = sData.NVMeSmartHealthLog.Temperature
						}
						if sData.NVMeSmartHealthLog.PercentageUsed > 0 {
							lifeRemaining = math.Max(0.0, 100.0-sData.NVMeSmartHealthLog.PercentageUsed)
						}
						if sData.NVMeSmartHealthLog.CriticalWarning > 0 {
							healthStatus = "Critical"
							predictedFailure = true
							smartErrors = append(smartErrors, fmt.Sprintf("NVMe Critical Warning Flag: %d", sData.NVMeSmartHealthLog.CriticalWarning))
						}
						if sData.NVMeSmartHealthLog.MediaErrors > 0 {
							badSectors = sData.NVMeSmartHealthLog.MediaErrors
							healthStatus = "Warning"
						}

						for _, attr := range sData.AtaSmartAttributes.Table {
							if attr.FailedNow {
								healthStatus = "Critical"
								predictedFailure = true
								smartErrors = append(smartErrors, fmt.Sprintf("SMART Param %s Failed", attr.Name))
							}
							if attr.ID == 5 && attr.RawValue > 0 { // Reallocated Sector Count
								badSectors = attr.RawValue
								if badSectors > 50 {
									healthStatus = "Warning"
								}
							}
							if attr.ID == 231 || attr.ID == 232 || attr.ID == 177 { // SSD Life Remaining
								if attr.Value > 0 && attr.Value <= 100 {
									lifeRemaining = float64(attr.Value)
								}
							}
						}
					}
				}
			}

			results = append(results, types.PhysicalDiskHealth{
				Device:           devPath,
				Model:            model,
				MediaType:        mediaType,
				HealthStatus:     healthStatus,
				LifeRemainingPct: lifeRemaining,
				Temperature:      temp,
				BadSectors:       badSectors,
				SmartErrors:      smartErrors,
				PredictedFailure: predictedFailure,
			})
		}
	}

	return results
}

func (c *Collector) collectPendingUpdatesInternal() []string {
	var updates []string

	if runtime.GOOS == "windows" {
		psScript := `
$ErrorActionPreference = 'SilentlyContinue'
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $res = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
    if ($res.Updates) {
        $res.Updates | Select-Object -ExpandProperty Title -First 25
    }
} catch {}
`
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psScript)
		out, err := cmd.CombinedOutput()
		if err == nil {
			lines := strings.Split(string(out), "\n")
			for _, l := range lines {
				l = strings.TrimSpace(l)
				if l != "" && !strings.HasPrefix(l, "Security Intelligence Update") {
					updates = append(updates, l)
				}
			}
		}
		return updates
	}

	// Linux: apt, dnf, yum, pacman
	if aptPath, err := exec.LookPath("apt-get"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, aptPath, "-s", "-o", "Debug::NoLocking=true", "upgrade")
		out, err := cmd.CombinedOutput()
		if err == nil {
			lines := strings.Split(string(out), "\n")
			for _, l := range lines {
				if strings.HasPrefix(l, "Inst ") {
					parts := strings.Fields(l)
					if len(parts) >= 2 {
						pkg := parts[1]
						if len(parts) >= 3 {
							pkg += " (" + parts[2] + ")"
						}
						updates = append(updates, pkg)
					}
				}
			}
		}
		return updates
	}

	if dnfPath, err := exec.LookPath("dnf"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, dnfPath, "check-update", "-q")
		out, _ := cmd.CombinedOutput()
		lines := strings.Split(string(out), "\n")
		for _, l := range lines {
			parts := strings.Fields(strings.TrimSpace(l))
			if len(parts) >= 2 && !strings.HasPrefix(l, "Last metadata") && !strings.HasPrefix(l, "Security:") {
				updates = append(updates, parts[0]+" ("+parts[1]+")")
			}
		}
		return updates
	}

	return updates
}


