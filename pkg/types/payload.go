package types

import "time"

type NodeInfo struct {
	NodeKey       string   `json:"node_key"`
	Hostname      string   `json:"hostname"`
	Name          string   `json:"name"`
	GroupName     string   `json:"group_name,omitempty"`
	Environment   string   `json:"environment,omitempty"`
	OSType        string   `json:"os_type"`
	OSVersion     string   `json:"os_version"`
	IPAddress     string   `json:"ip_address"`
	MACAddress    string   `json:"mac_address"`
	AgentVersion  string   `json:"agent_version"`
	EnrollmentTok string   `json:"enrollment_token"`
	Tags          []string `json:"tags"`
	IsQuarantined bool     `json:"is_quarantined,omitempty"`
}

type CPUStats struct {
	UsagePercent float64   `json:"usage_percent"`
	Cores        []float64 `json:"cores"`
	Load1        float64   `json:"load_1"`
	Load5        float64   `json:"load_5"`
	Load15       float64   `json:"load_15"`
	Temperature  float64   `json:"temperature"`
	ModelName    string    `json:"model_name,omitempty"`
}

type MemoryStats struct {
	Total         uint64  `json:"total"`
	Used          uint64  `json:"used"`
	Free          uint64  `json:"free"`
	Cached        uint64  `json:"cached"`
	UsedPercent   float64 `json:"used_percent"`
	SwapTotal     uint64  `json:"swap_total"`
	SwapUsed      uint64  `json:"swap_used"`
	SwapPercent   float64 `json:"swap_percent"`
	CommitTotal   uint64  `json:"commit_total,omitempty"`
	CommitUsed    uint64  `json:"commit_used,omitempty"`
	CommitPercent float64 `json:"commit_percent,omitempty"`
}

type DiskMount struct {
	MountPoint    string  `json:"mount_point"`
	Device        string  `json:"device"`
	FSType        string  `json:"fs_type"`
	TotalBytes    uint64  `json:"total_bytes"`
	UsedBytes     uint64  `json:"used_bytes"`
	FreeBytes     uint64  `json:"free_bytes"`
	UsagePercent  float64 `json:"usage_percent"`
	TempSizeBytes uint64  `json:"temp_size_bytes,omitempty"`
	TempPath      string  `json:"temp_path,omitempty"`
}

type DiskIOStats struct {
	ReadBytesPerSec  uint64  `json:"read_bytes_per_sec"`
	WriteBytesPerSec uint64  `json:"write_bytes_per_sec"`
	IOPS             uint32  `json:"iops"`
	ResponseTimeMs   float64 `json:"response_time_ms"`
	QueueLength      float64 `json:"queue_length"`
}

type NetInterfaceStats struct {
	Name      string `json:"name"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxBps     uint64 `json:"rx_bps"`
	TxBps     uint64 `json:"tx_bps"`
	RxPackets uint64 `json:"rx_packets"`
	TxPackets uint64 `json:"tx_packets"`
	RxErrors  uint32 `json:"rx_errors"`
	TxErrors  uint32 `json:"tx_errors"`
}

type NetInterfaceDetail struct {
	Name        string   `json:"name"`
	IPAddresses []string `json:"ip_addresses"`
	MACAddress  string   `json:"mac_address"`
	Type        string   `json:"type"` // "lan", "wifi", "tailscale", "vpn", "docker", "loopback", "virtual"
	IsUp        bool     `json:"is_up"`
	RxBytes     uint64   `json:"rx_bytes"`
	TxBytes     uint64   `json:"tx_bytes"`
	RxBps       uint64   `json:"rx_bps"`
	TxBps       uint64   `json:"tx_bps"`
	RxPackets   uint64   `json:"rx_packets"`
	TxPackets   uint64   `json:"tx_packets"`
	RxErrors    uint32   `json:"rx_errors"`
	TxErrors    uint32   `json:"tx_errors"`
}

type SystemInfo struct {
	UptimeSeconds       uint64    `json:"uptime_seconds"`
	BootTime            uint64    `json:"boot_time"`
	CPUModel            string    `json:"cpu_model"`
	CPUCores            int       `json:"cpu_cores"`
	CPUThreads          int       `json:"cpu_threads"`
	KernelVersion       string    `json:"kernel_version"`
	Arch                string    `json:"arch"`
	PublicIP            string    `json:"public_ip"`
	LANIP               string    `json:"lan_ip"`
	TailscaleIP         string    `json:"tailscale_ip"`
	VPNIP               string    `json:"vpn_ip"`
	PendingUpdatesCount int       `json:"pending_updates_count"`
	PendingUpdates      []string  `json:"pending_updates,omitempty"`
	LastPatchCheck      time.Time `json:"last_patch_check,omitempty"`
}

type PhysicalDiskHealth struct {
	Device           string   `json:"device"`
	Model            string   `json:"model"`
	MediaType        string   `json:"media_type"`        // "NVMe", "SSD", "HDD"
	HealthStatus     string   `json:"health_status"`     // "Healthy", "Warning", "Critical", "Unknown"
	LifeRemainingPct float64  `json:"life_remaining_pct"` // e.g. 98.0
	Temperature      float64  `json:"temperature"`
	PowerOnHours     uint64   `json:"power_on_hours"`
	BadSectors       uint64   `json:"bad_sectors"`
	SmartErrors      []string `json:"smart_errors,omitempty"`
	PredictedFailure bool     `json:"predicted_failure"`
}

type GPUStats struct {
	Available      bool    `json:"available"`
	Model          string  `json:"model"`
	Utilization    float64 `json:"utilization"`
	VRAMTotalBytes uint64  `json:"vram_total_bytes"`
	VRAMUsedBytes  uint64  `json:"vram_used_bytes"`
	Temperature    float64 `json:"temperature"`
	FanSpeed       float64 `json:"fan_speed"`
}

type ProcessItem struct {
	PID        int32   `json:"pid"`
	Name       string  `json:"name"`
	Username   string  `json:"username"`
	CPUPercent float64 `json:"cpu_percent"`
	MemBytes   uint64  `json:"mem_bytes"`
	MemPercent float32 `json:"mem_percent"`
}

type ListeningPortItem struct {
	Port        uint32 `json:"port"`
	Proto       string `json:"proto"` // "tcp", "udp"
	ProcessName string `json:"process_name,omitempty"`
	PID         int32  `json:"pid,omitempty"`
	BindIP      string `json:"bind_ip"` // "0.0.0.0", "127.0.0.1", "::"
	IsPublic    bool   `json:"is_public"`
}

type AuthLoginItem struct {
	Timestamp  time.Time `json:"timestamp"`
	Username   string    `json:"username"`
	SourceIP   string    `json:"source_ip"`
	Service    string    `json:"service"` // "ssh", "rdp", "sudo", "console"
	Success    bool      `json:"success"`
	Message    string    `json:"message,omitempty"`
	Country    string    `json:"country,omitempty"`
}

type FIMEventItem struct {
	FilePath  string    `json:"file_path"`
	Status    string    `json:"status"` // "modified", "created", "deleted"
	SHA256    string    `json:"sha256"`
	Timestamp time.Time `json:"timestamp"`
	Details   string    `json:"details,omitempty"`
}

type SecurityEvent struct {
	SourceIP   string    `json:"source_ip"`
	EventType  string    `json:"event_type"` // "smtp_auth_brute_force", "ssh_brute_force", "imap_brute_force", "lfd_block", "fail2ban_block", "web_exploit_probe", "syn_flood", "rdp_brute_force", "auth_login_success", "auth_login_failure", "new_exposed_port", "file_integrity_changed", "suspicious_process_detected", "crypto_miner_detected"
	Service    string    `json:"service,omitempty"`
	TargetUser string    `json:"target_user,omitempty"`
	TargetPort int       `json:"target_port,omitempty"`
	Count      int       `json:"count"`
	Message    string    `json:"message,omitempty"`
	Severity   string    `json:"severity,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

type DNSServiceStats struct {
	ServiceRunning   bool    `json:"service_running"`
	ServiceName      string  `json:"service_name,omitempty"` // "named", "bind9", "coredns", "pdns", "dnsmasq"
	Port53Listening  bool    `json:"port53_listening"`
	UDPPacketsPerSec float64 `json:"udp_packets_per_sec"`
	IsUnderAttack    bool    `json:"is_under_attack"`
	AttackDetails    string  `json:"attack_details,omitempty"`
}

type SyntheticProbeResult struct {
	URL          string    `json:"url"`
	StatusCode   int       `json:"status_code"`
	LatencyMs    int64     `json:"latency_ms"`
	DNSLatencyMs int64     `json:"dns_latency_ms"`
	TLSDaysLeft  int       `json:"tls_days_left"`
	IsSuccess    bool      `json:"is_success"`
	ErrorMessage string    `json:"error_message,omitempty"`
	CheckedAt    time.Time `json:"checked_at"`
}

type NetworkFlowItem struct {
	Timestamp     time.Time `json:"timestamp"`
	NodeID        string    `json:"node_id,omitempty"`
	PID           uint32    `json:"pid"`
	ProcessName   string    `json:"process_name"`
	Cmdline       string    `json:"cmdline"`
	ParentChain   string    `json:"parent_chain,omitempty"`
	LineageRisk   int       `json:"lineage_risk,omitempty"`
	LineageReason string    `json:"lineage_reason,omitempty"`
	User          string    `json:"user,omitempty"`
	SrcIP         string    `json:"src_ip"`
	SrcPort       uint16    `json:"src_port"`
	DestIP        string    `json:"dest_ip"`
	DestPort      uint16    `json:"dest_port"`
	Protocol      string    `json:"protocol"` // "TCP", "UDP"
	State         string    `json:"state,omitempty"` // "ESTABLISHED", "LISTEN", "TIME_WAIT", etc.
	CountryCode   string    `json:"country_code,omitempty"`
	IsBlocked     bool      `json:"is_blocked"`
}

type PersistenceEntry struct {
	Source     string `json:"source"` // "systemd", "cron", "ssh_key", "autostart", "win_registry_run", "win_startup", "win_schtask"
	Name       string `json:"name"`
	Path       string `json:"path"`
	Target     string `json:"target"`
	SHA256     string `json:"sha256"`
	RiskScore  int    `json:"risk_score"`
	RiskReason string `json:"risk_reason,omitempty"`
}

type SecurityStats struct {
	ActiveTCPConnections int                 `json:"active_tcp_connections"`
	SynRecvConnections   int                 `json:"syn_recv_connections"`
	TimeWaitConnections  int                 `json:"time_wait_connections"`
	FailedAuthAttempts   int                 `json:"failed_auth_attempts"`
	Events               []SecurityEvent     `json:"events,omitempty"`
	ListeningPorts       []ListeningPortItem `json:"listening_ports,omitempty"`
	AuthLogins           []AuthLoginItem     `json:"auth_logins,omitempty"`
	FIMEvents            []FIMEventItem      `json:"fim_events,omitempty"`
	DNS                  *DNSServiceStats    `json:"dns,omitempty"`
	NetworkFlows         []NetworkFlowItem   `json:"network_flows,omitempty"`
	PersistenceEntries   []PersistenceEntry  `json:"persistence_entries,omitempty"`
}

type ThermalSensor struct {
	Name        string  `json:"name"`        // e.g. "CPU Package", "Core 0", "NVMe Samsung 980", "SATA sda", "GPU RTX 4080", "ACPI Zone"
	Type        string  `json:"type"`        // "cpu", "storage", "gpu", "motherboard", "system"
	Temperature float64 `json:"temperature"` // Celsius °C
	Critical    float64 `json:"critical,omitempty"`
}

type LagIndicator struct {
	Name     string `json:"name"`
	Reason   string `json:"reason"`
	Severity string `json:"severity"` // "warning", "critical", "info"
	Value    string `json:"value"`
}

type TelemetryPayload struct {
	Timestamp          time.Time            `json:"timestamp"`
	Node               NodeInfo             `json:"node"`
	System             SystemInfo           `json:"system"`
	CPU                CPUStats             `json:"cpu"`
	Memory             MemoryStats          `json:"memory"`
	Disks              []DiskMount          `json:"disks"`
	DiskHealth         []PhysicalDiskHealth `json:"disk_health,omitempty"`
	DiskIO             DiskIOStats          `json:"disk_io"`
	Network            []NetInterfaceStats  `json:"network"`
	Interfaces         []NetInterfaceDetail `json:"interfaces"`
	TotalNetRxBps      uint64               `json:"total_net_rx_bps"`
	TotalNetTxBps      uint64               `json:"total_net_tx_bps"`
	GPU                GPUStats             `json:"gpu"`
	Sensors            []ThermalSensor      `json:"sensors,omitempty"`
	LagIndicators      []LagIndicator       `json:"lag_indicators,omitempty"`
	TotalTempSizeBytes uint64               `json:"total_temp_size_bytes,omitempty"`
	Security           SecurityStats        `json:"security"`
	TopProcesses       []ProcessItem        `json:"top_processes"`
	NetworkFlows       []NetworkFlowItem    `json:"network_flows,omitempty"`
}

type RPCRequest struct {
	ID        string            `json:"id"`
	Command   string            `json:"command"` // "block_ip", "unblock_ip", "kill_process", "reboot", "ping"
	Arguments map[string]string `json:"arguments"`
}

type RPCResponse struct {
	ID      string `json:"id"`
	Success bool   `json:"success"`
	Output  string `json:"output"`
	Error   string `json:"error,omitempty"`
}
