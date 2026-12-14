# Sentinel Agent — Lightweight Multi-OS Telemetry & Infrastructure Agent

**Sentinel Agent** is a lightweight, zero-dependency, open-source Go (`CGO_ENABLED=0`) system telemetry, security monitoring, and remote administration agent for **Linux**, **Windows**, and **macOS**.

## Features
- **System Telemetry**: CPU, RAM, disk I/O, S.M.A.R.T. health, temperatures, and network interface statistics.
- **Process & Network Flow Auditing**: Socket-to-process mapping, parent process lineage, and active listening port inventory.
- **Security & EDR Sensors**: File Integrity Monitoring (FIM), auto-start persistence monitoring (systemd, cron, Windows Run keys, Scheduled Tasks), and firewall integration.
- **Low-Latency Remote Administration**: Reverse WebSocket tunnel (no inbound ports required), Web Shell, and binary push remote desktop streaming.
- **Static Single-Binary Distribution**: Compiled with `CGO_ENABLED=0` for zero runtime library dependencies across all Linux distributions and Windows 10/11.

## Building from Source

```bash
# Linux (amd64)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -trimpath -o dist/monitor-agent-linux-amd64 ./cmd/main.go

# Windows (amd64)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -trimpath -o dist/monitor-agent-windows-amd64.exe ./cmd/main.go
```

## Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

- **Build & Signing**: All official Windows release binaries are built reproducibly via GitHub Actions directly from this public repository and submitted to SignPath Foundation for Authenticode signing.
- **Roles**:
  - **Committers & Reviewers**: Repository maintainers listed in GitHub contributors.
  - **Approvers**: Designated project maintainers approving release tags before signing.
- **Privacy**: This program collects system telemetry and transmits it only to the self-hosted monitoring server explicitly configured by the system administrator (`-server` flag / local `config.json`). No telemetry is sent to third parties.

## License
Distributed under the [MIT License](LICENSE).
