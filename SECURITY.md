# Security Policy

## Reporting a Vulnerability
If you discover a security vulnerability in Sentinel Agent, please open a private security advisory on GitHub or contact the repository maintainers directly. We aim to acknowledge reports within 48 hours and release fixes promptly.

## Binary Integrity & Code Signing
- Every official Windows release binary (`monitor-agent-windows-amd64.exe`) is built exclusively by GitHub Actions from tagged commits in this repository.
- Official Windows binaries are Authenticode-signed via [SignPath Foundation](https://signpath.org/) and accompanied by `SHA256SUMS.txt` in each GitHub Release.
- Never run unsigned binaries claiming to be official releases.
