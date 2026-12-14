package rpc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// ============================================================================
// 1. REMOTE FILE MANAGER & FILE DROP
// ============================================================================

type FsBookmark struct {
	Label string `json:"label"`
	Path  string `json:"path"`
	Kind  string `json:"kind"` // "drive", "desktop", "downloads", "documents", "root"
}

type FsEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	IsDir   bool      `json:"is_dir"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
	Mode    string    `json:"mode"`
	Ext     string    `json:"ext"`
}

type FsListResponse struct {
	CurrentPath string       `json:"current_path"`
	ParentPath  string       `json:"parent_path"`
	OSType      string       `json:"os_type"`
	Bookmarks   []FsBookmark `json:"bookmarks"`
	Entries     []FsEntry    `json:"entries"`
}

// resolvePrimaryUserDir finds the primary human user profile directory on Windows (C:\Users\<Name>) or Linux
func resolvePrimaryUserDir() string {
	if runtime.GOOS == "windows" {
		usersDir := `C:\Users`
		entries, err := os.ReadDir(usersDir)
		if err == nil {
			skipNames := map[string]bool{
				"public": true, "default": true, "default user": true,
				"all users": true, "defaultapppool": true,
			}
			var bestPath string
			var bestMod time.Time
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				lower := strings.ToLower(e.Name())
				if skipNames[lower] || strings.HasPrefix(lower, "temp") {
					continue
				}
				full := filepath.Join(usersDir, e.Name())
				desk := filepath.Join(full, "Desktop")
				if info, serr := os.Stat(desk); serr == nil {
					if bestPath == "" || info.ModTime().After(bestMod) {
						bestPath = full
						bestMod = info.ModTime()
					}
				}
			}
			if bestPath != "" {
				return bestPath
			}
		}
		return `C:\`
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home
	}
	return "/root"
}

func getFsBookmarks() []FsBookmark {
	bookmarks := make([]FsBookmark, 0)
	userDir := resolvePrimaryUserDir()

	if runtime.GOOS == "windows" {
		if userDir != "" && userDir != `C:\` {
			userName := filepath.Base(userDir)
			desk := filepath.Join(userDir, "Desktop")
			if _, err := os.Stat(desk); err == nil {
				bookmarks = append(bookmarks, FsBookmark{
					Label: fmt.Sprintf("Darbalaukis (%s)", userName),
					Path:  desk,
					Kind:  "desktop",
				})
			}
			dl := filepath.Join(userDir, "Downloads")
			if _, err := os.Stat(dl); err == nil {
				bookmarks = append(bookmarks, FsBookmark{
					Label: fmt.Sprintf("Atsisiuntimai (%s)", userName),
					Path:  dl,
					Kind:  "downloads",
				})
			}
			docs := filepath.Join(userDir, "Documents")
			if _, err := os.Stat(docs); err == nil {
				bookmarks = append(bookmarks, FsBookmark{
					Label: fmt.Sprintf("Dokumentai (%s)", userName),
					Path:  docs,
					Kind:  "documents",
				})
			}
		}

		// Enumerate available drive letters A-Z
		for c := 'C'; c <= 'Z'; c++ {
			drive := fmt.Sprintf("%c:\\", c)
			if _, err := os.Stat(drive); err == nil {
				bookmarks = append(bookmarks, FsBookmark{
					Label: fmt.Sprintf("Diskas %c:", c),
					Path:  drive,
					Kind:  "drive",
				})
			}
		}
		bookmarks = append(bookmarks, FsBookmark{
			Label: "Temp (C:\\Windows\\Temp)",
			Path:  `C:\Windows\Temp`,
			Kind:  "root",
		})
	} else {
		bookmarks = append(bookmarks,
			FsBookmark{Label: "Šakninis (/)", Path: "/", Kind: "root"},
			FsBookmark{Label: "Namų katalogas (" + userDir + ")", Path: userDir, Kind: "desktop"},
			FsBookmark{Label: "Svetainės (/var/www)", Path: "/var/www", Kind: "documents"},
			FsBookmark{Label: "Konfigūracija (/etc)", Path: "/etc", Kind: "root"},
			FsBookmark{Label: "Laikini (/tmp)", Path: "/tmp", Kind: "downloads"},
		)
	}
	return bookmarks
}

func resolveShortcutPath(reqPath string) string {
	trimmed := strings.TrimSpace(reqPath)
	lower := strings.ToLower(trimmed)
	userDir := resolvePrimaryUserDir()

	switch lower {
	case "", "default", "home":
		if runtime.GOOS == "windows" {
			desk := filepath.Join(userDir, "Desktop")
			if _, err := os.Stat(desk); err == nil {
				return desk
			}
			return `C:\`
		}
		return userDir
	case "desktop":
		if runtime.GOOS == "windows" {
			return filepath.Join(userDir, "Desktop")
		}
		return userDir
	case "downloads":
		if runtime.GOOS == "windows" {
			return filepath.Join(userDir, "Downloads")
		}
		return "/tmp"
	case "documents":
		if runtime.GOOS == "windows" {
			return filepath.Join(userDir, "Documents")
		}
		return "/var/www"
	}
	return filepath.Clean(trimmed)
}

func handleFsList(reqPath string) (string, error) {
	targetPath := resolveShortcutPath(reqPath)
	if runtime.GOOS == "windows" && len(targetPath) == 2 && targetPath[1] == ':' {
		targetPath += `\`
	}

	dirEntries, err := os.ReadDir(targetPath)
	if err != nil {
		return "", fmt.Errorf("nepavyko atidaryti katalogo %s: %w", targetPath, err)
	}

	entries := make([]FsEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		info, ierr := de.Info()
		var size int64
		var modTime time.Time
		var modeStr string
		if ierr == nil && info != nil {
			size = info.Size()
			modTime = info.ModTime()
			modeStr = info.Mode().String()
		}
		fullPath := filepath.Join(targetPath, de.Name())
		ext := ""
		if !de.IsDir() {
			ext = strings.ToLower(strings.TrimPrefix(filepath.Ext(de.Name()), "."))
		}
		entries = append(entries, FsEntry{
			Name:    de.Name(),
			Path:    fullPath,
			IsDir:   de.IsDir(),
			Size:    size,
			ModTime: modTime,
			Mode:    modeStr,
			Ext:     ext,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})

	parent := filepath.Dir(targetPath)
	if parent == targetPath {
		parent = ""
	}

	resp := FsListResponse{
		CurrentPath: targetPath,
		ParentPath:  parent,
		OSType:      runtime.GOOS,
		Bookmarks:   getFsBookmarks(),
		Entries:     entries,
	}
	b, _ := json.Marshal(resp)
	return string(b), nil
}

func handleFsReadText(filePath string) (string, error) {
	target := strings.TrimSpace(filePath)
	if target == "" {
		return "", fmt.Errorf("nenurodytas failo kelias")
	}
	info, err := os.Stat(target)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("%s yra katalogas", target)
	}
	if info.Size() > 2*1024*1024 {
		return "", fmt.Errorf("failas per didelis tekstiniam redagavimui (%d KB > 2048 KB)", info.Size()/1024)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return "", err
	}
	out, _ := json.Marshal(map[string]interface{}{
		"path":    target,
		"name":    filepath.Base(target),
		"size":    info.Size(),
		"content": string(data),
	})
	return string(out), nil
}

func handleFsWriteText(filePath, content string) (string, error) {
	target := strings.TrimSpace(filePath)
	if target == "" {
		return "", fmt.Errorf("nenurodytas failo kelias")
	}
	if err := os.WriteFile(target, []byte(content), 0644); err != nil {
		return "", fmt.Errorf("nepavyko išsaugoti failo %s: %w", target, err)
	}
	return fmt.Sprintf("Failas %s sėkmingai išsaugotas (%d B)", filepath.Base(target), len(content)), nil
}

func handleFsUpload(dirOrTarget, filename, b64Data, appendFlag string) (string, error) {
	if strings.TrimSpace(filename) == "" {
		return "", fmt.Errorf("nenurodytas failo pavadinimas")
	}
	targetDir := resolveShortcutPath(dirOrTarget)
	_ = os.MkdirAll(targetDir, 0755)

	cleanName := filepath.Base(strings.TrimSpace(filename))
	destPath := filepath.Join(targetDir, cleanName)

	raw, err := base64.StdEncoding.DecodeString(b64Data)
	if err != nil {
		return "", fmt.Errorf("neteisingas base64 formatas: %w", err)
	}

	flags := os.O_CREATE | os.O_WRONLY
	if strings.EqualFold(appendFlag, "true") || appendFlag == "1" {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}

	f, err := os.OpenFile(destPath, flags, 0644)
	if err != nil {
		return "", fmt.Errorf("nepavyko sukurti failo %s: %w", destPath, err)
	}
	defer f.Close()

	if _, err := f.Write(raw); err != nil {
		return "", fmt.Errorf("nepavyko įrašyti į failą %s: %w", destPath, err)
	}

	out, _ := json.Marshal(map[string]interface{}{
		"path":    destPath,
		"name":    cleanName,
		"written": len(raw),
		"message": fmt.Sprintf("Failas įkeltas į %s", destPath),
	})
	return string(out), nil
}

func handleFsDownload(filePath string) (string, error) {
	target := strings.TrimSpace(filePath)
	info, err := os.Stat(target)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("negalima tiesiogiai atsisiųsti katalogo")
	}
	if info.Size() > 35*1024*1024 {
		return "", fmt.Errorf("failas per didelis tiesioginiam RPC perdavimui (%d MB > 35 MB)", info.Size()/(1024*1024))
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return "", err
	}
	out, _ := json.Marshal(map[string]interface{}{
		"filename":       filepath.Base(target),
		"path":           target,
		"size":           info.Size(),
		"content_base64": base64.StdEncoding.EncodeToString(data),
	})
	return string(out), nil
}

func handleFsMkdir(dirPath string) (string, error) {
	target := strings.TrimSpace(dirPath)
	if target == "" {
		return "", fmt.Errorf("nenurodytas katalogo kelias")
	}
	if err := os.MkdirAll(target, 0755); err != nil {
		return "", err
	}
	return fmt.Sprintf("Katalogas %s sukurtas", target), nil
}

func handleFsDelete(targetPath string) (string, error) {
	target := filepath.Clean(strings.TrimSpace(targetPath))
	if target == "" || target == "/" || target == `C:\` || target == `C:` {
		return "", fmt.Errorf("draudžiama ištrinti šakninį diską")
	}
	if err := os.RemoveAll(target); err != nil {
		return "", err
	}
	return fmt.Sprintf("Pašalinta: %s", target), nil
}

func handleFsRename(oldPath, newPath string) (string, error) {
	o := strings.TrimSpace(oldPath)
	n := strings.TrimSpace(newPath)
	if o == "" || n == "" {
		return "", fmt.Errorf("nurodykite seną ir naują kelią")
	}
	if err := os.Rename(o, n); err != nil {
		return "", err
	}
	return fmt.Sprintf("Pervadinta į %s", filepath.Base(n)), nil
}

// ============================================================================
// 2. SILENT SOFTWARE INSTALLER & UNINSTALLER
// ============================================================================

type InstalledSoftwareItem struct {
	Name                 string `json:"name"`
	Version              string `json:"version"`
	Publisher            string `json:"publisher"`
	InstallDate          string `json:"install_date"`
	UninstallString      string `json:"uninstall_string"`
	QuietUninstallString string `json:"quiet_uninstall_string"`
}

func runPowerShellJSON(script string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	fullScript := "$OutputEncoding = [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + script
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-Command", fullScript)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func handleSoftwareList() (string, error) {
	if runtime.GOOS == "windows" {
		psScript := `
$paths = @(
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object {
  $paths += "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
}
$items = Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName } |
  Select-Object @{N='name';E={[string]$_.DisplayName}},
                @{N='version';E={[string]$_.DisplayVersion}},
                @{N='publisher';E={[string]$_.Publisher}},
                @{N='install_date';E={[string]$_.InstallDate}},
                @{N='uninstall_string';E={[string]$_.UninstallString}},
                @{N='quiet_uninstall_string';E={[string]$_.QuietUninstallString}}
$dedup = @{}
foreach ($i in $items) {
  $k = $i.name.Trim()
  if ($k -and -not $dedup.ContainsKey($k)) {
    $dedup[$k] = $i
  }
}
$res = @($dedup.Values | Sort-Object name)
if ($res.Count -eq 0) { Write-Output '[]' } else { $res | ConvertTo-Json -Compress -Depth 3 }
`
		out, err := runPowerShellJSON(psScript, 30*time.Second)
		if err != nil && out == "" {
			return "[]", err
		}
		if strings.HasPrefix(out, "{") {
			out = "[" + out + "]"
		}
		return out, nil
	}

	// Linux package list via dpkg-query or rpm
	var items []InstalledSoftwareItem
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		out, _ := exec.Command("dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n").Output()
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.Split(line, "\t")
			if len(parts) >= 2 && strings.TrimSpace(parts[0]) != "" {
				pub := ""
				if len(parts) >= 3 {
					pub = parts[2]
				}
				items = append(items, InstalledSoftwareItem{
					Name:            parts[0],
					Version:         parts[1],
					Publisher:       pub,
					UninstallString: parts[0],
				})
			}
		}
	} else if _, err := exec.LookPath("rpm"); err == nil {
		out, _ := exec.Command("rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n").Output()
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.Split(line, "\t")
			if len(parts) >= 2 && strings.TrimSpace(parts[0]) != "" {
				pub := ""
				if len(parts) >= 3 {
					pub = parts[2]
				}
				items = append(items, InstalledSoftwareItem{
					Name:            parts[0],
					Version:         parts[1],
					Publisher:       pub,
					UninstallString: parts[0],
				})
			}
		}
	}
	b, _ := json.Marshal(items)
	return string(b), nil
}

func handleSoftwareUninstall(name, uninstallStr, quietUninstallStr string) (string, error) {
	if runtime.GOOS != "windows" {
		pkg := strings.TrimSpace(name)
		if pkg == "" {
			pkg = strings.TrimSpace(uninstallStr)
		}
		if pkg == "" {
			return "", fmt.Errorf("nenurodytas paketo pavadinimas")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if _, err := exec.LookPath("apt-get"); err == nil {
			cmd := exec.CommandContext(ctx, "apt-get", "remove", "-y", pkg)
			cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		cmd := exec.CommandContext(ctx, "yum", "remove", "-y", pkg)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	psScript := fmt.Sprintf(`
$name = %s
$uStr = %s
$qStr = %s

# 1. Try QuietUninstallString first if available
if ($qStr -and $qStr.Trim().Length -gt 0) {
  $p = Start-Process -FilePath "cmd.exe" -ArgumentList "/c $qStr" -Wait -PassThru -WindowStyle Hidden
  Write-Output "Tylus išdiegimas įvykdytas (ExitCode: $($p.ExitCode))"
  exit 0
}

# 2. Check if MSI GUID is present in UninstallString
if ($uStr -match '(\{[0-9A-Fa-f\-]{36}\})') {
  $guid = $matches[1]
  $p = Start-Process -FilePath "msiexec.exe" -ArgumentList "/x $guid /qn /norestart" -Wait -PassThru -WindowStyle Hidden
  Write-Output "MSI paketas $guid tyliai pašalintas (ExitCode: $($p.ExitCode))"
  exit 0
}

# 3. Try winget uninstall if available
$wingetPath = Get-Command winget.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $wingetPath) {
  $found = Get-ChildItem "C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if ($found) { $wingetPath = $found.FullName }
}
if ($wingetPath -and $name) {
  $p = Start-Process -FilePath $wingetPath -ArgumentList "uninstall --name \"$name\" --silent --accept-source-agreements --disable-interactivity" -Wait -PassThru -WindowStyle Hidden
  if ($p.ExitCode -eq 0) {
    Write-Output "Pašalinta per Winget: $name"
    exit 0
  }
}

# 4. Fallback to UninstallString with silent flags
if ($uStr) {
  $cmdLine = "$uStr /S /silent /verysilent /qn /norestart"
  $p = Start-Process -FilePath "cmd.exe" -ArgumentList "/c $cmdLine" -Wait -PassThru -WindowStyle Hidden
  Write-Output "Išdiegimo komanda paleista (ExitCode: $($p.ExitCode))"
  exit 0
}
throw "Nerasta išdiegimo komanda programai $name"
`, psQuote(name), psQuote(uninstallStr), psQuote(quietUninstallStr))

	out, err := runPowerShellJSON(psScript, 180*time.Second)
	if err != nil {
		return out, fmt.Errorf("%v (%s)", err, out)
	}
	return out, nil
}

// Fallback direct download URLs for common Windows packages when winget is unavailable on workstation
var fallbackSilentInstallers = map[string]struct {
	URL  string
	Type string // "msi" or "exe"
	Args string
}{
	"Google.Chrome": {
		URL:  "https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi",
		Type: "msi",
		Args: "/qn /norestart",
	},
	"Mozilla.Firefox": {
		URL:  "https://download.mozilla.org/?product=firefox-msi-latest-ssl&os=win64&lang=lt",
		Type: "msi",
		Args: "/qn /norestart",
	},
	"7zip.7zip": {
		URL:  "https://www.7-zip.org/a/7z2408-x64.msi",
		Type: "msi",
		Args: "/qn /norestart",
	},
	"AnyDeskSoftwareGmbH.AnyDesk": {
		URL:  "https://download.anydesk.com/AnyDesk.exe",
		Type: "exe",
		Args: `--install "C:\Program Files (x86)\AnyDesk" --start-with-win --silent`,
	},
	"Notepad++.Notepad++": {
		URL:  "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.6.9/npp.8.6.9.Installer.x64.exe",
		Type: "exe",
		Args: "/S",
	},
	"VideoLAN.VLC": {
		URL:  "https://get.videolan.org/vlc/3.0.21/win64/vlc-3.0.21-win64.msi",
		Type: "msi",
		Args: "/qn /norestart",
	},
}

func handleSoftwareInstall(packageID, customPath, customArgs string) (string, error) {
	pkgID := strings.TrimSpace(packageID)
	cPath := strings.TrimSpace(customPath)
	cArgs := strings.TrimSpace(customArgs)

	if runtime.GOOS != "windows" {
		targetPkg := pkgID
		if targetPkg == "" {
			targetPkg = cPath
		}
		ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
		defer cancel()
		if _, err := exec.LookPath("apt-get"); err == nil {
			cmd := exec.CommandContext(ctx, "apt-get", "install", "-y", targetPkg)
			cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		cmd := exec.CommandContext(ctx, "yum", "install", "-y", targetPkg)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// Case 1: Custom uploaded file on disk (.msi, .exe, .ps1)
	if cPath != "" {
		lower := strings.ToLower(cPath)
		var psCmd string
		if strings.HasSuffix(lower, ".msi") {
			args := "/qn /norestart"
			if cArgs != "" {
				args = cArgs
			}
			psCmd = fmt.Sprintf(`$p = Start-Process -FilePath "msiexec.exe" -ArgumentList '/i "%s" %s' -Wait -PassThru -WindowStyle Hidden; Write-Output "MSI paketas įdiegtas (ExitCode: $($p.ExitCode))"`, cPath, args)
		} else if strings.HasSuffix(lower, ".ps1") {
			psCmd = fmt.Sprintf(`& "%s" %s; Write-Output "PowerShell skriptas įvykdytas"`, cPath, cArgs)
		} else {
			args := "/S"
			if cArgs != "" {
				args = cArgs
			}
			psCmd = fmt.Sprintf(`$p = Start-Process -FilePath "%s" -ArgumentList '%s' -Wait -PassThru -WindowStyle Hidden; Write-Output "Vykdomasis failas įdiegtas (ExitCode: $($p.ExitCode))"`, cPath, args)
		}
		return runPowerShellJSON(psCmd, 240*time.Second)
	}

	if pkgID == "" {
		return "", fmt.Errorf("nenurodytas programos ID arba failo kelias")
	}

	// Case 2: Try Winget first
	wingetScript := fmt.Sprintf(`
$wingetPath = Get-Command winget.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $wingetPath) {
  $found = Get-ChildItem "C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if ($found) { $wingetPath = $found.FullName }
}
if ($wingetPath) {
  $out = & $wingetPath install --id %s -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity 2>&1 | Out-String
  if ($LASTEXITCODE -eq 0 -or $out -match 'Successfully installed' -or $out -match 'already installed') {
    Write-Output "Sėkmingai įdiegta per Winget: %s"
    exit 0
  }
}
exit 1
`, psQuote(pkgID), pkgID)

	out, err := runPowerShellJSON(wingetScript, 240*time.Second)
	if err == nil && strings.Contains(out, "Sėkmingai") {
		return out, nil
	}

	// Case 3: Direct Fallback Installer if available
	if fb, ok := fallbackSilentInstallers[pkgID]; ok {
		ext := ".exe"
		if fb.Type == "msi" {
			ext = ".msi"
		}
		tmpFile := filepath.Join(os.TempDir(), "sentinel_pkg_"+strings.ReplaceAll(pkgID, ".", "_")+ext)
		if derr := downloadFileHTTP(fb.URL, tmpFile); derr == nil {
			defer os.Remove(tmpFile)
			return handleSoftwareInstall("", tmpFile, fb.Args)
		}
	}

	return out, fmt.Errorf("nepavyko įdiegti %s (patikrinkite interneto ryšį arba Winget prieinamumą): %s", pkgID, out)
}

func downloadFileHTTP(urlStr, destPath string) error {
	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Get(urlStr)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	return err
}

// ============================================================================
// 3. PRINTERS, PRINT SPOOLER, MAPPED SMB DRIVES & USB PERIPHERALS
// ============================================================================

type PrinterItem struct {
	Name       string `json:"name"`
	DriverName string `json:"driver_name"`
	PortName   string `json:"port_name"`
	Status     string `json:"status"`
	IsDefault  bool   `json:"is_default"`
	IsShared   bool   `json:"is_shared"`
	JobCount   int    `json:"job_count"`
}

type NetworkDriveItem struct {
	DriveLetter string  `json:"drive_letter"`
	RemotePath  string  `json:"remote_path"`
	Status      string  `json:"status"`
	FreeGB      float64 `json:"free_gb"`
	TotalGB     float64 `json:"total_gb"`
}

type SmbShareItem struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Description string `json:"description"`
}

type UsbDeviceItem struct {
	Name         string `json:"name"`
	Category     string `json:"category"`
	Status       string `json:"status"`
	Manufacturer string `json:"manufacturer"`
	DeviceID     string `json:"device_id"`
}

type PeripheralsOverview struct {
	OSType        string             `json:"os_type"`
	SpoolerStatus string             `json:"spooler_status"`
	Printers      []PrinterItem      `json:"printers"`
	NetworkDrives []NetworkDriveItem `json:"network_drives"`
	SmbShares     []SmbShareItem     `json:"smb_shares"`
	UsbDevices    []UsbDeviceItem    `json:"usb_devices"`
}

func handlePeripheralsOverview() (string, error) {
	if runtime.GOOS == "windows" {
		psScript := `
$spooler = (Get-Service -Name Spooler -ErrorAction SilentlyContinue).Status.ToString()
if (-not $spooler) { $spooler = 'Unknown' }

$printers = @(Get-CimInstance -ClassName Win32_Printer -ErrorAction SilentlyContinue | ForEach-Object {
  $jobs = @(Get-PrintJob -PrinterName $_.Name -ErrorAction SilentlyContinue).Count
  [PSCustomObject]@{
    name = [string]$_.Name
    driver_name = [string]$_.DriverName
    port_name = [string]$_.PortName
    status = if ($_.WorkOffline) { 'Offline' } elseif ($_.PrinterStatus -eq 3) { 'Ready' } elseif ($_.PrinterStatus -eq 4) { 'Printing' } else { "Status ($($_.PrinterStatus))" }
    is_default = [bool]$_.Default
    is_shared = [bool]$_.Shared
    job_count = [int]$jobs
  }
})

$netDrives = @()
$seenDrives = @{}
Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType=4" -ErrorAction SilentlyContinue | ForEach-Object {
  $dl = [string]$_.DeviceID
  $seenDrives[$dl] = $true
  $netDrives += [PSCustomObject]@{
    drive_letter = $dl
    remote_path = [string]$_.ProviderName
    status = 'Connected'
    free_gb = [math]::Round(($_.FreeSpace / 1GB), 2)
    total_gb = [math]::Round(($_.Size / 1GB), 2)
  }
}

# Also inspect user hives HKU\*\Network\* for user-session mapped drives
Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object {
  $netKey = "Registry::$($_.Name)\Network"
  if (Test-Path $netKey) {
    Get-ChildItem $netKey -ErrorAction SilentlyContinue | ForEach-Object {
      $letter = "$($_.PSChildName.ToUpper()):"
      if (-not $seenDrives.ContainsKey($letter)) {
        $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        if ($props.RemotePath) {
          $seenDrives[$letter] = $true
          $netDrives += [PSCustomObject]@{
            drive_letter = $letter
            remote_path = [string]$props.RemotePath
            status = 'User Session (Persistent)'
            free_gb = 0
            total_gb = 0
          }
        }
      }
    }
  }
}

$shares = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '\$$' } | ForEach-Object {
  [PSCustomObject]@{
    name = [string]$_.Name
    path = [string]$_.Path
    description = [string]$_.Description
  }
})

$usb = @(Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction SilentlyContinue |
  Where-Object { ($_.PNPClass -in @('USB','Printer','Image','DiskDrive','WPD','Media','Bluetooth','Net','HIDClass')) -and $_.Name -and $_.Name -notmatch 'Root Hub|Host Controller|Composite Device|Generic USB Hub' } |
  Select-Object -First 40 | ForEach-Object {
    [PSCustomObject]@{
      name = [string]$_.Name
      category = [string]$_.PNPClass
      status = [string]$_.Status
      manufacturer = [string]$_.Manufacturer
      device_id = [string]$_.PNPDeviceID
    }
})

$result = [PSCustomObject]@{
  os_type = 'windows'
  spooler_status = $spooler
  printers = $printers
  network_drives = $netDrives
  smb_shares = $shares
  usb_devices = $usb
}
$result | ConvertTo-Json -Compress -Depth 4
`
		out, err := runPowerShellJSON(psScript, 25*time.Second)
		if err != nil && out == "" {
			return "", err
		}
		return out, nil
	}

	// Linux fallback
	ov := PeripheralsOverview{
		OSType:        "linux",
		SpoolerStatus: "CUPS",
		Printers:      []PrinterItem{},
		NetworkDrives: []NetworkDriveItem{},
		SmbShares:     []SmbShareItem{},
		UsbDevices:    []UsbDeviceItem{},
	}
	if out, err := exec.Command("df", "-h", "-t", "cifs", "-t", "nfs", "-t", "nfs4").Output(); err == nil {
		lines := strings.Split(string(out), "\n")
		for idx, l := range lines {
			if idx == 0 || strings.TrimSpace(l) == "" {
				continue
			}
			fields := strings.Fields(l)
			if len(fields) >= 6 {
				ov.NetworkDrives = append(ov.NetworkDrives, NetworkDriveItem{
					DriveLetter: fields[5],
					RemotePath:  fields[0],
					Status:      "Mounted (" + fields[4] + " used)",
				})
			}
		}
	}
	if out, err := exec.Command("lsusb").Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			l = strings.TrimSpace(l)
			if l != "" && !strings.Contains(l, "root hub") {
				ov.UsbDevices = append(ov.UsbDevices, UsbDeviceItem{
					Name:     l,
					Category: "USB",
					Status:   "OK",
				})
			}
		}
	}
	b, _ := json.Marshal(ov)
	return string(b), nil
}

func handleSpoolerReset() (string, error) {
	if runtime.GOOS == "windows" {
		psScript := `
Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 600
$spoolDir = "$env:SystemRoot\System32\spool\PRINTERS"
$removed = 0
if (Test-Path $spoolDir) {
  $files = Get-ChildItem -Path $spoolDir -File -ErrorAction SilentlyContinue
  $removed = $files.Count
  Remove-Item -Path "$spoolDir\*" -Force -ErrorAction SilentlyContinue
}
Start-Service -Name Spooler -ErrorAction Stop
Write-Output "Spausdinimo eilė išvalyta (pašalinta užstrigusių darbų: $removed) ir Print Spooler servisas sėkmingai perkrautas!"
`
		return runPowerShellJSON(psScript, 25*time.Second)
	}
	_, _ = exec.Command("cancel", "-a").CombinedOutput()
	_, err := exec.Command("systemctl", "restart", "--no-block", "cups").CombinedOutput()
	if err != nil {
		return "CUPS spausdinimo eilė išvalyta", nil
	}
	return "CUPS spausdinimo eilė išvalyta ir servisas perkrautas", nil
}

func handlePrinterAction(action, printerName, networkPath string) (string, error) {
	if runtime.GOOS != "windows" {
		return "", fmt.Errorf("ši spausdintuvo operacija palaikoma Windows sistemose")
	}

	act := strings.ToLower(strings.TrimSpace(action))
	switch act {
	case "set_default":
		ps := fmt.Sprintf(`(New-Object -ComObject WScript.Network).SetDefaultPrinter(%s); Write-Output "Numatytasis spausdintuvas nustatytas: %s"`, psQuote(printerName), printerName)
		return runPowerShellJSON(ps, 15*time.Second)
	case "clear_queue":
		ps := fmt.Sprintf(`Get-PrintJob -PrinterName %s -ErrorAction SilentlyContinue | Remove-PrintJob -ErrorAction SilentlyContinue; Write-Output "Spausdintuvo %s eilė išvalyta"`, psQuote(printerName), printerName)
		return runPowerShellJSON(ps, 15*time.Second)
	case "test_page":
		ps := fmt.Sprintf(`Invoke-CimMethod -InputObject (Get-CimInstance Win32_Printer -Filter "Name='%s'") -MethodName PrintTestPage | Out-Null; Write-Output "Bandomasis puslapis išsiųstas į %s"`, strings.ReplaceAll(printerName, `\`, `\\`), printerName)
		return runPowerShellJSON(ps, 15*time.Second)
	case "remove":
		ps := fmt.Sprintf(`Remove-Printer -Name %s -ErrorAction Stop; Write-Output "Spausdintuvas %s pašalintas"`, psQuote(printerName), printerName)
		return runPowerShellJSON(ps, 20*time.Second)
	case "add_network":
		pPath := strings.TrimSpace(networkPath)
		if pPath == "" {
			return "", fmt.Errorf("nurodykite tinklo spausdintuvo kelią (pvz., \\\\serveris\\spausdintuvas)")
		}
		ps := fmt.Sprintf(`Add-Printer -ConnectionName %s -ErrorAction Stop; Write-Output "Tinklo spausdintuvas %s prijungtas"`, psQuote(pPath), pPath)
		return runPowerShellJSON(ps, 30*time.Second)
	default:
		return "", fmt.Errorf("nežinomas veiksmas: %s", action)
	}
}

func handleSmbMount(driveLetter, remotePath, username, password string) (string, error) {
	letter := strings.ToUpper(strings.TrimSpace(driveLetter))
	if !strings.HasSuffix(letter, ":") {
		letter += ":"
	}
	unc := strings.TrimSpace(remotePath)
	if unc == "" {
		return "", fmt.Errorf("nurodykite tinklo kelią (pvz., \\\\192.168.1.10\\Dokumentai)")
	}

	if runtime.GOOS != "windows" {
		return "", fmt.Errorf("SMB diskų raidžių priskyrimas (Z:, X:) skirtas Windows mazgams")
	}

	psScript := fmt.Sprintf(`
$letter = %s
$unc = %s
$user = %s
$pass = %s

# 1. Remove existing mapping on this letter if any
net use $letter /delete /y 2>&1 | Out-Null

# 2. Map drive in system context and save credentials if provided
if ($user -and $pass) {
  $cmdOut = net use $letter $unc $pass /user:$user /persistent:yes 2>&1 | Out-String
} else {
  $cmdOut = net use $letter $unc /persistent:yes 2>&1 | Out-String
}

# 3. Also write persistent mapping into all active human user registry hives (HKU\*\Network\<Letter>) so Explorer shows it immediately
$driveChar = $letter.TrimEnd(':')
Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object {
  if ($_.Name -match 'S-1-5-21-\d+-\d+-\d+-\d+$') {
    $netRegPath = "Registry::$($_.Name)\Network\$driveChar"
    New-Item -Path $netRegPath -Force -ErrorAction SilentlyContinue | Out-Null
    New-ItemProperty -Path $netRegPath -Name 'RemotePath' -Value $unc -PropertyType String -Force -ErrorAction SilentlyContinue | Out-Null
    New-ItemProperty -Path $netRegPath -Name 'UserName' -Value $user -PropertyType String -Force -ErrorAction SilentlyContinue | Out-Null
    New-ItemProperty -Path $netRegPath -Name 'ProviderName' -Value 'Microsoft Windows Network' -PropertyType String -Force -ErrorAction SilentlyContinue | Out-Null
    New-ItemProperty -Path $netRegPath -Name 'ProviderType' -Value 0x00020000 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
    New-ItemProperty -Path $netRegPath -Name 'ConnectionType' -Value 1 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
    New-ItemProperty -Path $netRegPath -Name 'DeferFlags' -Value 4 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
  }
}

Write-Output "Tinklo diskas $letter -> $unc sėkmingai prijungtas!"
`, psQuote(letter), psQuote(unc), psQuote(username), psQuote(password))

	return runPowerShellJSON(psScript, 25*time.Second)
}

func handleSmbUnmount(driveLetter string) (string, error) {
	if runtime.GOOS != "windows" {
		return "", fmt.Errorf("palaikoma tik Windows sistemose")
	}
	letter := strings.ToUpper(strings.TrimSpace(driveLetter))
	if !strings.HasSuffix(letter, ":") {
		letter += ":"
	}
	driveChar := strings.TrimSuffix(letter, ":")

	psScript := fmt.Sprintf(`
net use %s /delete /y 2>&1 | Out-Null
Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object {
  $p = "Registry::$($_.Name)\Network\%s"
  if (Test-Path $p) { Remove-Item -Path $p -Recurse -Force -ErrorAction SilentlyContinue }
}
Write-Output "Tinklo diskas %s atjungtas"
`, letter, driveChar, letter)

	return runPowerShellJSON(psScript, 15*time.Second)
}

func handleFixWindowsSearch() (string, error) {
	if runtime.GOOS != "windows" {
		return "Ši funkcija skirta tik Windows darbo vietoms.", nil
	}

	psScript := `
$ErrorActionPreference = 'SilentlyContinue'

# 1. Ensure ctfmon.exe is registered at startup and started in active user session
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'ctfmon' -Value 'C:\Windows\System32\ctfmon.exe' -ErrorAction SilentlyContinue
Start-Process -FilePath 'C:\Windows\System32\ctfmon.exe' -ErrorAction SilentlyContinue

# Also trigger ctfmon in the interactive user's session via a temporary scheduled task
$interactiveUser = (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName
if ($interactiveUser) {
  & schtasks.exe /create /tn "SentinelFixCtfmon" /tr "C:\Windows\System32\ctfmon.exe" /sc once /st 00:00 /ru "$interactiveUser" /it /f 2>$null | Out-Null
  & schtasks.exe /run /tn "SentinelFixCtfmon" 2>$null | Out-Null
  Start-Sleep -Milliseconds 600
  & schtasks.exe /delete /tn "SentinelFixCtfmon" /f 2>$null | Out-Null
}

# 2. Restart frozen Windows Search UI / TextInputHost processes (Windows automatically respawns them)
Stop-Process -Name 'SearchHost', 'SearchApp', 'SearchUI', 'TextInputHost' -Force -ErrorAction SilentlyContinue

# 3. Ensure Windows Search (WSearch) service is running
Set-Service -Name 'WSearch' -StartupType Automatic -ErrorAction SilentlyContinue
Restart-Service -Name 'WSearch' -Force -ErrorAction SilentlyContinue

Write-Output "Windows paieška ir klaviatūros įvestis (ctfmon.exe, SearchHost, TextInputHost, WSearch) sėkmingai perkrauta ir atstatyta!"
`
	return runPowerShellJSON(psScript, 25*time.Second)
}

func psQuote(s string) string {
	escaped := strings.ReplaceAll(s, "'", "''")
	return "'" + escaped + "'"
}
