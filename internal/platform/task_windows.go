//go:build windows

package platform

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
)

// EnsureScheduledTaskHealth verifies and updates the Windows Scheduled Task
// to remove the 72-hour execution limit, prevent battery shutdowns, and add a 5-minute watchdog repeat.
func EnsureScheduledTaskHealth(serverURL, token, nodeName, groupName, env string, tags []string) {
	go func() {
		// Delay slightly to let the agent process initialize smoothly
		time.Sleep(3 * time.Second)

		exePath, err := os.Executable()
		if err != nil || exePath == "" {
			return
		}

		installDir := filepath.Dir(exePath)
		xmlPath := filepath.Join(installDir, "task_service.xml")

		tagStr := strings.Join(tags, ",")
		taskParams := fmt.Sprintf("-server %q -token %q -name %q -group %q -env %q -tags %q",
			serverURL, token, nodeName, groupName, env, tagStr)

		taskXML := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Universal Infrastructure Monitor Agent Background Service</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
    <TimeTrigger>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <Repetition>
        <Interval>PT5M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <DisallowStartOnRemoteAppSession>false</DisallowStartOnRemoteAppSession>
    <UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>%s</Arguments>
    </Exec>
  </Actions>
</Task>`, exePath, taskParams)

		// Write UTF-16LE XML file WITH proper 0xFF 0xFE BOM so schtasks.exe never rejects it
		u16 := utf16.Encode([]rune(taskXML))
		b := make([]byte, 2+len(u16)*2)
		b[0] = 0xFF
		b[1] = 0xFE
		for i, u := range u16 {
			b[2+i*2] = byte(u)
			b[2+i*2+1] = byte(u >> 8)
		}

		if err := os.WriteFile(xmlPath, b, 0644); err != nil {
			return
		}

		cmd := exec.Command("schtasks.exe", "/create", "/tn", "MonitorAgentService", "/xml", xmlPath, "/f")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if out, err := cmd.CombinedOutput(); err == nil {
			log.Printf("[Agent/Platform] Windows Scheduled Task auto-repaired successfully: PT0S unlimited execution & 5m watchdog active.")
		} else {
			log.Printf("[Agent/Platform] Note: Scheduled Task update returned: %s (%v)", strings.TrimSpace(string(out)), err)
		}
	}()
}
