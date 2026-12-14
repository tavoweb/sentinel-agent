//go:build !windows

package desktop

import (
	"bytes"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

func GetClipboardText() (string, error) {
	if runtime.GOOS == "darwin" {
		out, err := exec.Command("pbpaste").Output()
		return string(out), err
	}
	for _, cmdArgs := range [][]string{
		{"wl-paste", "--no-newline"},
		{"xclip", "-selection", "clipboard", "-o"},
		{"xsel", "--clipboard", "--output"},
	} {
		if path, err := exec.LookPath(cmdArgs[0]); err == nil {
			out, err := exec.Command(path, cmdArgs[1:]...).Output()
			if err == nil {
				return string(out), nil
			}
		}
	}
	return "", fmt.Errorf("no clipboard utility (wl-paste/xclip/xsel) found")
}

func SetClipboardText(text string) error {
	if runtime.GOOS == "darwin" {
		cmd := exec.Command("pbcopy")
		cmd.Stdin = strings.NewReader(text)
		return cmd.Run()
	}
	for _, cmdArgs := range [][]string{
		{"wl-copy"},
		{"xclip", "-selection", "clipboard"},
		{"xsel", "--clipboard", "--input"},
	} {
		if path, err := exec.LookPath(cmdArgs[0]); err == nil {
			cmd := exec.Command(path, cmdArgs[1:]...)
			cmd.Stdin = bytes.NewBufferString(text)
			if err := cmd.Run(); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("no clipboard utility (wl-copy/xclip/xsel) found")
}
