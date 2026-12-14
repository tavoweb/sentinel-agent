//go:build !linux && !darwin && !windows
// +build !linux,!darwin,!windows

package terminal

import (
	"fmt"
)

func StartShell(rows, cols uint16) (Session, error) {
	return nil, fmt.Errorf("terminal not supported on this platform")
}
