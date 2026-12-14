//go:build linux || darwin
// +build linux darwin

package terminal

import (
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/creack/pty"
)

type LinuxPTYSession struct {
	ptmx    *os.File
	cmd     *exec.Cmd
	outChan chan []byte
	closed  chan struct{}
}

func (s *LinuxPTYSession) Read(p []byte) (n int, err error) {
	select {
	case data, ok := <-s.outChan:
		if !ok {
			return 0, io.EOF
		}
		n = copy(p, data)
		return n, nil
	case <-s.closed:
		return 0, io.EOF
	case <-time.After(60 * time.Millisecond):
		return 0, nil
	}
}

func (s *LinuxPTYSession) Write(p []byte) (n int, err error) {
	if s.ptmx == nil {
		return 0, io.ErrClosedPipe
	}
	return s.ptmx.Write(p)
}

func (s *LinuxPTYSession) Close() error {
	select {
	case <-s.closed:
	default:
		close(s.closed)
	}
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Signal(syscall.SIGKILL)
		_ = s.cmd.Wait()
	}
	if s.ptmx != nil {
		return s.ptmx.Close()
	}
	return nil
}

func (s *LinuxPTYSession) Resize(rows, cols uint16) error {
	if s.ptmx == nil {
		return nil
	}
	return pty.Setsize(s.ptmx, &pty.Winsize{
		Rows: rows,
		Cols: cols,
	})
}

func (s *LinuxPTYSession) IsAlive() bool {
	select {
	case <-s.closed:
		return false
	default:
	}
	if s.cmd != nil && s.cmd.Process != nil && s.cmd.ProcessState == nil {
		return true
	}
	return false
}

func StartShell(rows, cols uint16) (Session, error) {
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/bash"
	}
	if _, err := os.Stat(shell); err != nil {
		shell = "/bin/sh"
	}

	cmd := exec.Command(shell)
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")

	ws := &pty.Winsize{
		Rows: rows,
		Cols: cols,
	}
	if ws.Rows == 0 {
		ws.Rows = 24
	}
	if ws.Cols == 0 {
		ws.Cols = 80
	}

	ptmx, err := pty.StartWithSize(cmd, ws)
	if err != nil {
		return nil, err
	}

	sess := &LinuxPTYSession{
		ptmx:    ptmx,
		cmd:     cmd,
		outChan: make(chan []byte, 500),
		closed:  make(chan struct{}),
	}

	// Background reader to continuously drain PTY into buffer channel
	go func() {
		defer close(sess.outChan)
		buf := make([]byte, 4096)
		for {
			select {
			case <-sess.closed:
				return
			default:
			}

			n, err := ptmx.Read(buf)
			if err != nil || n == 0 {
				return
			}
			chunk := make([]byte, n)
			copy(chunk, buf[:n])

			select {
			case sess.outChan <- chunk:
			case <-sess.closed:
				return
			default:
				// If channel is full, drop oldest chunk to prevent blocking PTY
				select {
				case <-sess.outChan:
				default:
				}
				select {
				case sess.outChan <- chunk:
				default:
				}
			}
		}
	}()

	return sess, nil
}
