//go:build windows
// +build windows

package terminal

import (
	"io"
	"os/exec"
	"sync"
	"time"
)

type WindowsSession struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	stdout  io.ReadCloser
	outChan chan []byte
	closed  chan struct{}
	mu      sync.Mutex
}

func (s *WindowsSession) Read(p []byte) (n int, err error) {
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

func (s *WindowsSession) Write(p []byte) (n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stdin == nil {
		return 0, io.ErrClosedPipe
	}
	return s.stdin.Write(p)
}

func (s *WindowsSession) Close() error {
	select {
	case <-s.closed:
	default:
		close(s.closed)
	}
	s.mu.Lock()
	if s.stdin != nil {
		_ = s.stdin.Close()
		s.stdin = nil
	}
	if s.stdout != nil {
		_ = s.stdout.Close()
		s.stdout = nil
	}
	s.mu.Unlock()

	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		_ = s.cmd.Wait()
	}
	return nil
}

func (s *WindowsSession) Resize(rows, cols uint16) error {
	return nil
}

func (s *WindowsSession) IsAlive() bool {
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
	// Try powershell.exe first, fallback to cmd.exe
	shell := "powershell.exe"
	cmd := exec.Command(shell, "-NoLogo", "-NoExit")

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, err
	}

	sess := &WindowsSession{
		cmd:     cmd,
		stdin:   stdin,
		stdout:  stdout,
		outChan: make(chan []byte, 500),
		closed:  make(chan struct{}),
	}

	// Drain stdout in background
	go func() {
		defer close(sess.outChan)
		buf := make([]byte, 4096)
		for {
			select {
			case <-sess.closed:
				return
			default:
			}

			n, err := stdout.Read(buf)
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
				// If channel is full, drop oldest chunk to prevent blocking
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
