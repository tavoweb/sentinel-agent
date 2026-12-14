package terminal

import (
	"io"
	"sync"
)

type Session interface {
	io.ReadWriteCloser
	Resize(rows, cols uint16) error
	IsAlive() bool
}

type Manager struct {
	sessions map[string]Session
	mu       sync.Mutex
}

var DefaultManager = &Manager{
	sessions: make(map[string]Session),
}

func (m *Manager) Add(id string, sess Session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[id] = sess
}

func (m *Manager) Get(id string) Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[id]
}

func (m *Manager) Remove(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sess, exists := m.sessions[id]; exists {
		_ = sess.Close()
		delete(m.sessions, id)
	}
}
