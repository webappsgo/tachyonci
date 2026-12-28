package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type healthBuffer struct {
	path string
	max  int
	mu   sync.Mutex
}

func newHealthBuffer(dataDir string, max int) *healthBuffer {
	return &healthBuffer{path: filepath.Join(dataDir, "agent", "buffer.jsonl"), max: max}
}

func (b *healthBuffer) append(entry AgentHealth) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max < 1 {
		return errors.New("health buffer capacity must be positive")
	}
	if err := os.MkdirAll(filepath.Dir(b.path), 0o700); err != nil {
		return err
	}
	data, err := os.ReadFile(b.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	lines := nonemptyLines(string(data))
	encoded, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	lines = append(lines, string(encoded))
	if len(lines) > b.max {
		lines = lines[len(lines)-b.max:]
	}
	return writePrivate(b.path, []byte(strings.Join(lines, "\n")+"\n"))
}

func (b *healthBuffer) pending() ([]AgentHealth, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, err := os.ReadFile(b.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []AgentHealth
	for _, line := range nonemptyLines(string(data)) {
		var entry AgentHealth
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, errors.New("offline health buffer contains invalid data")
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func (b *healthBuffer) removeFirst(count int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, err := os.ReadFile(b.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	lines := nonemptyLines(string(data))
	if count >= len(lines) {
		return os.Remove(b.path)
	}
	return writePrivate(b.path, []byte(strings.Join(lines[count:], "\n")+"\n"))
}

func nonemptyLines(content string) []string {
	var lines []string
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines
}
