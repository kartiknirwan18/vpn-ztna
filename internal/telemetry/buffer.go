package telemetry

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
)

// DiskBuffer persists pending FlowEvents to disk with 0600 permissions when the
// telemetry stream is offline, bounded by maxEvents.
type DiskBuffer struct {
	mu        sync.Mutex
	path      string
	maxEvents int
	events    []*ztnav1.FlowEvent
}

// NewDiskBuffer opens or initializes a bounded disk-backed flow event buffer.
func NewDiskBuffer(path string, maxEvents int) (*DiskBuffer, error) {
	if maxEvents <= 0 {
		maxEvents = 4096
	}
	b := &DiskBuffer{
		path:      path,
		maxEvents: maxEvents,
	}
	if err := b.load(); err != nil {
		return nil, err
	}
	return b, nil
}

// Enqueue appends an event (dropping oldest if full) and persists to disk (0600).
func (b *DiskBuffer) Enqueue(ev *ztnav1.FlowEvent) error {
	if ev == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.events) >= b.maxEvents {
		b.events = b.events[1:]
	}
	b.events = append(b.events, ev)
	return b.persistLocked()
}

// PeekBatch returns up to limit buffered events without removing them.
func (b *DiskBuffer) PeekBatch(limit int) []*ztnav1.FlowEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	if limit <= 0 || limit > len(b.events) {
		limit = len(b.events)
	}
	out := make([]*ztnav1.FlowEvent, limit)
	copy(out, b.events[:limit])
	return out
}

// AckBatch removes n delivered events and updates the disk file.
func (b *DiskBuffer) AckBatch(n int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n <= 0 {
		return nil
	}
	if n >= len(b.events) {
		b.events = nil
	} else {
		b.events = b.events[n:]
	}
	return b.persistLocked()
}

// Len returns the number of buffered events.
func (b *DiskBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.events)
}

func (b *DiskBuffer) load() error {
	f, err := os.Open(b.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("telemetry: open buffer %s: %w", b.path, err)
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev ztnav1.FlowEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if len(b.events) < b.maxEvents {
			b.events = append(b.events, &ev)
		}
	}
	return sc.Err()
}

func (b *DiskBuffer) persistLocked() error {
	if err := os.MkdirAll(filepath.Dir(b.path), 0o700); err != nil {
		return fmt.Errorf("telemetry: mkdir buffer dir: %w", err)
	}
	tmp := filepath.Clean(b.path + ".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- b.path is the configured local telemetry buffer path
	if err != nil {
		return fmt.Errorf("telemetry: open tmp buffer: %w", err)
	}
	w := bufio.NewWriter(f)
	for _, ev := range b.events {
		raw, err := json.Marshal(ev)
		if err != nil {
			_ = f.Close()
			return err
		}
		if _, err := w.Write(raw); err != nil {
			_ = f.Close()
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, b.path)
}
