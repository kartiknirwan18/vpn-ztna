// Package telemetry implements OCSF-formatted security event schemas,
// transactional outbox publishing to NATS JetStream, disk-buffered flow event
// reporting, and the ReportEvents gRPC service.
package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
)

const OCSFVersion = "1.3.0"

// EventType enumerates OCSF event classes emitted by the control plane, agents, and proxies.
type EventType string

const (
	EventAuthentication  EventType = "authentication"
	EventEnrolment       EventType = "enrolment"
	EventPostureChange   EventType = "posture_change"
	EventPolicyDecision  EventType = "policy_decision"
	EventSessionStartEnd EventType = "session"
	EventNetworkFlow     EventType = "network_flow"
	EventAdminAction     EventType = "admin_action"
	EventMFA             EventType = "mfa"
)

// OCSFEvent is an Open Cybersecurity Schema Framework (OCSF) compliant event envelope.
type OCSFEvent struct {
	OCSFVersion string         `json:"ocsf_version"`
	EventID     string         `json:"event_id"`
	TenantID    string         `json:"tenant_id"`
	Type        EventType      `json:"type"`
	ClassUID    int            `json:"class_uid"`
	CategoryUID int            `json:"category_uid"`
	ActivityID  int            `json:"activity_id"`
	SeverityID  int            `json:"severity_id"`
	TimeUnix    int64          `json:"time"`
	Actor       string         `json:"actor,omitempty"`
	DeviceID    string         `json:"device_id,omitempty"`
	SrcIP       string         `json:"src_ip,omitempty"`
	DstIP       string         `json:"dst_ip,omitempty"`
	DstPort     uint32         `json:"dst_port,omitempty"`
	Protocol    string         `json:"protocol,omitempty"`
	Verdict     string         `json:"verdict,omitempty"`
	Reason      string         `json:"reason,omitempty"`
	BytesSent   uint64         `json:"bytes_sent,omitempty"`
	BytesRecv   uint64         `json:"bytes_recv,omitempty"`
	SNI         string         `json:"sni,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// NewOCSFEvent constructs an OCSF event with deterministic class/category mapping.
func NewOCSFEvent(tenantID uuid.UUID, typ EventType, now time.Time) OCSFEvent {
	classUID, catUID := ocsfIDs(typ)
	return OCSFEvent{
		OCSFVersion: OCSFVersion,
		EventID:     uuid.NewString(),
		TenantID:    tenantID.String(),
		Type:        typ,
		ClassUID:    classUID,
		CategoryUID: catUID,
		ActivityID:  1,
		SeverityID:  1,
		TimeUnix:    now.UTC().UnixMilli(),
	}
}

func ocsfIDs(typ EventType) (classUID, catUID int) {
	switch typ {
	case EventAuthentication, EventMFA:
		return 3002, 3 // Authentication / Identity & Access Management
	case EventEnrolment, EventPostureChange:
		return 3001, 3 // Account/Entity Change
	case EventPolicyDecision, EventAdminAction:
		return 3004, 3 // Authorize Session / Entity Management
	case EventSessionStartEnd, EventNetworkFlow:
		return 4001, 4 // Network Activity
	default:
		return 1001, 1
	}
}

// EventBus publishes serialized OCSF events with an idempotency key.
type EventBus interface {
	Publish(ctx context.Context, tenantID uuid.UUID, eventType EventType, idempotencyKey string, payload []byte) error
	Close() error
}

// NATSBus publishes OCSF events to NATS JetStream with MsgId deduplication.
type NATSBus struct {
	nc *nats.Conn
	js nats.JetStreamContext
}

// NewNATSBus connects to NATS, ensures the ZTNA_EVENTS stream exists, and returns a NATSBus.
func NewNATSBus(natsURL string) (*NATSBus, error) {
	nc, err := nats.Connect(natsURL, nats.Timeout(5*time.Second))
	if err != nil {
		return nil, fmt.Errorf("telemetry: connect nats: %w", err)
	}
	js, err := nc.JetStream()
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("telemetry: open jetstream: %w", err)
	}
	_, err = js.AddStream(&nats.StreamConfig{
		Name:       "ZTNA_EVENTS",
		Subjects:   []string{"ztna.events.>"},
		Duplicates: 5 * time.Minute,
	})
	if err != nil {
		// Stream may already exist with compatible settings.
		if _, infoErr := js.StreamInfo("ZTNA_EVENTS"); infoErr != nil {
			nc.Close()
			return nil, fmt.Errorf("telemetry: ensure stream: %w", err)
		}
	}
	return &NATSBus{nc: nc, js: js}, nil
}

func (b *NATSBus) Publish(ctx context.Context, tenantID uuid.UUID, eventType EventType, idempotencyKey string, payload []byte) error {
	subject := fmt.Sprintf("ztna.events.%s.%s", tenantID.String(), string(eventType))
	_, err := b.js.Publish(subject, payload, nats.MsgId(idempotencyKey), nats.Context(ctx))
	if err != nil {
		return fmt.Errorf("telemetry: jetstream publish: %w", err)
	}
	return nil
}

func (b *NATSBus) Close() error {
	b.nc.Close()
	return nil
}

// MemoryBus is an in-memory idempotent EventBus for unit and E2E tests.
type MemoryBus struct {
	mu     sync.Mutex
	seen   map[string]struct{}
	events []OCSFEvent
}

// NewMemoryBus creates a MemoryBus.
func NewMemoryBus() *MemoryBus {
	return &MemoryBus{
		seen: make(map[string]struct{}),
	}
}

func (m *MemoryBus) Publish(ctx context.Context, _ uuid.UUID, _ EventType, idempotencyKey string, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var ev OCSFEvent
	if err := json.Unmarshal(payload, &ev); err != nil {
		return fmt.Errorf("telemetry: decode OCSF event: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if idempotencyKey != "" {
		if _, dup := m.seen[idempotencyKey]; dup {
			return nil
		}
		m.seen[idempotencyKey] = struct{}{}
	}
	m.events = append(m.events, ev)
	return nil
}

// Events returns a snapshot of all deduplicated published events.
func (m *MemoryBus) Events() []OCSFEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]OCSFEvent, len(m.events))
	copy(out, m.events)
	return out
}

func (m *MemoryBus) Close() error { return nil }
