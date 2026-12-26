package telemetry_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
	"github.com/vpn-ztna/vpn-ztna/internal/telemetry"
)

func TestOCSFIdempotencyAndDiskBuffer(t *testing.T) {
	ctx := context.Background()
	bus := telemetry.NewMemoryBus()
	tid := uuid.New()

	ev := telemetry.NewOCSFEvent(tid, telemetry.EventPolicyDecision, time.Unix(1700000000, 0).UTC())
	ev.Actor = "alice@acme.com"
	ev.Verdict = "allow"
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}

	// Publishing the same idempotency key twice must deduplicate.
	if err := bus.Publish(ctx, tid, ev.Type, ev.EventID, raw); err != nil {
		t.Fatal(err)
	}
	if err := bus.Publish(ctx, tid, ev.Type, ev.EventID, raw); err != nil {
		t.Fatal(err)
	}
	if got := len(bus.Events()); got != 1 {
		t.Fatalf("expected 1 deduplicated event, got %d", got)
	}

	// Disk buffer persists across reopen and supports bounded batch ack.
	bufPath := filepath.Join(t.TempDir(), "flow-events.jsonl")
	buf, err := telemetry.NewDiskBuffer(bufPath, 2)
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"e1", "e2", "e3"} {
		if err := buf.Enqueue(&ztnav1.FlowEvent{
			EventId:         id,
			SourceNodeId:    "n1",
			DestinationPort: uint32(440 + i),
			Verdict:         "allow",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if buf.Len() != 2 {
		t.Fatalf("expected bounded buffer len 2, got %d", buf.Len())
	}

	reopened, err := telemetry.NewDiskBuffer(bufPath, 2)
	if err != nil {
		t.Fatal(err)
	}
	batch := reopened.PeekBatch(2)
	if len(batch) != 2 || batch[0].EventId != "e2" || batch[1].EventId != "e3" {
		t.Fatalf("unexpected persisted batch: %+v", batch)
	}
	if err := reopened.AckBatch(2); err != nil {
		t.Fatal(err)
	}
	if reopened.Len() != 0 {
		t.Fatalf("expected empty buffer after ack, got %d", reopened.Len())
	}
}
