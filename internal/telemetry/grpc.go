package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
	"github.com/vpn-ztna/vpn-ztna/internal/clock"
)

// GRPCServer implements TelemetryService.ReportEvents.
type GRPCServer struct {
	ztnav1.UnimplementedTelemetryServiceServer
	bus   EventBus
	clock clock.Clock
}

// NewGRPCServer constructs a TelemetryService gRPC server publishing to bus.
func NewGRPCServer(bus EventBus, clk clock.Clock) *GRPCServer {
	if clk == nil {
		clk = clock.System()
	}
	return &GRPCServer{bus: bus, clock: clk}
}

// Emit publishes a structured OCSF event to the bus.
func (s *GRPCServer) Emit(ctx context.Context, ev OCSFEvent) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tid, err := uuid.Parse(ev.TenantID)
	if err != nil {
		return fmt.Errorf("telemetry: invalid tenant_id: %w", err)
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.bus.Publish(ctx, tid, ev.Type, ev.EventID, payload)
}

func (s *GRPCServer) ReportEvents(stream ztnav1.TelemetryService_ReportEventsServer) error {
	var accepted uint64
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&ztnav1.ReportEventsResponse{AcceptedCount: accepted})
		}
		if err != nil {
			return status.Errorf(codes.Internal, "recv flow events: %v", err)
		}
		for _, fe := range req.GetEvents() {
			if fe.GetEventId() == "" || fe.GetSourceNodeId() == "" {
				continue
			}
			tid, err := uuid.Parse(fe.GetEventType()) // optional tenant override fallback below
			_ = tid
			_ = err
			ev := OCSFEvent{
				OCSFVersion: OCSFVersion,
				EventID:     fe.GetEventId(),
				Type:        EventNetworkFlow,
				ClassUID:    4001,
				CategoryUID: 4,
				ActivityID:  1,
				SeverityID:  1,
				TimeUnix:    s.clock.Now().UnixMilli(),
				DeviceID:    fe.GetSourceNodeId(),
				DstIP:       fe.GetDestinationAddress(),
				DstPort:     fe.GetDestinationPort(),
				Protocol:    fe.GetProtocol(),
				Verdict:     fe.GetVerdict(),
				BytesSent:   fe.GetBytesSent(),
				BytesRecv:   fe.GetBytesReceived(),
				SNI:         fe.GetSni(),
				Metadata: map[string]any{
					"destination_node_id": fe.GetDestinationNodeId(),
				},
			}
			payload, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if err := s.bus.Publish(stream.Context(), uuid.Nil, EventNetworkFlow, ev.EventID, payload); err != nil {
				return status.Errorf(codes.Unavailable, "publish telemetry: %v", err)
			}
			accepted++
		}
	}
}
