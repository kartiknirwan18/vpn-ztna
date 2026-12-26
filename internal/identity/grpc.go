package identity

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
)

// GRPCServer exposes EnrolService over gRPC.
type GRPCServer struct {
	ztnav1.UnimplementedEnrolServiceServer
	svc *Service
}

// NewGRPCServer wraps an identity Service as a gRPC EnrolServiceServer.
func NewGRPCServer(svc *Service) *GRPCServer {
	return &GRPCServer{svc: svc}
}

func (g *GRPCServer) Enrol(ctx context.Context, req *ztnav1.EnrolRequest) (*ztnav1.EnrolResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty request")
	}

	token := req.GetEnrolmentToken()
	if token == "" {
		return nil, status.Error(codes.Unauthenticated, "enrolment token required")
	}

	res, err := g.svc.EnrolByToken(ctx, EnrolInput{
		Token:          token,
		IdentityPubKey: req.GetIdentityPubkey(),
		WGPubKey:       req.GetWgPubkey(),
		Hostname:       req.GetHostname(),
		OS:             req.GetOs(),
		Signature:      req.GetSignature(),
	})
	if err != nil {
		return nil, mapGRPCError(err)
	}

	return &ztnav1.EnrolResponse{
		NodeId:               res.Node.ID.String(),
		TenantId:             res.Tenant.ID.String(),
		Name:                 res.Node.Name,
		OverlayIpv4:          res.Node.OverlayIP.String(),
		OverlayIpv6:          res.Node.OverlayIPv6.String(),
		DeviceCertificatePem: res.DeviceCertPEM,
		CaCertificatePem:     res.CACertPEM,
		DnsDomain:            res.Tenant.DNSDomain,
		OverlayCidrV4:        res.Tenant.OverlayCIDR.String(),
		OverlayCidrV6:        res.Tenant.OverlayCIDRv6.String(),
		MapVerifyPubkey:      res.MapVerifyPubKey,
	}, nil
}

func mapGRPCError(err error) error {
	switch {
	case errors.Is(err, ErrInvalidToken):
		return status.Error(codes.Unauthenticated, "enrolment denied")
	case errors.Is(err, ErrInvalidPublicKey), errors.Is(err, ErrInvalidSignature):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, ErrAddressExhausted):
		return status.Error(codes.ResourceExhausted, err.Error())
	default:
		return status.Error(codes.Internal, "enrolment failed")
	}
}
