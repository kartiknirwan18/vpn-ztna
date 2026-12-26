# VPN + ZTNA Monorepo (Phase 1 Core: P1.1–P1.5)

WireGuard-based mesh access platform with tenant-isolated PostgreSQL + RLS storage,
token enrolment & tenant CA device certificates, kernel/userspace WireGuard tunnel
abstraction, and bidirectional gRPC `Sync` coordinator.

## Implemented Work Packages (P1.1–P1.5)

- **P1.1 Repository skeleton, `/proto`, CI & licence gate**
  - `/proto/ztna/v1/control.proto` (`EnrolService`, `CoordinatorService`, `NetworkMap`, `NetworkMapDiff`) generated with `buf` into `/gen/go/ztna/v1`.
  - `/cmd/controlplane`, `/cmd/agent`, `/cmd/gateway`, `/cmd/relay`, `/cmd/proxy` (thin wiring-only binaries).
  - `/scripts/check_licenses.go` rejecting GPL, AGPL, LGPL, and SSPL linked dependencies.
- **P1.2 `/internal/store` & Tenant Isolation**
  - Forward-only migrations (`internal/store/migrations/001..003`) covering all 22 core tables plus the 4 built-in MFA delta tables, `FORCE ROW LEVEL SECURITY` on every table, `NOBYPASSRLS` application role `ztna_app`, and insert-only hash-chained `audit_log`.
  - `WithTenant(ctx, tenantID, fn)` transaction wrapper + `sqlc` generated bindings (`internal/store/sqlcdb`) + `MemoryStore` test implementation.
  - Real PostgreSQL isolation test (`internal/store/integration_test.go`, `-tags=integration`).
- **P1.3 `/internal/identity` Token Enrolment & Node Identity**
  - SHA-256 hashed enrolment tokens (single-use, reusable, ephemeral, expiry), Ed25519 proof-of-possession verification, transactional IPv4/IPv6 overlay address allocation, DNS-safe unique naming, and 30-day X.509 device certificates signed by per-tenant ECDSA P-256 CAs.
  - `agent enrol --token` persisting state with `0600` permissions.
- **P1.4 `/internal/wg` Tunnel Abstraction**
  - `Tunnel` interface (`Up`, `SetPeers` diffing, `Stats`, `Down`) implemented for Linux kernel WireGuard (`wgctrl`), MIT-licensed `wireguard-go` userspace (`UserspaceTunnel`), and `FakeTunnel`.
  - Linux network namespace `veth` integration test (`test/e2e/wg_netns_test.go`, `-tags=e2e`).
- **P1.5 `/internal/coordinator` & `/internal/node`**
  - mTLS-authenticated `Sync` bidirectional stream, capability negotiation, Ed25519-signed `NetworkMap` & `NetworkMapDiff`, bounded per-stream send queue (disconnects slow clients), 25s heartbeat & 3-missed-heartbeat offline sweep, PostgreSQL `LISTEN/NOTIFY` stream wakeup, and agent monotonic version enforcement.

## Commands

```sh
make build       # Build all binaries and packages
make test        # Run unit tests (use -race on Linux/cgo)
make lint        # gofmt, go vet, staticcheck, govulncheck, buf lint, licence gate
make test-net    # Linux network namespace WireGuard e2e test (requires root on Linux)
make e2e         # PostgreSQL RLS integration test (requires TEST_DATABASE_URL)
```

## Remaining Roadmap (P1.6–P3.6)

- **P1.6–P1.11**: Stateful per-node packet filter (`nftables` + userspace), Cedar policy compiler, OIDC + PKCE sign-in, revocation/risk response API, OCSF/NATS telemetry + `docker-compose` `make e2e`, and performance regression suite.
- **P2.1–P2.9**: NAT traversal (STUN/candidates), HTTPS/WebSocket relay, split DNS, OpenAPI Admin REST API, React console, Windows/macOS clients, exit/ephemeral nodes, built-in sign-in with mandatory WebAuthn/TOTP MFA.
- **P3.1–P3.6**: Subnet routers/connectors, posture/MDM/EDR/SCIM, clientless access proxy, identity-based SSH, iOS/Android clients, reproducible/signed release pipeline.
