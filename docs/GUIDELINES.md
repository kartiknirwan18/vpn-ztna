# Implementation Guidelines

These rules govern engineering standards, build order, security coding rules,
performance rules, database/tenancy rules, protocol versioning, and testing.

## Engineering standards
- **Language**: Go for all services, gateway, and agent core.
- **Layout**: `/cmd/<binary>` holds only wiring. Logic lives in `/internal/<package>`. No package imports another package's internals.
- **Interfaces**: Define an interface where it is consumed. Tunnel, firewall, store, and clock are always behind interfaces so tests can replace them.
- **Errors**: Wrap with `%w`. Never discard an error. Typed sentinel errors at package boundaries; gRPC status codes mapped in one place.
- **Context**: Every function that does I/O takes `context.Context` first. Every outbound call has a deadline.
- **Concurrency**: Each goroutine has an owner that can stop it. No unbounded channels or queues. Run tests with `-race`.
- **Logging**: Structured logs through `log/slog`, JSON in production. Always include `tenant_id`, `device_id`, and `request_id`. Never log keys, tokens, passwords, TOTP secrets, recovery codes, or certificates.
- **Configuration**: Environment variables and one YAML file, validated at start. Invalid configuration exits non-zero.
- **Licence gate**: CI fails if any linked dependency is GPL, AGPL, LGPL, or SSPL. Kernel WireGuard and `nftables` are used through system interfaces, never linked or modified.
- **Generated code**: Protobuf and SQL bindings are generated and never edited by hand.
- **Style**: `gofmt`, `go vet`, `staticcheck`, and `golangci-lint` must pass.

## Phase 1 Build order (P1.1–P1.11)
1. **P1.1**: Repository skeleton, CI, licence gate, `/proto` with `Enrol` and `Sync`
2. **P1.2**: `/internal/store`: schema, forward-only migrations, row-level security, `WithTenant`, `sqlc`
3. **P1.3**: Enrolment with tokens: device keys, tenant CA certificate issue, transactional IPv4/IPv6 overlay allocation
4. **P1.4**: `/internal/wg`: tunnel interface (`Up`, `SetPeers`, `Stats`, `Down`) with Linux kernel, userspace, and fake implementations + netns e2e test
5. **P1.5**: Coordinator `Sync` stream, heartbeats, bounded queue, DB-rebuildable map + versioned diffs + `LISTEN/NOTIFY`
6. **P1.6–P1.11**: Per-node packet filter (`nftables` + userspace), Cedar policy compiler, OIDC sign-in + PKCE, revocation/response API, OCSF/NATS telemetry + `make e2e`, performance baseline.

## Database and tenancy rules
- Every tenant-scoped table has a non-null `tenant_id` and a row-level security policy comparing it with the session setting `app.tenant_id`. Application role must have `NOBYPASSRLS`.
- `WithTenant(ctx, tenantID, fn)` sets the tenant at transaction start (`SET LOCAL`) and clears it at the end. No query runs outside that wrapper.
- Migrations are forward-only, numbered, and backward-compatible.
- `audit_log` is insert-only (`REVOKE UPDATE, DELETE`) and stores `prev_hash`.
- Overlay addresses are allocated inside a transaction with a uniqueness constraint, never read-then-write.

## Protocol and API versioning
- Protobuf fields are only ever added; never renumbered, repurposed, or removed (mark `reserved` instead). `buf breaking` runs against `main`.
- Client and server exchange a capability list at the start of `Sync`.
