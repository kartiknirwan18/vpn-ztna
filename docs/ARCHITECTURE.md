# Detailed Architecture (VPN + ZTNA)

This document is the source of truth for services, flows, data model, control protocol,
performance design, threat model, and repository layout. It incorporates the
2026-12-08 delta for built-in sign-in with mandatory MFA.

## Design decisions

- **Backend language**: Go (mature WireGuard, gRPC, and networking libraries; one static binary per service)
- **Agent core**: Go core library, native shell per OS
- **Tunnel**: WireGuard protocol (kernel module on Linux gateways/nodes via netlink, MIT-licensed userspace elsewhere)
- **Agent & gateway to control plane**: gRPC over TLS 1.3, long-lived bidirectional stream (`Sync`)
- **Admin API**: REST with OpenAPI, same API used by the console
- **Primary datastore**: PostgreSQL with row-level security (RLS) on every table
- **Event transport**: NATS JetStream (OCSF schema)
- **Flow and audit storage**: ClickHouse, or forward-only when the monitoring product stores events
- **Policy language**: Cedar
- **Packaging**: Containers and Helm; single-VM installer for small sites

Rules every service follows:
- Stateless processes; all durable state in PostgreSQL or the event store.
- Every request carries a tenant ID, enforced again at the database by row-level security.
- No service holds a private key that can decrypt customer traffic.
- Every state change emits an audit event before the API call returns.

## Services

Nine deployable units make up the product. The first five form the control plane (`cmd/controlplane` in single-binary mode):
1. `identity` — Tenants, users, groups, IdP connections, device enrolment, credential issuing
2. `policy` — Resources, policies, posture rules, compilation of rules per enforcement point
3. `coordinator` — Live device and gateway streams, network map, endpoint exchange for NAT traversal
4. `api` — Admin REST API, role-based admin access, audit log writes
5. `telemetry` — Ingest of session, flow and audit events; export to monitoring product and SIEMs
6. `console` — Static web admin interface
7. `gateway` — Agent core packaged for servers (subnet router, exit node, connector roles)
8. `relay` — Forwarding of encrypted packets when no direct path exists (HTTPS/WebSocket 443, STUN UDP 3478)
9. `proxy` — Clientless web, SSH, and RDP with per-request identity checks

## Identity, enrolment and keys

### Enrolment steps
1. The agent generates a device identity key (Ed25519, in TPM/Secure Enclave where present) and a WireGuard key pair.
2. For user devices: the agent opens the system browser to `identity` (OIDC authorization code flow with PKCE) and binds the device public key to the user, issuing a device certificate (30d) and session token (12h).
3. Unattended devices (servers, gateways, ephemeral runners): enrol with a single-use, reusable-within-limit, or ephemeral expiring enrolment token whose SHA-256 hash is stored in `enrolment_tokens`.
4. The agent registers its WireGuard public key with `coordinator`, signed by the device identity key.

### Built-in sign-in for tenants without an identity provider
- Tenant chooses `auth_mode`: `external` or `built-in`.
- In `built-in` mode, `identity` acts as the OIDC issuer with mandatory MFA (Passkey/WebAuthn preferred, TOTP alternative; no SMS/email codes; 10 hashed single-use recovery codes; Argon2id passwords >=12 chars; admin invitation links expiring in 72h).

## Control protocol (`/proto`)

Agents and gateways hold one outbound gRPC stream over TLS 1.3 to `coordinator`.
- `Enrol` (unary): device public keys (`identity_pubkey`, `wg_pubkey`), enrolment token or OIDC code -> returns `node_id`, `tenant_id`, DNS-safe `name`, overlay IPv4 & IPv6 addresses, device certificate, tenant CA certificate, `dns_domain`.
- `Sync` (bidirectional stream):
  - Up: `ClientHello` (capabilities), `Heartbeat` (every 25s with current endpoints, missed 3 => offline), posture reports, endpoint exchange candidates.
  - Down: full `NetworkMap` on connect/resync, then monotonic versioned `NetworkMapDiff` updates, filter rules, DNS config, revocations, endpoint candidates.
- `RotateKey` (unary): new WireGuard public key signed by the device identity key.
- `ExchangeEndpoints` (inside `Sync`): NAT traversal candidate addresses.
- `ReportEvents` (client stream to `telemetry`): batched session and flow events.
- `Authorize` (unary to `policy`): principal, device, resource -> allow, step-up, deny.

### `NetworkMap` structure
```
NetworkMap {
  version       uint64
  signature     bytes    // control plane key; plus tenant key when node signing is on
  self          { node_id, name, overlay_ip, overlay_ipv6, tags[], roles[] }
  peers[]       { node_id, name, wg_pubkey, endpoints[], relay_region, allowed_ips[], roles[], keepalive }
  packet_filter[] { src_ips[], dst_ips[], dst_ports[], protocol } // inbound allow rules, default deny
  dns           { tenant_domain, records[], routes[] { suffix, resolver_ip } }
  exit_node     { node_id }
  session       { expires_at, reauth_required }
}
```

## Data model (PostgreSQL + RLS)

Every tenant-scoped table carries non-null `tenant_id` and enforces row-level security comparing `tenant_id` to `current_setting('app.tenant_id', true)::uuid` (or text ID), with `FORCE ROW LEVEL SECURITY` so the application role cannot bypass it.

Core tables:
- `tenants`, `idp_connections`, `users`, `groups`, `group_members`, `nodes`, `tags`, `node_tags`, `tag_owners`, `node_roles`, `sites`, `resources`, `dns_records`, `posture_rules`, `policies`, `policy_versions`, `policy_tests`, `enrolment_tokens`, `sessions`, `admin_roles`, `admin_assignments`, `audit_log` (insert-only, hash-chained via `prev_hash`), `outbox`.
- Delta tables: `local_credentials`, `mfa_factors`, `recovery_codes`, `invites` (plus `tenants.auth_mode`, `sessions.mfa_method`).

## Repository layout

```
/proto              gRPC and message definitions (source of truth)
/cmd
  /controlplane     identity + policy + coordinator + api in one binary
  /agent            node agent: CLI and service (Linux first)
  /gateway          the agent core packaged for servers: router, exit, connector roles
  /relay            stateless encrypted packet relay
  /proxy            identity-aware access proxy
/internal
  /identity         OIDC, SAML, SCIM, enrolment, tags, certificates
  /policy           Cedar evaluation, policy tests, compiler to network maps and packet filters
  /coordinator      stream handling, network map diffing, endpoint exchange
  /store            PostgreSQL access, migrations, row-level security
  /telemetry        event schema, NATS publisher, exporters
  /node             agent service core: lifecycle, state, local API
  /wg               tunnel abstraction: kernel, userspace, FIPS build
  /filter           per-node stateful packet filter; nftables backend for routers
  /nat              STUN, candidate gathering, path selection
  /dns              node naming, local resolver, split DNS
  /roles            subnet router, exit node, connector, SSH server
/web/console        React admin console
/clients            native shells (/windows, /macos, /ios, /android)
/deploy             Helm chart, docker-compose, single-VM installer
/test/e2e           multi-node tests in network namespaces
```
