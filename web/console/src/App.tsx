import React, { useMemo, useState } from "react";
import {
  AuditEntry,
  AuthSettings,
  ConsoleAPI,
  DeviceItem,
  EnrolmentTokenItem,
  PolicyItem,
  ResourceItem,
  SimulationDiff,
  SiteItem,
} from "./api/client";

type Screen =
  | "Overview"
  | "Policies"
  | "Machines"
  | "Users and groups"
  | "Resources"
  | "Routers and relays"
  | "Activity"
  | "Settings";

const SCREENS: Screen[] = [
  "Overview",
  "Policies",
  "Machines",
  "Users and groups",
  "Resources",
  "Routers and relays",
  "Activity",
  "Settings",
];

export function App() {
  const [screen, setScreen] = useState<Screen>("Overview");
  const [apiToken, setApiToken] = useState("");
  const api = useMemo(() => new ConsoleAPI("", apiToken), [apiToken]);

  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [policies, setPolicies] = useState<PolicyItem[]>([]);
  const [audits, setAudits] = useState<AuditEntry[]>([]);
  const [sites, setSites] = useState<SiteItem[]>([]);
  const [resources, setResources] = useState<ResourceItem[]>([]);
  const [tokens, setTokens] = useState<EnrolmentTokenItem[]>([]);
  const [authSettings, setAuthSettings] = useState<AuthSettings>({ auth_mode: "external" });
  const [statusMsg, setStatusMsg] = useState<string>(
    "Enter your Admin API Bearer token and click Sync (start controlplane with -dev-bootstrap for local dev)."
  );

  // Policy authoring & impact preview state.
  const [polName, setPolName] = useState("eng-to-web");
  const [polMode, setPolMode] = useState<"enforce" | "report-only">("enforce");
  const [polCedar, setPolCedar] = useState(
    `permit (\n  principal in Group::"engineering",\n  action == Action::"connect",\n  resource in Tag::"web-prod"\n) when { context.port == 443 && context.protocol == "tcp" };`
  );
  const [simDiff, setSimDiff] = useState<SimulationDiff | null>(null);

  // Site & resource state.
  const [siteName, setSiteName] = useState("dc-us-east");
  const [resType, setResType] = useState("subnet");
  const [resAddr, setResAddr] = useState("10.20.0.0/16");
  const [resPorts, setResPorts] = useState("443, 5432");
  const [resProto, setResProto] = useState("tcp");

  // Enrolment token state.
  const [tokTags, setTokTags] = useState("tag:web-prod");
  const [tokTTL, setTokTTL] = useState(24);
  const [createdToken, setCreatedToken] = useState("");

  async function refreshAll() {
    try {
      const [d, p, a, s, r, t, auth] = await Promise.all([
        api.listDevices(),
        api.listPolicies(),
        api.listAudit(),
        api.listSites(),
        api.listResources(),
        api.listEnrolmentTokens(),
        api.getAuthSettings(),
      ]);
      setDevices(d.items ?? []);
      setPolicies(p.items ?? []);
      setAudits(a.items ?? []);
      setSites(s.items ?? []);
      setResources(r.items ?? []);
      setTokens(t.items ?? []);
      setAuthSettings(auth);
      setStatusMsg("Synchronized with control plane API.");
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "API request failed");
    }
  }

  async function handleSimulate() {
    try {
      const diff = await api.simulatePolicy("preview", polName, polCedar);
      setSimDiff(diff);
      setStatusMsg("Policy impact simulation complete.");
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Simulation failed");
    }
  }

  async function handleCreatePolicy(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.createPolicy(polName, polMode, polCedar);
      await refreshAll();
      setStatusMsg(`Saved policy "${polName}" (${polMode}).`);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Create policy failed");
    }
  }

  async function handleCreateSite(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.createSite(siteName);
      await refreshAll();
      setStatusMsg(`Created site "${siteName}".`);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Create site failed");
    }
  }

  async function handleCreateResource(e: React.FormEvent) {
    e.preventDefault();
    try {
      const ports = resPorts
        .split(",")
        .map((p) => Number(p.trim()))
        .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
      await api.createResource({
        site_id: sites[0]?.id,
        type: resType,
        address: resAddr,
        ports,
        protocol: resProto,
      });
      await refreshAll();
      setStatusMsg(`Added ${resType} resource "${resAddr}".`);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Create resource failed");
    }
  }

  async function handleUpdateAuthMode(mode: "external" | "built-in") {
    try {
      const next = await api.putAuthSettings({ auth_mode: mode, mfa_required: mode === "built-in" });
      setAuthSettings(next);
      await refreshAll();
      setStatusMsg(`Updated authentication mode to "${mode}".`);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Update auth settings failed");
    }
  }

  async function handleCreateToken(e: React.FormEvent) {
    e.preventDefault();
    try {
      const tags = tokTags
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
      const res = await api.createEnrolmentToken(tags, tokTTL);
      setCreatedToken(res.token);
      await refreshAll();
      setStatusMsg("Enrolment token created (shown once below).");
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Create token failed");
    }
  }

  const isolatedCount = devices.filter((d) => d.Status === "isolated").length;
  const activeCount = devices.filter((d) => d.Status === "active").length;

  return (
    <div className="layout">
      <nav aria-label="Primary navigation" className="sidebar">
        <h1 className="brand">VPN + ZTNA</h1>
        <p className="brand-sub">Zero Trust Mesh Console</p>
        <ul className="nav-list">
          {SCREENS.map((s) => (
            <li key={s}>
              <button
                type="button"
                aria-current={screen === s ? "page" : undefined}
                className={screen === s ? "nav-btn active" : "nav-btn"}
                onClick={() => setScreen(s)}
              >
                {s}
              </button>
            </li>
          ))}
        </ul>
      </nav>

      <main className="content">
        <header className="topbar">
          <h2>{screen}</h2>
          <div className="token-bar">
            <label htmlFor="api-token" className="inline-label">
              API Bearer Token
            </label>
            <input
              id="api-token"
              type="password"
              value={apiToken}
              onChange={(e) => setApiToken(e.target.value)}
              placeholder="Paste owner Bearer token"
            />
            <button type="button" onClick={refreshAll}>
              Sync
            </button>
          </div>
        </header>

        {statusMsg && (
          <div role="status" className="status-banner">
            {statusMsg}
          </div>
        )}

        {screen === "Overview" && (
          <section aria-label="Fleet summary" className="stack">
            <div className="grid">
              <div className="card">
                <h3>Enrolled Machines</h3>
                <p className="metric">{devices.length}</p>
                <p className="muted">{activeCount} active · {isolatedCount} isolated</p>
              </div>
              <div className="card">
                <h3>Active Policies</h3>
                <p className="metric">{policies.length}</p>
                <p className="muted">Fail-closed Cedar engine</p>
              </div>
              <div className="card">
                <h3>Protected Resources</h3>
                <p className="metric">{resources.length}</p>
                <p className="muted">{sites.length} site(s) registered</p>
              </div>
              <div className="card">
                <h3>Audit Events</h3>
                <p className="metric">{audits.length}</p>
                <p className="muted">Hash-chained ledger</p>
              </div>
            </div>

            <div className="panel">
              <h3>Quick Start Checklist</h3>
              <ol className="checklist">
                <li>Paste your Admin API Bearer token above (from <code>-dev-bootstrap</code>) and click <strong>Sync</strong>.</li>
                <li>Inspect enrolled nodes under <strong>Machines</strong> or test quarantine with <strong>Isolate</strong> / <strong>Release</strong>.</li>
                <li>Author or simulate a Cedar rule under <strong>Policies</strong>, then inspect events in <strong>Activity</strong>.</li>
              </ol>
            </div>
          </section>
        )}

        {screen === "Policies" && (
          <section aria-label="Policy authoring" className="stack">
            <form onSubmit={handleCreatePolicy} className="panel">
              <h3>Author Cedar Policy</h3>
              <label htmlFor="pol-name">Policy Name</label>
              <input id="pol-name" value={polName} onChange={(e) => setPolName(e.target.value)} required />

              <label htmlFor="pol-mode">Mode</label>
              <select id="pol-mode" value={polMode} onChange={(e) => setPolMode(e.target.value as "enforce" | "report-only")}>
                <option value="enforce">enforce</option>
                <option value="report-only">report-only</option>
              </select>

              <label htmlFor="pol-cedar">Cedar Policy</label>
              <textarea id="pol-cedar" rows={6} value={polCedar} onChange={(e) => setPolCedar(e.target.value)} required />

              <div className="actions">
                <button type="button" onClick={handleSimulate}>
                  Simulate Impact
                </button>
                <button type="submit">Save Policy</button>
              </div>
            </form>

            {simDiff && (
              <div className="panel" aria-label="Simulation impact preview">
                <h3>Impact Preview</h3>
                <p>Gained access: {simDiff.gained_access?.length ?? 0}</p>
                <p>Lost access: {simDiff.lost_access?.length ?? 0}</p>
              </div>
            )}

            <div className="panel">
              <h3>Saved Policies ({policies.length})</h3>
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Mode</th>
                    <th>Version</th>
                    <th>Enabled</th>
                    <th>Cedar Definition</th>
                  </tr>
                </thead>
                <tbody>
                  {policies.map((p) => (
                    <tr key={p.id}>
                      <td>{p.name}</td>
                      <td>{p.mode}</td>
                      <td>v{p.version ?? 1}</td>
                      <td>{p.enabled ? "yes" : "no"}</td>
                      <td><code>{p.cedar_text}</code></td>
                    </tr>
                  ))}
                  {policies.length === 0 && (
                    <tr>
                      <td colSpan={5} className="muted">No policies created yet. Save one above to compile and enforce it.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {screen === "Machines" && (
          <section aria-label="Enrolled machines" className="panel">
            <h3>Enrolled Machines ({devices.length})</h3>
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Overlay IP</th>
                  <th>OS</th>
                  <th>Risk</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {devices.map((d) => (
                  <tr key={d.ID}>
                    <td>{d.Name}</td>
                    <td><code>{d.OverlayIP}</code></td>
                    <td>{d.OS || "linux"}</td>
                    <td>{d.RiskScore}</td>
                    <td>
                      <span className={d.Status === "isolated" ? "badge danger" : "badge ok"}>{d.Status}</span>
                    </td>
                    <td className="actions-cell">
                      <button type="button" onClick={() => api.isolateDevice(d.ID, "console").then(refreshAll)}>
                        Isolate
                      </button>
                      <button type="button" className="secondary" onClick={() => api.releaseDevice(d.ID).then(refreshAll)}>
                        Release
                      </button>
                      <button
                        type="button"
                        className="secondary"
                        onClick={() => api.setDeviceRisk(d.ID, d.RiskScore >= 80 ? 0 : 85, "console review").then(refreshAll)}
                      >
                        {d.RiskScore >= 80 ? "Reset Risk" : "Flag Risk (85)"}
                      </button>
                    </td>
                  </tr>
                ))}
                {devices.length === 0 && (
                  <tr>
                    <td colSpan={6} className="muted">No machines synced yet. Enter Bearer token and click Sync.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </section>
        )}

        {screen === "Users and groups" && (
          <section aria-label="Users and groups" className="stack">
            <div className="panel">
              <h3>Identity &amp; Sign-In Mode</h3>
              <p>
                Current mode: <strong>{authSettings.auth_mode}</strong>
                {authSettings.mfa_required ? " (Mandatory WebAuthn / TOTP MFA)" : " (OIDC + PKCE / SCIM 2.0)"}
              </p>
              <div className="actions">
                <button type="button" onClick={() => handleUpdateAuthMode("built-in")}>
                  Enable Built-In Sign-In + MFA
                </button>
                <button type="button" className="secondary" onClick={() => handleUpdateAuthMode("external")}>
                  Use External OIDC + SCIM
                </button>
              </div>
            </div>
            <div className="panel">
              <h3>Directory Sync &amp; SCIM 2.0</h3>
              <p>SCIM 2.0 provisioning endpoint is exposed on <code>/scim/v2/</code> alongside OIDC + PKCE group claims and built-in Argon2id + WebAuthn/TOTP authentication.</p>
            </div>
          </section>
        )}

        {screen === "Resources" && (
          <section aria-label="Resources" className="stack">
            <div className="split-grid">
              <form onSubmit={handleCreateSite} className="panel">
                <h3>Create Site</h3>
                <label htmlFor="site-name">Site Name</label>
                <input id="site-name" value={siteName} onChange={(e) => setSiteName(e.target.value)} required />
                <div className="actions">
                  <button type="submit">Add Site</button>
                </div>
              </form>

              <form onSubmit={handleCreateResource} className="panel">
                <h3>Protect Resource</h3>
                <label htmlFor="res-type">Type</label>
                <select id="res-type" value={resType} onChange={(e) => setResType(e.target.value)}>
                  <option value="subnet">subnet</option>
                  <option value="host">host</option>
                  <option value="app">app</option>
                </select>
                <label htmlFor="res-addr">CIDR or Address</label>
                <input id="res-addr" value={resAddr} onChange={(e) => setResAddr(e.target.value)} required />
                <label htmlFor="res-ports">Ports (comma separated)</label>
                <input id="res-ports" value={resPorts} onChange={(e) => setResPorts(e.target.value)} />
                <label htmlFor="res-proto">Protocol</label>
                <select id="res-proto" value={resProto} onChange={(e) => setResProto(e.target.value)}>
                  <option value="tcp">tcp</option>
                  <option value="udp">udp</option>
                </select>
                <div className="actions">
                  <button type="submit">Add Resource</button>
                </div>
              </form>
            </div>

            <div className="panel">
              <h3>Registered Sites ({sites.length}) &amp; Resources ({resources.length})</h3>
              <table>
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Address</th>
                    <th>Ports</th>
                    <th>Protocol</th>
                  </tr>
                </thead>
                <tbody>
                  {resources.map((r) => (
                    <tr key={r.id}>
                      <td>{r.type}</td>
                      <td><code>{r.address}</code></td>
                      <td>{(r.ports ?? []).join(", ") || "all"}</td>
                      <td>{r.protocol}</td>
                    </tr>
                  ))}
                  {resources.length === 0 && (
                    <tr>
                      <td colSpan={4} className="muted">No protected resources registered yet.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {screen === "Routers and relays" && (
          <section aria-label="Routers and relays" className="stack">
            <div className="panel">
              <h3>Gateway Roles &amp; NAT Traversal Plane</h3>
              <p>Gateways run <code>cmd/gateway serve</code> in <code>subnet_router</code>, <code>exit_node</code>, or <code>connector</code> mode with default-drop packet filters.</p>
              <p>Regional relays run <code>cmd/relay serve</code> serving encrypted HTTPS/WebSocket relay traffic on <code>:8444</code> and UDP STUN on <code>:3478</code> without payload inspection.</p>
            </div>
            <div className="panel">
              <h3>Clientless L7 &amp; SSH Access Proxy</h3>
              <p>L7 web reverse proxy and short-lived Ed25519 SSH certificate CA run via <code>cmd/proxy serve</code> on <code>:8445</code>.</p>
            </div>
          </section>
        )}

        {screen === "Activity" && (
          <section aria-label="Audit log" className="panel">
            <h3>Tamper-Evident Audit Log ({audits.length})</h3>
            <table>
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {[...audits].reverse().map((a) => (
                  <tr key={a.ID}>
                    <td>{a.Seq}</td>
                    <td>{a.Actor}</td>
                    <td><code>{a.Action}</code></td>
                    <td><code>{a.Target}</code></td>
                    <td>{a.At}</td>
                  </tr>
                ))}
                {audits.length === 0 && (
                  <tr>
                    <td colSpan={5} className="muted">No audit events loaded yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </section>
        )}

        {screen === "Settings" && (
          <section aria-label="Enrolment tokens and settings" className="stack">
            <div className="panel">
              <h3>Mint Enrolment Token</h3>
              <form onSubmit={handleCreateToken}>
                <label htmlFor="tok-tags">Enrolment Token Tags (comma separated)</label>
                <input id="tok-tags" value={tokTags} onChange={(e) => setTokTags(e.target.value)} />
                <label htmlFor="tok-ttl">TTL (hours)</label>
                <input
                  id="tok-ttl"
                  type="number"
                  min={1}
                  max={720}
                  value={tokTTL}
                  onChange={(e) => setTokTTL(Number(e.target.value) || 24)}
                />
                <div className="actions">
                  <button type="submit">Create Enrolment Token</button>
                </div>
              </form>
              {createdToken && (
                <p className="secret-box" aria-live="polite">
                  One-time token: <code>{createdToken}</code>
                </p>
              )}
            </div>

            <div className="panel">
              <h3>Issued Enrolment Tokens ({tokens.length})</h3>
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Tags</th>
                    <th>Uses</th>
                    <th>Expires</th>
                  </tr>
                </thead>
                <tbody>
                  {tokens.map((t) => (
                    <tr key={t.ID}>
                      <td><code>{t.ID}</code></td>
                      <td>{(t.Tags ?? []).join(", ") || "none"}</td>
                      <td>{t.UsedCount}{t.MaxUses > 0 ? ` / ${t.MaxUses}` : ""}</td>
                      <td>{t.ExpiresAt}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
