export interface DeviceItem {
  ID: string;
  Name: string;
  OverlayIP: string;
  OS: string;
  Status: string;
  RiskScore: number;
}

export interface PolicyItem {
  id: string;
  name: string;
  mode: "enforce" | "report-only";
  version?: number;
  cedar_text: string;
  enabled: boolean;
}

export interface SimulationDiff {
  gained_access: string[];
  lost_access: string[];
}

export interface AuditEntry {
  ID: string;
  Seq: number;
  Actor: string;
  Action: string;
  Target: string;
  At: string;
}

export interface SiteItem {
  id: string;
  tenant_id: string;
  name: string;
}

export interface ResourceItem {
  id: string;
  tenant_id: string;
  site_id: string;
  type: string;
  address: string;
  ports: number[];
  protocol: string;
}

export interface EnrolmentTokenItem {
  ID: string;
  Tags: string[];
  ExpiresAt: string;
  UsedCount: number;
  MaxUses: number;
  Ephemeral: boolean;
}

export interface AuthSettings {
  auth_mode: "external" | "built-in";
  mfa_required?: boolean;
}

export class ConsoleAPI {
  constructor(private readonly baseURL = "", private token = "") {}

  setToken(token: string) {
    this.token = token;
  }

  private async request<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await fetch(`${this.baseURL}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
        ...(init?.headers ?? {}),
      },
    });
    if (!res.ok) {
      const errBody = await res.text();
      throw new Error(`API ${res.status}: ${errBody}`);
    }
    return (await res.json()) as T;
  }

  listDevices() {
    return this.request<{ items: DeviceItem[]; next_cursor: string }>("/v1/devices");
  }

  setDeviceRisk(deviceId: string, score: number, reason: string) {
    return this.request<{ id: string; score: number }>(`/v1/risk/devices/${encodeURIComponent(deviceId)}`, {
      method: "PUT",
      body: JSON.stringify({ score, reason }),
    });
  }

  isolateDevice(deviceId: string, reason: string) {
    return this.request<{ device_id: string; isolated: boolean }>("/v1/response/isolate", {
      method: "POST",
      body: JSON.stringify({ device_id: deviceId, reason }),
    });
  }

  releaseDevice(deviceId: string) {
    return this.request<{ device_id: string; isolated: boolean }>("/v1/response/release", {
      method: "POST",
      body: JSON.stringify({ device_id: deviceId }),
    });
  }

  listEnrolmentTokens() {
    return this.request<{ items: EnrolmentTokenItem[] }>("/v1/enrolment-tokens");
  }

  createEnrolmentToken(tags: string[], ttlHours: number) {
    return this.request<{ id: string; token: string; expires_at: string }>("/v1/enrolment-tokens", {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({ tags, ttl_hours: ttlHours }),
    });
  }

  listSites() {
    return this.request<{ items: SiteItem[] }>("/v1/sites");
  }

  createSite(name: string) {
    return this.request<SiteItem>("/v1/sites", {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({ name }),
    });
  }

  listResources() {
    return this.request<{ items: ResourceItem[] }>("/v1/resources");
  }

  createResource(input: { site_id?: string; type: string; address: string; ports: number[]; protocol: string }) {
    return this.request<ResourceItem>("/v1/resources", {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify(input),
    });
  }

  listPolicies() {
    return this.request<{ items: PolicyItem[] }>("/v1/policies");
  }

  createPolicy(name: string, mode: "enforce" | "report-only", cedarText: string) {
    return this.request<PolicyItem>("/v1/policies", {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({ name, mode, cedar_text: cedarText, enabled: true }),
    });
  }

  simulatePolicy(id: string, name: string, cedarText: string) {
    return this.request<SimulationDiff>(`/v1/policies/${encodeURIComponent(id)}/simulate`, {
      method: "POST",
      body: JSON.stringify({ name, cedar_text: cedarText }),
    });
  }

  listAudit() {
    return this.request<{ items: AuditEntry[] }>("/v1/audit");
  }

  getAuthSettings() {
    return this.request<AuthSettings>("/v1/settings/auth");
  }

  putAuthSettings(settings: AuthSettings) {
    return this.request<AuthSettings>("/v1/settings/auth", {
      method: "PUT",
      body: JSON.stringify(settings),
    });
  }
}
