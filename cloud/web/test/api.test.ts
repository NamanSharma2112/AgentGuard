import { api, ApiError, qs, setCsrfToken } from "@/lib/api";
import { mockFetch } from "./fixtures";

describe("api client", () => {
  it("sends the CSRF token on state-changing requests only", async () => {
    const calls = mockFetch(() => ({ body: { ok: true } }));
    setCsrfToken("tok-123");
    await api("/orgs");
    await api("/orgs", { method: "POST", body: { name: "x" } });
    const h0 = calls[0].init.headers as Record<string, string>;
    const h1 = calls[1].init.headers as Record<string, string>;
    expect(h0["X-CSRF-Token"]).toBeUndefined();
    expect(h1["X-CSRF-Token"]).toBe("tok-123");
    expect(calls[1].init.credentials).toBe("same-origin");
    expect(calls[1].url).toBe("/api/v1/orgs");
  });

  it("turns error bodies into ApiError", async () => {
    mockFetch(() => ({ status: 402, body: { error: { code: "plan_limit", message: "Limit reached", details: { max: 3 } } } }));
    const err = (await api("/x").catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(402);
    expect(err.code).toBe("plan_limit");
    expect(err.isPlanLimit).toBe(true);
    expect(err.message).toBe("Limit reached");
  });

  it("reports network failures without leaking details", async () => {
    globalThis.fetch = (async () => { throw new TypeError("connect ECONNREFUSED"); }) as typeof fetch;
    const err = (await api("/x").catch((e: unknown) => e)) as ApiError;
    expect(err.code).toBe("network");
    expect(err.message).not.toContain("ECONNREFUSED");
  });

  it("builds query strings without empty values", () => {
    expect(qs({ q: "", severity: ["high", "critical"], status: "open", x: undefined })).toBe("?severity=high%2Ccritical&status=open");
    expect(qs({})).toBe("");
  });
});
