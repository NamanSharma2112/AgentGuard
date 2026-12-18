import { render, screen } from "@testing-library/react";
import { OrgProvider } from "@/components/org-context";
import { OrgShell } from "@/components/org-shell";
import { StaticSession } from "@/components/session";
import { ErrorState, Empty } from "@/components/ui/states";
import { ApiError } from "@/lib/api";
import { meta, orgDetail } from "./fixtures";

vi.mock("next/navigation", () => ({
  usePathname: () => "/orgs/acme",
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}));

function renderShell(role: "admin" | "member", perms: Parameters<typeof orgDetail>[1]) {
  globalThis.fetch = (async () => new Response(JSON.stringify({ items: [], unread: 0 }))) as typeof fetch;
  render(
    <StaticSession value={{ meta: { ...meta, environment: "development", billing_provider: "mock" } }}>
      <OrgProvider value={{ slug: "acme", detail: orgDetail(role, perms), reload: () => {} }}>
        <OrgShell><p>content</p></OrgShell>
      </OrgProvider>
    </StaticSession>,
  );
}

describe("role-based UI", () => {
  it("hides the audit log from members", () => {
    renderShell("member", ["org:view", "scans:trigger", "findings:triage"]);
    expect(screen.queryByRole("link", { name: /audit log/i })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /findings/i })).toBeInTheDocument();
  });

  it("shows the audit log to admins and labels non-production environments", () => {
    renderShell("admin", ["org:view", "audit:view"]);
    expect(screen.getByRole("link", { name: /audit log/i })).toBeInTheDocument();
    expect(screen.getByText(/mock billing \(no real payments\)/i)).toBeInTheDocument();
  });
});

describe("states", () => {
  it("renders plan, not-found and generic errors", () => {
    const retry = vi.fn();
    const { rerender } = render(<ErrorState error={new ApiError(402, "plan_feature", "The audit log is not included in the free plan")} />);
    expect(screen.getByText("Not included in your plan")).toBeInTheDocument();
    rerender(<ErrorState error={new ApiError(404, "not_found", "Not found.")} onRetry={retry} />);
    expect(screen.queryByText("Try again")).not.toBeInTheDocument();
    rerender(<ErrorState error={new ApiError(500, "internal", "Something went wrong. Reference: abc")} onRetry={retry} />);
    screen.getByText("Try again").click();
    expect(retry).toHaveBeenCalled();
  });

  it("renders empty states", () => {
    render(<Empty title="No findings match">Try widening the filters.</Empty>);
    expect(screen.getByText("No findings match")).toBeInTheDocument();
  });
});
