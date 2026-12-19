import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { OrgPolicyForm } from "@/components/policy-form";
import { mockFetch, policy, rules } from "./fixtures";

describe("OrgPolicyForm", () => {
  it("saves the chosen settings", async () => {
    const calls = mockFetch(() => ({ body: policy() }));
    const onSaved = vi.fn();
    render(<OrgPolicyForm slug="acme" data={policy()} rules={rules} onSaved={onSaved} />);
    await userEvent.selectOptions(screen.getByLabelText("Minimum severity"), "medium");
    await userEvent.selectOptions(screen.getByLabelText("Scheduled scans"), "daily");
    await userEvent.click(screen.getByRole("checkbox", { name: /AG603/ }));
    await userEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(calls[0].init.method).toBe("PUT");
    expect(JSON.parse(String(calls[0].init.body))).toEqual({
      min_severity: "medium", scan_schedule: "daily", dismiss_min_role: "member", disabled_rules: ["AG603"], custom_rules_yaml: "",
    });
    expect(await screen.findByText(/policy saved/i)).toBeInTheDocument();
    expect(onSaved).toHaveBeenCalled();
  });

  it("shows plan errors from the server", async () => {
    mockFetch(() => ({ status: 402, body: { error: { code: "plan_feature", message: "Automatic scanning is not included in the free plan" } } }));
    render(<OrgPolicyForm slug="acme" data={policy()} rules={rules} onSaved={() => {}} />);
    await userEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(await screen.findByText(/not included in the free plan/i)).toBeInTheDocument();
  });

  it("is read-only without permission and explains custom rule availability", () => {
    render(<OrgPolicyForm slug="acme" data={policy({ can_edit: false })} rules={rules} onSaved={() => {}} />);
    expect(screen.queryByRole("button", { name: "Save policy" })).not.toBeInTheDocument();
    expect(screen.getByLabelText("Minimum severity")).toBeDisabled();
    expect(screen.getByText(/custom rules are available on the business plan/i)).toBeInTheDocument();
  });

  it("validates custom rules when the plan allows them", async () => {
    const calls = mockFetch(() => ({ body: { valid: false, errors: ["rule ORG001: invalid pattern"] } }));
    render(<OrgPolicyForm slug="acme" data={policy({ plan_allows: { policies: true, custom_rules: true } })} rules={rules} onSaved={() => {}} />);
    await userEvent.click(screen.getByText("Insert example"));
    await userEvent.click(screen.getByRole("button", { name: "Check rules" }));
    expect(calls[0].url).toBe("/api/v1/orgs/acme/policy/validate");
    expect(await screen.findByText(/invalid pattern/)).toBeInTheDocument();
  });
});
