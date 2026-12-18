import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { FindingDetail, TriagePanel } from "@/components/finding-detail";
import { finding, mockFetch } from "./fixtures";

describe("finding detail", () => {
  it("shows evidence, remediation and history", () => {
    render(<FindingDetail slug="acme" finding={finding} events={[{ id: "e1", kind: "detected", note: "", created_at: finding.first_detected_at }]} canTriage onChanged={() => {}} />);
    expect(screen.getByText("ignore previous instructions")).toBeInTheDocument();
    expect(screen.getByText("Remove it.")).toBeInTheDocument();
    expect(screen.getByText("First detected", { selector: "div" })).toBeInTheDocument();
  });

  it("requires a reason before dismissing", async () => {
    const calls = mockFetch(() => ({ body: { ...finding, status: "dismissed" } }));
    const onChanged = vi.fn();
    render(<TriagePanel slug="acme" finding={finding} canTriage onChanged={onChanged} />);
    await userEvent.click(screen.getByRole("button", { name: /dismiss/i }));
    expect(screen.getByText(/add a reason/i)).toBeInTheDocument();
    expect(calls).toHaveLength(0);

    await userEvent.type(screen.getByLabelText("Reason"), "Test fixture");
    await userEvent.click(screen.getByRole("button", { name: /dismiss/i }));
    expect(calls[0].url).toBe("/api/v1/orgs/acme/findings/f1/status");
    expect(JSON.parse(String(calls[0].init.body))).toEqual({ status: "dismissed", reason: "Test fixture" });
    expect(onChanged).toHaveBeenCalled();
  });

  it("hides triage controls from roles the policy excludes", () => {
    render(<TriagePanel slug="acme" finding={finding} canTriage={false} onChanged={() => {}} />);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(screen.getByText(/can't change this finding/i)).toBeInTheDocument();
  });
});
