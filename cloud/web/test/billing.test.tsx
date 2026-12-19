import { render, screen } from "@testing-library/react";
import { BillingView } from "@/components/billing-view";
import { billing } from "./fixtures";

describe("BillingView", () => {
  it("does not pretend billing works without a provider", () => {
    render(<BillingView slug="acme" data={billing()} />);
    expect(screen.getByText(/no payment provider is configured/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Unavailable" })).toBeDisabled();
    expect(screen.queryByText(/mock billing/i)).not.toBeInTheDocument();
  });

  it("labels the development mock provider", () => {
    render(<BillingView slug="acme" data={billing({ provider: "mock" })} />);
    expect(screen.getByText("Mock billing")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Switch to Team" })).toBeEnabled();
  });

  it("shows usage against limits and hides plan changes from non-owners", () => {
    render(<BillingView slug="acme" data={billing({ provider: "mock", can_manage: false })} />);
    expect(screen.getByRole("meter", { name: "Monitored repositories" })).toHaveAttribute("aria-valuenow", "3");
    expect(screen.getByText("3 / 3")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /switch to/i })).not.toBeInTheDocument();
    expect(screen.getByText(/only owners can change the plan/i)).toBeInTheDocument();
  });
});
