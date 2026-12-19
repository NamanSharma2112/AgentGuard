import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { LoginView } from "@/components/login-view";
import { meta, mockFetch } from "./fixtures";

describe("LoginView", () => {
  it("links to the GitHub sign-in with a safe return path", () => {
    render(<LoginView meta={meta} returnTo="//evil.example" onSignedIn={() => {}} />);
    const link = screen.getByRole("link", { name: /continue with github/i });
    expect(link).toHaveAttribute("href", "/api/v1/auth/github/login?return_to=%2Forgs");
    expect(screen.queryByText(/development sign-in/i)).not.toBeInTheDocument();
  });

  it("disables GitHub sign-in when the App is not configured", () => {
    render(<LoginView meta={{ ...meta, github_configured: false }} onSignedIn={() => {}} />);
    expect(screen.getByText(/continue with github/i).closest("a")).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByText(/isn't configured on this deployment/i)).toBeInTheDocument();
  });

  it("explains sign-in errors", () => {
    render(<LoginView meta={meta} error="invalid_state" onSignedIn={() => {}} />);
    expect(screen.getByText(/expired or was already used/i)).toBeInTheDocument();
  });

  it("offers a labelled development sign-in only when enabled", async () => {
    const calls = mockFetch(() => ({ body: { ok: true } }));
    const done = vi.fn();
    render(<LoginView meta={{ ...meta, environment: "development", dev_login: true }} onSignedIn={done} />);
    expect(screen.getByText("Dev only")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(calls[0].url).toBe("/api/v1/auth/dev-login");
    expect(done).toHaveBeenCalled();
  });
});
