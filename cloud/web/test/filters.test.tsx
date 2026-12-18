import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { FindingsFilters, defaultFilters } from "@/components/findings-filters";

describe("FindingsFilters", () => {
  it("toggles severities and resets", async () => {
    const onChange = vi.fn();
    const { rerender } = render(<FindingsFilters value={defaultFilters} onChange={onChange} repositories={[]} rules={[]} />);
    await userEvent.click(screen.getByRole("button", { name: "high" }));
    expect(onChange).toHaveBeenLastCalledWith({ ...defaultFilters, severity: ["high"] });
    expect(screen.queryByText(/reset filters/i)).not.toBeInTheDocument();

    rerender(<FindingsFilters value={{ ...defaultFilters, severity: ["high"] }} onChange={onChange} repositories={[]} rules={[]} />);
    expect(screen.getByRole("button", { name: "high" })).toHaveAttribute("aria-pressed", "true");
    await userEvent.click(screen.getByText(/reset filters/i));
    expect(onChange).toHaveBeenLastCalledWith(defaultFilters);
  });

  it("filters by repository and status", async () => {
    const onChange = vi.fn();
    render(<FindingsFilters value={defaultFilters} onChange={onChange} repositories={[{ id: "r1", full_name: "acme/app" }]} rules={[{ rule_id: "AG401", title: "Override", count: 2 }]} />);
    await userEvent.selectOptions(screen.getByLabelText("Repository"), "r1");
    expect(onChange).toHaveBeenLastCalledWith({ ...defaultFilters, repository_id: "r1" });
    await userEvent.selectOptions(screen.getByLabelText("Status"), "dismissed");
    expect(onChange).toHaveBeenLastCalledWith({ ...defaultFilters, status: "dismissed" });
  });
});
