import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { NAV_ITEMS, Sidebar } from "../src/components/layout/Sidebar";

describe("Sidebar navigation", () => {
  it("renders exactly the 5 streamlined workspace pages", () => {
    expect(NAV_ITEMS.map((item) => item.label)).toEqual([
      "Overview",
      "Repositories",
      "Pull requests",
      "Security findings",
      "AI review",
    ]);

    render(
      <MemoryRouter>
        <Sidebar mobileOpen={false} onClose={vi.fn()} />
      </MemoryRouter>
    );

    expect(screen.getByText("Overview")).toBeInTheDocument();
    expect(screen.getByText("Repositories")).toBeInTheDocument();
    expect(screen.getByText("Pull requests")).toBeInTheDocument();
    expect(screen.getByText("Security findings")).toBeInTheDocument();
    expect(screen.getByText("AI review")).toBeInTheDocument();
    expect(screen.queryByText("GitHub Installations")).not.toBeInTheDocument();
    expect(screen.queryByText("Aggregated Risk")).not.toBeInTheDocument();
    expect(screen.queryByText("System Health")).not.toBeInTheDocument();
  });
});
