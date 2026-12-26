import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ErrorBanner } from "../components/common/ErrorBanner";
import {
  buildUnifiedDiffLines,
  EmptyState,
  extractRemediationSummary,
  extractSuggestedCodeLines,
  RiskTierBadge,
  SeverityBadge,
  UnifiedDiffCard,
} from "../components/common/WorkbenchPrimitives";

describe("WorkbenchPrimitives and ErrorBanner UI components", () => {
  it("renders ErrorBanner and fires onRetry callback when clicked", async () => {
    const user = userEvent.setup();
    const onRetry = vi.fn();

    render(<ErrorBanner title="Sync failed" message="Backend unreachable" onRetry={onRetry} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Sync failed");
    expect(screen.getByRole("alert")).toHaveTextContent("Backend unreachable");

    await user.click(screen.getByRole("button", { name: /try again/i }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it("renders SeverityBadge and RiskTierBadge labels cleanly", () => {
    render(
      <div>
        <SeverityBadge severity="HIGH" />
        <RiskTierBadge riskLevel="P4" />
      </div>
    );
    expect(screen.getByText("High")).toBeInTheDocument();
    expect(screen.getByText("Clean")).toBeInTheDocument();
  });

  it("renders EmptyState with optional action", () => {
    render(
      <EmptyState
        title="No findings"
        description="Run a scan to inspect a repo."
        action={<button type="button">Scan now</button>}
      />
    );
    expect(screen.getByText("No findings")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Scan now" })).toBeInTheDocument();
  });

  it("builds unified diff lines with B101 assert replacement", () => {
    const snippet = [
      "96 | user = await resolve_user()",
      "97 | assert user is not None",
      "98 | return user",
    ].join("\n");

    const lines = buildUnifiedDiffLines(snippet, 97, "Replace assert with explicit check.", "B101");
    expect(lines.some((l) => l.type === "removed" && l.code.includes("assert user is not None"))).toBe(true);
    expect(lines.some((l) => l.type === "added" && l.code.includes("if user is None:"))).toBe(true);
    expect(lines.some((l) => l.type === "added" && l.code.includes("HTTPException(status_code=401)"))).toBe(true);

    const cliSnippet = [
      "58 | current_match = VERSION_HEADING_PATTERN.search(content)",
      "59 | assert current_match is not None",
    ].join("\n");
    const cliLines = buildUnifiedDiffLines(
      cliSnippet,
      59,
      "Replace assert with explicit check.",
      "B101",
      "scripts/prepare_release.py"
    );
    expect(cliLines.some((l) => l.type === "added" && l.code.includes("ValueError"))).toBe(true);
    expect(cliLines.some((l) => l.code.includes("HTTPException"))).toBe(false);
  });

  it("extracts suggested fix lines for B602 shell=True and B324 weak hashes", () => {
    expect(extractSuggestedCodeLines(null, "subprocess.Popen(cmd, shell=True)", "B602")).toEqual([
      "subprocess.Popen(cmd, shell=False)",
    ]);
    expect(extractSuggestedCodeLines(null, "hashlib.md5(secret)", "B324")).toEqual([
      "hashlib.sha256(secret)",
    ]);
  });

  it("extracts concise remediation summary without code blocks", () => {
    const raw = "Avoid shell=True.\n```python\nsubprocess.run(['ls'], shell=False)\n```";
    expect(extractRemediationSummary(raw)).toBe("Avoid shell=True.");
  });

  it("renders UnifiedDiffCard with added, removed, and context rows", () => {
    render(
      <UnifiedDiffCard
        showLineNumbers
        lines={[
          { lineNumber: "10", type: "context", code: "def check(x):" },
          { lineNumber: "11", type: "removed", code: "assert x is not None" },
          { lineNumber: "11", type: "added", code: "if x is None:" },
        ]}
      />
    );
    expect(screen.getByText("assert x is not None")).toBeInTheDocument();
    expect(screen.getByText("if x is None:")).toBeInTheDocument();
  });
});
