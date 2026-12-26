import { describe, expect, it } from "vitest";
import {
  formatFindingPill,
  formatRelativeTime,
  getSeverityMeta,
  isDemoUser,
  normalizeSeverityTier,
  repoOwner,
  shortRepoName,
  shortSha,
} from "../utils/severity";

describe("severity and repository formatting utilities", () => {
  it("normalizes severity tiers across P-levels and text labels", () => {
    expect(normalizeSeverityTier("P0")).toBe("P0");
    expect(normalizeSeverityTier("critical")).toBe("P0");
    expect(normalizeSeverityTier("HIGH")).toBe("P1");
    expect(normalizeSeverityTier("medium")).toBe("P2");
    expect(normalizeSeverityTier("low")).toBe("P3");
    expect(normalizeSeverityTier(null)).toBe("P4");
    expect(normalizeSeverityTier("unknown")).toBe("P4");
  });

  it("returns matching metadata for each severity tier", () => {
    expect(getSeverityMeta("HIGH").label).toBe("High");
    expect(getSeverityMeta("LOW").tier).toBe("P3");
    expect(getSeverityMeta(undefined).label).toBe("Clean");
  });

  it("formats finding pills accurately for zero and non-zero counts", () => {
    expect(formatFindingPill(0, "P4").label).toBe("0 findings");
    expect(formatFindingPill(2, "P0").label).toBe("2 findings · Critical");
    expect(formatFindingPill(3, "HIGH").label).toBe("3 findings · High");
    expect(formatFindingPill(4, "P2").label).toBe("4 findings · Medium");
    expect(formatFindingPill(1, "LOW").label).toBe("1 finding · Low");
  });

  it("extracts short repository name, owner, and 7-char commit SHA", () => {
    expect(shortRepoName("Spidey173/Dailydrop")).toBe("Dailydrop");
    expect(shortRepoName("standalone")).toBe("standalone");
    expect(repoOwner("Spidey173/Dailydrop")).toBe("Spidey173");
    expect(repoOwner("standalone")).toBe("");
    expect(shortSha("9a7f3c2e1b4d8f0a")).toBe("9a7f3c2");
    expect(shortSha("abc")).toBe("abc");
    expect(shortSha(null)).toBe("—");
  });

  it("formats relative timestamps and handles invalid dates", () => {
    const nowIso = new Date().toISOString();
    expect(formatRelativeTime(nowIso)).toBe("just now");

    const fiveMinAgo = new Date(Date.now() - 5 * 60 * 1000).toISOString();
    expect(formatRelativeTime(fiveMinAgo)).toBe("5m ago");

    const threeHoursAgo = new Date(Date.now() - 3 * 3600 * 1000).toISOString();
    expect(formatRelativeTime(threeHoursAgo)).toBe("3h ago");

    expect(formatRelativeTime("not-a-date")).toBe("—");
    expect(formatRelativeTime(undefined)).toBe("—");
  });

  it("distinguishes demo accounts from connected GitHub accounts", () => {
    expect(
      isDemoUser({
        id: 1,
        email: "demo@nichirin.dev",
        full_name: "Demo User",
        github_connected: false,
        created_at: "2026-01-01T00:00:00Z",
      })
    ).toBe(true);

    expect(
      isDemoUser({
        id: 2,
        email: "demo@nichirin.dev",
        full_name: "Demo User",
        github_connected: true,
        github_username: "Spidey173",
        created_at: "2026-01-01T00:00:00Z",
      })
    ).toBe(false);

    expect(isDemoUser(null)).toBe(false);
  });
});
