import type { User } from "../types/api";

export type SeverityTier = "P0" | "P1" | "P2" | "P3" | "P4";

export interface SeverityMeta {
  tier: SeverityTier;
  label: string;
  shortLabel: string;
  badgeClass: string;
  dotClass: string;
  barClass: string;
  textClass: string;
  hex: string;
}

export const SEVERITY_META: Record<SeverityTier, SeverityMeta> = {
  P0: {
    tier: "P0",
    label: "Critical",
    shortLabel: "Critical",
    badgeClass: "bg-[#F3E8FF] text-[#6E1FAA]",
    dotClass: "bg-[#6E1FAA]",
    barClass: "bg-[#6E1FAA]",
    textClass: "text-[#6E1FAA]",
    hex: "#6E1FAA",
  },
  P1: {
    tier: "P1",
    label: "High",
    shortLabel: "High",
    badgeClass: "bg-[#FCE8E6] text-[#BC240E]",
    dotClass: "bg-[#C2220B]",
    barClass: "bg-[#C2220B]",
    textClass: "text-[#BC240E]",
    hex: "#C2220B",
  },
  P2: {
    tier: "P2",
    label: "Medium",
    shortLabel: "Medium",
    badgeClass: "bg-[#FEF3DF] text-[#B85104]",
    dotClass: "bg-[#D87504]",
    barClass: "bg-[#D87504]",
    textClass: "text-[#B85104]",
    hex: "#D87504",
  },
  P3: {
    tier: "P3",
    label: "Low",
    shortLabel: "Low",
    badgeClass: "bg-[#E8F0FE] text-[#2051D6]",
    dotClass: "bg-[#2163E9]",
    barClass: "bg-[#2163E9]",
    textClass: "text-[#2051D6]",
    hex: "#2163E9",
  },
  P4: {
    tier: "P4",
    label: "Clean",
    shortLabel: "Clean",
    badgeClass: "bg-[#E3F5EB] text-[#1A6B3E]",
    dotClass: "bg-[#1A6B3E]",
    barClass: "bg-[#1A6B3E]",
    textClass: "text-[#1A6B3E]",
    hex: "#1A6B3E",
  },
};

export function normalizeSeverityTier(raw: string | null | undefined): SeverityTier {
  const upper = (raw ?? "").trim().toUpperCase();
  if (upper === "P0" || upper === "CRITICAL") return "P0";
  if (upper === "P1" || upper === "HIGH") return "P1";
  if (upper === "P2" || upper === "MEDIUM") return "P2";
  if (upper === "P3" || upper === "LOW") return "P3";
  return "P4";
}

export function getSeverityMeta(raw: string | null | undefined): SeverityMeta {
  return SEVERITY_META[normalizeSeverityTier(raw)];
}

export function formatFindingPill(
  findingsCount: number,
  riskLevel?: string | null
): { label: string; className: string } {
  if (findingsCount <= 0) {
    return {
      label: "0 findings",
      className: "bg-[#F0EEEC] text-[#5C5652]",
    };
  }
  const meta = getSeverityMeta(riskLevel);
  const noun = findingsCount === 1 ? "finding" : "findings";
  return {
    label: `${findingsCount} ${noun} · ${meta.label}`,
    className: meta.badgeClass,
  };
}

export function shortRepoName(fullName: string): string {
  const parts = fullName.split("/");
  return parts[parts.length - 1] || fullName;
}

export function repoOwner(fullName: string): string {
  const parts = fullName.split("/");
  return parts.length > 1 ? (parts[0] ?? "") : "";
}

export function shortSha(sha: string | null | undefined): string {
  if (!sha) return "—";
  return sha.length > 7 ? sha.slice(0, 7) : sha;
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return "—";
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return "just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDays = Math.floor(diffHr / 24);
  if (diffDays < 30) return `${diffDays}d ago`;
  return new Date(ts).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

export function isDemoUser(user: User | null | undefined): boolean {
  if (!user) return false;
  if (user.github_connected) return false;
  const email = user.email.toLowerCase();
  const name = user.full_name.toLowerCase();
  return email.includes("demo@") || name.includes("demo");
}
