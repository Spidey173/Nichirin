import { Check, Loader2, X } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { api } from "../../api/endpoints";
import type { PullRequest } from "../../types/api";
import { getSeverityMeta, normalizeSeverityTier, type SeverityTier } from "../../utils/severity";

interface SeverityBadgeProps {
  severity: string | null | undefined;
  showLabel?: boolean;
  compact?: boolean;
}

export function SeverityBadge({ severity, compact = false }: SeverityBadgeProps) {
  const meta = getSeverityMeta(severity);
  return (
    <span
      className={`inline-flex shrink-0 items-center rounded-full font-semibold ${
        compact ? "px-2.5 py-0.5 text-[11px]" : "px-3 py-1 text-[12px]"
      } ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}

interface RiskTierBadgeProps {
  riskLevel: string;
  riskScore?: number;
}

export function RiskTierBadge({ riskLevel }: RiskTierBadgeProps) {
  const tier: SeverityTier = normalizeSeverityTier(riskLevel);
  const meta = getSeverityMeta(tier);
  return (
    <span
      className={`inline-flex shrink-0 items-center rounded-full px-3 py-1 text-[12px] font-semibold ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}

interface PageHeaderProps {
  title: string;
  description?: string;
  actions?: ReactNode;
}

export function PageHeader({ title, description, actions }: PageHeaderProps) {
  return (
    <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-start">
      <div className="min-w-0">
        <h1 className="text-[32px] font-bold leading-tight tracking-[-0.03em] text-[#1F1715] sm:text-[38px]">
          {title}
        </h1>
        {description ? (
          <p className="mt-1.5 text-[15.5px] text-[#7A736E]">{description}</p>
        ) : null}
      </div>
      {actions ? (
        <div className="flex shrink-0 flex-wrap items-center gap-2.5 sm:pt-1.5">{actions}</div>
      ) : null}
    </div>
  );
}

interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
}

export function EmptyState({ title, description, action }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-[#DFDAD4] bg-white px-8 py-12 text-center">
      <p className="text-[15px] font-semibold text-[#1F1715]">{title}</p>
      <p className="mt-1.5 max-w-sm text-[13px] leading-relaxed text-[#7A736E]">{description}</p>
      {action ? <div className="mt-5">{action}</div> : null}
    </div>
  );
}

interface CopyButtonProps {
  text: string;
  label?: string;
}

export function CopyButton({ text, label = "Copy fix" }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  function handleCopy() {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      className="inline-flex items-center gap-1.5 rounded-xl border border-[#E5E0DA] bg-white px-5 py-2.5 text-[14px] font-semibold text-[#1F1715] transition-colors hover:bg-[#FAF8F6]"
    >
      {copied ? (
        <>
          <Check className="h-3.5 w-3.5 text-[#1A6B3E]" />
          <span className="text-[#1A6B3E]">Copied</span>
        </>
      ) : (
        <span>{label}</span>
      )}
    </button>
  );
}

export interface DiffLine {
  lineNumber?: number | string;
  type: "context" | "removed" | "added";
  code: string;
}

export function buildUnifiedDiffLines(
  codeSnippet: string | null,
  lineNumber: number,
  remediation: string | null,
  ruleId?: string,
  filePath?: string
): DiffLine[] {
  const rawLines = codeSnippet ? codeSnippet.replace(/\r\n/g, "\n").split("\n") : [];
  const parsed = rawLines.map((line, idx) => {
    const m = /^\s*(\d+)\s*[|:]\s?(.*)$/.exec(line);
    if (m) {
      return { num: Number(m[1]), code: m[2] ?? "" };
    }
    const inferred = Math.max(1, lineNumber - Math.floor(rawLines.length / 2)) + idx;
    return { num: inferred, code: line };
  });

  const targetRow = parsed.find((r) => r.num === lineNumber);
  const suggestedLines = extractSuggestedCodeLines(remediation, targetRow?.code, ruleId, filePath);

  if (parsed.length === 0) {
    if (suggestedLines.length > 0) {
      return suggestedLines.map((code, idx) => ({
        lineNumber: lineNumber + idx,
        type: "added",
        code,
      }));
    }
    return [];
  }

  const out: DiffLine[] = [];
  let inserted = false;
  let lineOffset = 0;

  for (const row of parsed) {
    if (row.num === lineNumber) {
      out.push({ lineNumber: row.num, type: "removed", code: row.code });
      if (suggestedLines.length > 0) {
        const leadingSpaces = /^(\s*)/.exec(row.code)?.[1] ?? "";
        suggestedLines.forEach((sLine, idx) => {
          const formatted = `${leadingSpaces}${sLine}`;
          out.push({ lineNumber: row.num + idx, type: "added", code: formatted });
        });
        lineOffset = Math.max(0, suggestedLines.length - 1);
      }
      inserted = true;
    } else {
      out.push({ lineNumber: row.num + lineOffset, type: "context", code: row.code });
    }
  }

  if (!inserted && suggestedLines.length > 0) {
    suggestedLines.forEach((sLine, idx) => {
      out.push({ lineNumber: lineNumber + idx, type: "added", code: sLine });
    });
  }

  return out;
}

function isAuthAssertContext(varName: string, filePath?: string): boolean {
  const lowPath = (filePath ?? "").replace(/\\/g, "/").toLowerCase();
  if (/(?:^|\/)(?:scripts?|bin|cli|tools?|manage\.py|setup\.py)(?:\/|$)/.test(lowPath)) {
    return false;
  }
  const lowVar = varName.split(".").pop()?.toLowerCase() ?? "";
  if (["user", "current_user", "active_user", "admin_user", "token", "auth_user", "session"].includes(lowVar)) {
    return true;
  }
  return /(?:auth|routes|endpoints|deps|security|permission)/.test(lowPath);
}

export function extractSuggestedCodeLines(
  remediation: string | null,
  vulnerableLine?: string,
  ruleId?: string,
  filePath?: string
): string[] {
  if (remediation) {
    const lines = remediation
      .replace(/\r\n/g, "\n")
      .split("\n")
      .map((l) => l.trimEnd())
      .filter((l) => l.trim().length > 0);
    if (lines.length > 1) {
      const tail = lines.slice(1);
      const codeLines = tail.filter((l) => /[()=[\]{}:]/.test(l) && !l.trim().endsWith("."));
      if (codeLines.length > 0) return codeLines;
      const last = lines[lines.length - 1] ?? "";
      if (/[()=[\]{}:]/.test(last) && !last.trim().endsWith(".")) {
        return [last];
      }
    }
  }

  // Rule-aware fallback patches when backend remediation is prose-only
  const v = (vulnerableLine ?? "").trim();
  const rule = (ruleId ?? "").toUpperCase();

  if (rule === "B101" || v.startsWith("assert ")) {
    const notNone = /^assert\s+([a-zA-Z_][\w.]*)\s+is\s+not\s+None/.exec(v);
    if (notNone && notNone[1]) {
      const varName = notNone[1];
      if (isAuthAssertContext(varName, filePath)) {
        return [`if ${varName} is None:`, `    raise HTTPException(status_code=401)`];
      }
      return [`if ${varName} is None:`, `    raise ValueError("${varName} must not be None")`];
    }
    const eq = /^assert\s+(.+?)\s*==\s*(.+?)(?:,|$)/.exec(v);
    if (eq && eq[1] && eq[2]) {
      const lhs = eq[1].trim();
      const rhs = eq[2].trim();
      if (isAuthAssertContext(lhs, filePath)) {
        return [`if ${lhs} != ${rhs}:`, `    raise PermissionError("Authorization check failed")`];
      }
      return [`if ${lhs} != ${rhs}:`, `    raise ValueError("Validation check failed")`];
    }
    const cond = v.replace(/^assert\s+/, "").split(",")[0]?.trim();
    if (cond) {
      return [`if not (${cond}):`, `    raise ValueError("Validation check failed")`];
    }
  }

  if (rule === "B602" || v.includes("shell=True")) {
    return [v.replace(/shell\s*=\s*True/, "shell=False")];
  }

  if (rule === "B324" || v.includes("hashlib.sha1") || v.includes("hashlib.md5")) {
    return [v.replace(/hashlib\.(sha1|md5)/, "hashlib.sha256")];
  }

  return [];
}

export function extractRemediationSummary(remediation: string | null): string {
  if (!remediation) return "";
  const withoutFences = remediation.replace(/```[\s\S]*?```/g, "");
  const lines = withoutFences
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length <= 1) return lines[0] ?? "";
  const codeSet = new Set(extractSuggestedCodeLines(remediation).map((l) => l.trim()));
  const prose = lines.filter((l) => !codeSet.has(l));
  return prose.join(" ") || lines[0] || "";
}

interface UnifiedDiffCardProps {
  lines: DiffLine[];
  showLineNumbers?: boolean;
}

export function UnifiedDiffCard({ lines, showLineNumbers = true }: UnifiedDiffCardProps) {
  if (lines.length === 0) return null;

  const nonEmpty = lines.filter((l) => l.code.trim().length > 0);
  const minIndent =
    nonEmpty.length > 0
      ? Math.min(...nonEmpty.map((l) => /^(\s*)/.exec(l.code)?.[1]?.length ?? 0))
      : 0;

  return (
    <div className="overflow-hidden rounded-xl border border-[#E8E4DF] bg-white">
      <div className="overflow-x-auto py-3 font-mono text-[14px] leading-[1.8]">
        {lines.map((row, idx) => {
          const rowBg =
            row.type === "removed"
              ? "bg-[#FCE3DF]"
              : row.type === "added"
                ? "bg-[#E0F3E7]"
                : "bg-white";
          const sign = row.type === "removed" ? "-" : row.type === "added" ? "+" : " ";
          const signColor =
            row.type === "removed"
              ? "text-[#BC240E]"
              : row.type === "added"
                ? "text-[#1A6B3E]"
                : "text-transparent";
          const cleanCode = minIndent > 0 ? row.code.slice(minIndent) : row.code;

          return (
            <div key={idx} className={`flex items-baseline px-5 ${rowBg}`}>
              {showLineNumbers && row.lineNumber !== undefined ? (
                <span className="w-8 shrink-0 select-none text-left text-[13px] text-[#7A736E]">
                  {row.lineNumber}
                </span>
              ) : null}
              <span className={`w-5 shrink-0 select-none font-semibold ${signColor}`}>{sign}</span>
              <span className="whitespace-pre text-[#1F1715]">{cleanCode || " "}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

interface SlideOverDrawerProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: ReactNode;
  widthClass?: string;
}

export function SlideOverDrawer({
  open,
  onClose,
  title,
  subtitle,
  children,
  widthClass = "max-w-[460px]",
}: SlideOverDrawerProps) {
  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div
        className="fixed inset-0 bg-black/35 backdrop-blur-[1px]"
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        className={`relative z-10 flex h-full w-full ${widthClass} flex-col bg-white shadow-2xl`}
      >
        <div className="cs-drawer-header-bg flex items-start justify-between gap-4 px-6 py-5 text-white">
          <div className="min-w-0">
            <h2 className="truncate text-[17px] font-bold tracking-tight text-white">{title}</h2>
            {subtitle ? (
              <p className="mt-0.5 truncate text-[13px] text-white/85">{subtitle}</p>
            ) : null}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={`Close ${title}`}
            className="shrink-0 rounded-lg px-2 py-1 text-[13px] font-medium text-white/90 transition-colors hover:bg-white/15 hover:text-white"
          >
            Close
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
      </div>
    </div>
  );
}

interface ScanModalProps {
  open: boolean;
  onClose: () => void;
  onScanned: (pr: PullRequest) => void;
}

export function ScanModal({ open, onClose, onScanned }: ScanModalProps) {
  const [prUrl, setPrUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [demoLoading, setDemoLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!prUrl.trim()) return;
    setError(null);
    setLoading(true);
    try {
      const pr = await api.scanPullRequest(prUrl.trim());
      setPrUrl("");
      onScanned(pr);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to scan repository or pull request.");
    } finally {
      setLoading(false);
    }
  }

  async function handleDemoScan() {
    setError(null);
    setDemoLoading(true);
    try {
      const pr = await api.demoScan();
      onScanned(pr);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run sample scan.");
    } finally {
      setDemoLoading(false);
    }
  }

  const busy = loading || demoLoading;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center px-4"
      role="dialog"
      aria-modal="true"
      aria-label="Run a new security scan"
    >
      <div
        className="fixed inset-0 bg-black/35 backdrop-blur-[1px]"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative z-10 w-full max-w-[480px] rounded-[20px] bg-white p-7 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="text-[19px] font-bold tracking-tight text-[#1F1715]">New scan</h2>
            <p className="mt-1 text-[13px] text-[#7A736E]">
              Paste a GitHub repository or pull request link to scan Python files.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="rounded-lg p-1.5 text-[#7A736E] hover:bg-[#FAF8F6] hover:text-[#1F1715]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-4">
          <div>
            <label htmlFor="modal-scan-input" className="sr-only">
              GitHub Repository or Pull Request URL
            </label>
            <input
              id="modal-scan-input"
              type="text"
              required
              autoFocus
              value={prUrl}
              onChange={(e) => setPrUrl(e.target.value)}
              placeholder="owner/repo or https://github.com/owner/repo/pull/12"
              className="w-full rounded-xl border border-[#E5E0DA] bg-[#FAF8F6] px-4 py-3 font-mono text-[13px] text-[#1F1715] placeholder:font-sans placeholder:text-[#8A837E] focus:border-[#931809] focus:bg-white focus:outline-none"
            />
          </div>

          {error ? (
            <p role="alert" className="rounded-xl bg-[#FCE8E6] px-4 py-2.5 text-[13px] text-[#BC240E]">
              {error}
            </p>
          ) : null}

          <div className="flex flex-wrap items-center justify-end gap-2.5 pt-1">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleDemoScan()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#E5E0DA] bg-white px-4 py-2.5 text-[13px] font-medium text-[#1F1715] transition-colors hover:bg-[#FAF8F6] disabled:opacity-50"
            >
              {demoLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
              <span>{demoLoading ? "Running..." : "Try sample scan"}</span>
            </button>
            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center gap-2 rounded-xl bg-[#1F1715] px-5 py-2.5 text-[13px] font-medium text-white transition-colors hover:bg-[#322724] disabled:opacity-50"
            >
              {loading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
              <span>{loading ? "Scanning..." : "Run scan"}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
