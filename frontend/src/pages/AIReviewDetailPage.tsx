import { Loader2 } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/endpoints";
import { ErrorBanner } from "../components/common/ErrorBanner";
import {
  buildUnifiedDiffLines,
  CopyButton,
  EmptyState,
  extractRemediationSummary,
  extractSuggestedCodeLines,
  SeverityBadge,
  SlideOverDrawer,
  UnifiedDiffCard,
  type DiffLine,
} from "../components/common/WorkbenchPrimitives";
import type { AIReview, SecurityFinding } from "../types/api";
import { shortRepoName } from "../utils/severity";

interface ChatMessage {
  role: "user" | "assistant";
  text: string;
  pending?: boolean;
  groundedFiles?: string[];
  provider?: string;
}

interface PlainSummary {
  verdict: string;
  whatItDoes: string;
  highlights: string[];
  techStack: string[];
  accessControl: string;
  rawFallback: string;
}

const KNOWN_TECH_STACK: Array<{ label: string; pattern: RegExp }> = [
  { label: "FastAPI", pattern: /\bfastapi\b/i },
  { label: "SQLAlchemy", pattern: /\bsqlalchemy\b/i },
  { label: "PostgreSQL", pattern: /\bpostgres(?:ql)?\b/i },
  { label: "Alembic", pattern: /\balembic\b/i },
  { label: "Pydantic", pattern: /\bpydantic\b/i },
  { label: "Flask", pattern: /\bflask\b/i },
  { label: "Django", pattern: /\bdjango\b/i },
  { label: "React", pattern: /\breact\b/i },
  { label: "TypeScript", pattern: /\btypescript\b/i },
  { label: "Next.js", pattern: /\bnext\.?js\b/i },
  { label: "Tailwind", pattern: /\btailwind\b/i },
  { label: "Redis", pattern: /\bredis\b/i },
  { label: "Celery", pattern: /\bcelery\b/i },
  { label: "Docker", pattern: /\bdocker\b/i },
  { label: "SQLite", pattern: /\bsqlite\b/i },
  { label: "MongoDB", pattern: /\bmongodb\b/i },
  { label: "Node.js", pattern: /\bnode\.?js\b/i },
  { label: "Express", pattern: /\bexpress\b/i },
  { label: "GraphQL", pattern: /\bgraphql\b/i },
];

function getTargetSnippetLine(codeSnippet: string | null, lineNumber: number): string {
  if (!codeSnippet) return "";
  for (const raw of codeSnippet.replace(/\r\n/g, "\n").split("\n")) {
    const m = /^\s*(\d+)\s*[|:]\s?(.*)$/.exec(raw);
    if (m && Number(m[1]) === lineNumber) {
      return m[2] ?? "";
    }
  }
  return "";
}

function formatAssessmentSummary(review: AIReview): string {
  if (review.findings_count === 0) {
    return "No security issues detected in the files scanned.";
  }

  const raw = (review.summary || "").replace(/`/g, "").trim();
  const autoMatch =
    /found\s+(\d+)\s+security\s+issue\(s\)\s*\((\d+)\s+high,\s*(\d+)\s+medium,\s*(\d+)\s+low\)/i.exec(
      raw
    );
  if (autoMatch) {
    const total = Number(autoMatch[1]);
    const high = Number(autoMatch[2]);
    const medium = Number(autoMatch[3]);
    const low = Number(autoMatch[4]);

    if (total === 1 && low === 1 && high === 0 && medium === 0) {
      return "One low-severity issue. No high or medium issues in the files scanned.";
    }
    const parts: string[] = [];
    if (high > 0) parts.push(`${high} high`);
    if (medium > 0) parts.push(`${medium} medium`);
    if (low > 0) parts.push(`${low} low`);
    return `${total} security ${total === 1 ? "issue" : "issues"} detected (${parts.join(", ")}) in the files scanned.`;
  }

  return raw;
}

function formatFindingExplanation(finding: SecurityFinding): string {
  const rule = (finding.rule_id || "").toUpperCase();
  if (rule === "B101") {
    return "Python drops assert statements under -O, so use an explicit check.";
  }
  const rem = extractRemediationSummary(finding.remediation).replace(/`/g, "").trim();
  return rem || finding.message.replace(/`/g, "").trim();
}

function parsePlainSummary(raw: string): PlainSummary {
  const result: PlainSummary = {
    verdict: "",
    whatItDoes: "",
    highlights: [],
    techStack: [],
    accessControl: "",
    rawFallback: raw.trim(),
  };

  let inHighlights = false;
  for (const rawLine of raw.split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;
    const low = line.toLowerCase();

    if (low.startsWith("verdict:")) {
      inHighlights = false;
      result.verdict = line.slice(line.indexOf(":") + 1).trim();
    } else if (low.startsWith("what it does:") || low.startsWith("overview:")) {
      inHighlights = false;
      result.whatItDoes = line.slice(line.indexOf(":") + 1).trim();
    } else if (low.startsWith("access control:") || low.startsWith("authentication:")) {
      inHighlights = false;
      result.accessControl = line.slice(line.indexOf(":") + 1).trim();
    } else if (low.startsWith("highlights:")) {
      inHighlights = true;
    } else if (low.startsWith("tech stack:") || low.startsWith("tech_stack:")) {
      inHighlights = false;
      result.techStack = line
        .slice(line.indexOf(":") + 1)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (line.startsWith("-") && inHighlights) {
      const cleaned = line.replace(/^-\s*/, "").trim();
      if (cleaned) result.highlights.push(cleaned);
    }
  }

  // Enrich plain-prose summaries from the backend into structured overview + tech stack pills + access control
  const paragraphs = raw
    .split(/\n\s*\n/)
    .map((p) => p.replace(/\s+/g, " ").trim())
    .filter(Boolean);

  if (!result.whatItDoes && !result.verdict && paragraphs.length > 0) {
    result.whatItDoes = paragraphs[0] ?? "";
  }

  if (result.techStack.length === 0) {
    const detected = KNOWN_TECH_STACK.filter((item) => item.pattern.test(raw)).map(
      (item) => item.label
    );
    if (detected.length > 0) {
      result.techStack = detected.slice(0, 8);
    }
  }

  if (!result.accessControl) {
    const sentences = raw
      .replace(/\n+/g, " ")
      .split(/(?<=[.!?])\s+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const authSentence = sentences.find((s) =>
      /\b(access control|authentication|jwt|argon2|oauth|bearer token|rbac|admin guard)/i.test(s)
    );
    if (authSentence) {
      const cleanedAuth = authSentence
        .replace(/^Access control uses\s+/i, "")
        .replace(/^Authentication uses\s+/i, "");
      result.accessControl =
        cleanedAuth.charAt(0).toUpperCase() + cleanedAuth.slice(1);
    }
  }

  return result;
}

function renderInline(text: string) {
  const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return tokens.map((tok, idx) => {
    if (tok.startsWith("**") && tok.endsWith("**") && tok.length > 4) {
      return (
        <strong key={idx} className="font-semibold text-[#1F1715]">
          {tok.slice(2, -2)}
        </strong>
      );
    }
    if (tok.startsWith("`") && tok.endsWith("`") && tok.length > 2) {
      return (
        <code
          key={idx}
          className="rounded-md bg-[#F3F1EE] px-1.5 py-0.5 font-mono text-[12.5px] text-[#1F1715]"
        >
          {tok.slice(1, -1)}
        </code>
      );
    }
    return <span key={idx}>{tok}</span>;
  });
}

function AssistantMessageContent({
  text,
  fallbackDiffLines,
}: {
  text: string;
  fallbackDiffLines?: DiffLine[];
}) {
  const hasCodeBlock = /```[\s\S]*?```/.test(text);
  const blocks = text.split(/(```[\s\S]*?```)/g).filter((b) => b.trim().length > 0);
  const mentionsSecurityFix =
    !hasCodeBlock &&
    Boolean(fallbackDiffLines && fallbackDiffLines.length > 0) &&
    /\b(fix|assert|b101|b602|b324|security|finding|vulnerability|auth\.py)\b/i.test(text);

  return (
    <div className="space-y-3.5 text-[14.5px] leading-relaxed text-[#1F1715]">
      {blocks.map((block, idx) => {
        if (block.startsWith("```") && block.endsWith("```")) {
          const inner = block.replace(/^```[a-zA-Z0-9_-]*\n?/, "").replace(/\n?```$/, "");
          const rawLines = inner.split("\n");
          const diffLines: DiffLine[] = rawLines.map((line) => {
            const numSign = /^\s*(\d+)\s+([+-])\s?(.*)$/.exec(line);
            if (numSign) {
              return {
                lineNumber: numSign[1],
                type: numSign[2] === "-" ? "removed" : "added",
                code: numSign[3] ?? "",
              };
            }
            const signOnly = /^([+-])\s?(.*)$/.exec(line);
            if (signOnly) {
              return {
                type: signOnly[1] === "-" ? "removed" : "added",
                code: signOnly[2] ?? "",
              };
            }
            const numOnly = /^\s*(\d+)\s{2,}(.*)$/.exec(line);
            if (numOnly) {
              return {
                lineNumber: numOnly[1],
                type: "context",
                code: numOnly[2] ?? "",
              };
            }
            return { type: "context", code: line };
          });
          const hasLineNums = diffLines.some((l) => l.lineNumber !== undefined);
          return <UnifiedDiffCard key={idx} lines={diffLines} showLineNumbers={hasLineNums} />;
        }

        const lines = block.split("\n").filter((l) => l.trim().length > 0);
        return (
          <div key={idx} className="space-y-2">
            {lines.map((line, lIdx) => {
              const trimmed = line.trim();
              if (trimmed.startsWith("- ")) {
                return (
                  <div key={lIdx} className="flex items-start gap-2.5 pl-1">
                    <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-[#931809]" />
                    <span>{renderInline(trimmed.slice(2))}</span>
                  </div>
                );
              }
              return <p key={lIdx}>{renderInline(trimmed)}</p>;
            })}
          </div>
        );
      })}

      {mentionsSecurityFix && fallbackDiffLines ? (
        <UnifiedDiffCard lines={fallbackDiffLines} showLineNumbers />
      ) : null}
    </div>
  );
}

function PlainSummaryPanel({ raw }: { raw: string }) {
  const parsed = parsePlainSummary(raw);
  const hasStructured =
    Boolean(parsed.verdict) ||
    Boolean(parsed.whatItDoes) ||
    parsed.highlights.length > 0 ||
    parsed.techStack.length > 0 ||
    Boolean(parsed.accessControl);

  if (!hasStructured) {
    return (
      <div className="mt-5 space-y-3 text-[15px] leading-relaxed text-[#2C2623]">
        {parsed.rawFallback.split("\n").map((line, i) => (
          <p key={i}>{line}</p>
        ))}
      </div>
    );
  }

  return (
    <div className="mt-5 space-y-6">
      {parsed.whatItDoes || parsed.verdict ? (
        <p className="text-[15px] leading-relaxed text-[#2C2623]">
          {parsed.whatItDoes || parsed.verdict}
        </p>
      ) : null}

      {parsed.techStack.length > 0 ? (
        <div>
          <h3 className="text-[15.5px] font-bold text-[#1F1715]">Tech stack</h3>
          <div className="mt-3 flex flex-wrap gap-2">
            {parsed.techStack.map((tech) => (
              <span
                key={tech}
                className="rounded-full bg-[#F1EFEC] px-3.5 py-1.5 text-[13.5px] font-medium text-[#2C2623]"
              >
                {tech}
              </span>
            ))}
          </div>
        </div>
      ) : null}

      {parsed.accessControl ? (
        <div>
          <h3 className="text-[15.5px] font-bold text-[#1F1715]">Access control</h3>
          <p className="mt-2 text-[15px] leading-relaxed text-[#2C2623]">{parsed.accessControl}</p>
        </div>
      ) : parsed.highlights.length > 0 ? (
        <div>
          <h3 className="text-[15.5px] font-bold text-[#1F1715]">Highlights</h3>
          <ul className="mt-2 space-y-1.5 text-[15px] leading-relaxed text-[#2C2623]">
            {parsed.highlights.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

export function AIReviewDetailPage() {
  const { prId } = useParams<{ prId: string }>();
  const numericPrId = Number(prId);

  const [review, setReview] = useState<AIReview | null>(null);
  const [prFindings, setPrFindings] = useState<SecurityFinding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeMode, setActiveMode] = useState<"summary" | "snippets">("summary");
  const [assistantOpen, setAssistantOpen] = useState(false);

  const [summarizing, setSummarizing] = useState(false);
  const [summaryError, setSummaryError] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [question, setQuestion] = useState("");
  const [asking, setAsking] = useState(false);
  const bottomRef = useRef<HTMLDivElement | null>(null);
  const autoSummarizedPrRef = useRef<number | null>(null);

  const loadData = useCallback(async () => {
    setError(null);
    setSummaryError(null);
    setLoading(true);
    try {
      const [list, allFindings] = await Promise.all([
        api.listAIReviews(),
        api.listFindings("ALL"),
      ]);
      const found = list.find((r) => r.pull_request_id === numericPrId) ?? null;
      setReview(found);
      setPrFindings(allFindings.filter((f) => f.pull_request_id === numericPrId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load repository review.");
    } finally {
      setLoading(false);
    }
  }, [numericPrId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const fetchSummary = useCallback(async (targetPrId: number) => {
    setSummarizing(true);
    setSummaryError(null);
    try {
      const res = await api.summarizeRepo(targetPrId);
      setReview((prev) =>
        prev && prev.pull_request_id === targetPrId
          ? { ...prev, project_summary: res.project_summary }
          : prev
      );
    } catch (err) {
      setSummaryError(err instanceof Error ? err.message : "Failed to generate project summary.");
    } finally {
      setSummarizing(false);
    }
  }, []);

  useEffect(() => {
    if (
      review &&
      !review.project_summary &&
      autoSummarizedPrRef.current !== review.pull_request_id
    ) {
      autoSummarizedPrRef.current = review.pull_request_id;
      void fetchSummary(review.pull_request_id);
    }
  }, [review, fetchSummary]);

  useEffect(() => {
    if (assistantOpen) {
      bottomRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [messages, asking, assistantOpen]);

  async function handleAsk(promptText: string) {
    if (!review) return;
    const cleaned = promptText.trim();
    if (!cleaned) return;

    const prevMessages = messages;
    const recentHistory = messages.slice(-8).map((msg) => ({
      role: msg.role,
      content: msg.text,
    }));

    // Optimistic UI: render the user's message immediately before the server replies
    setAsking(true);
    setError(null);
    setQuestion("");
    setMessages((prev) => [...prev, { role: "user", text: cleaned, pending: true }]);

    try {
      const res = await api.chatRepo(review.pull_request_id, cleaned, recentHistory);
      setMessages((prev) => [
        ...prev.map((m, idx) => (idx === prev.length - 1 ? { ...m, pending: false } : m)),
        {
          role: "assistant",
          text: res.answer,
          groundedFiles: res.grounded_files,
          provider: res.provider,
        },
      ]);
    } catch (err) {
      // Roll back optimistic message and restore input so the user can retry without retyping
      setMessages(prevMessages);
      setQuestion(cleaned);
      setError(err instanceof Error ? err.message : "Failed to get an answer.");
    } finally {
      setAsking(false);
    }
  }

  const primaryFinding = prFindings[0] ?? null;

  const primaryDiffLines = useMemo(() => {
    if (!primaryFinding) return [];
    return buildUnifiedDiffLines(
      primaryFinding.code_snippet,
      primaryFinding.line_number,
      primaryFinding.remediation,
      primaryFinding.rule_id,
      primaryFinding.file_path
    );
  }, [primaryFinding]);

  const primaryCopyFix = useMemo(() => {
    if (!primaryFinding) return "";
    const targetLine = getTargetSnippetLine(
      primaryFinding.code_snippet,
      primaryFinding.line_number
    );
    const suggested = extractSuggestedCodeLines(
      primaryFinding.remediation,
      targetLine,
      primaryFinding.rule_id,
      primaryFinding.file_path
    );
    if (suggested.length > 0) return suggested.join("\n");
    return primaryFinding.remediation ?? primaryFinding.message;
  }, [primaryFinding]);

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="h-12 w-64 animate-pulse rounded-xl bg-[#EFECE7]" />
        <div className="cs-card h-96 animate-pulse" />
      </div>
    );
  }

  if (!review) {
    return (
      <div className="space-y-6">
        <Link to="/ai-reviews" className="text-[14px] font-medium text-[#7A736E] hover:text-[#1F1715]">
          ← AI reviews
        </Link>
        <EmptyState
          title="Repository review not found"
          description="This review could not be located. Return to AI reviews to pick a scanned project."
        />
      </div>
    );
  }

  const repoName = shortRepoName(review.repo_full_name);
  const isClean = review.findings_count === 0;
  const starterPrompts = isClean
    ? [
        "What does this project do?",
        "How does access control work?",
        "What tech stack is used?",
      ]
    : [
        "What security issues should I fix first?",
        "What does this project do?",
        "How does authentication work?",
      ];

  return (
    <div className="flex flex-1 flex-col gap-6">
      {/* Header matching PDF Pages 7 & 8 */}
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
        <div className="min-w-0">
          <h1 className="truncate text-[32px] font-bold leading-tight tracking-[-0.03em] text-[#1F1715] sm:text-[38px]">
            {repoName}
          </h1>
          <p className="mt-1.5 text-[15.5px] text-[#7A736E]">
            <Link to="/ai-reviews" className="hover:text-[#1F1715] hover:underline">
              AI reviews
            </Link>{" "}
            / {review.pr_number === 0 ? "main branch" : `PR #${review.pr_number}`} ·{" "}
            {review.files_scanned} Python {review.files_scanned === 1 ? "file" : "files"} scanned
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 lg:pt-1.5">
          <button
            type="button"
            onClick={() => setActiveMode("summary")}
            className={`rounded-xl px-5 py-2.5 text-[14.5px] font-semibold transition-colors ${
              activeMode === "summary"
                ? "bg-[#1F1715] text-white"
                : "border border-[#E5E0DA] bg-white text-[#1F1715] hover:bg-[#FAF8F6]"
            }`}
          >
            Overview and fixes
          </button>
          <button
            type="button"
            onClick={() => setActiveMode("snippets")}
            className={`rounded-xl px-5 py-2.5 text-[14.5px] font-semibold transition-colors ${
              activeMode === "snippets"
                ? "bg-[#1F1715] text-white"
                : "border border-[#E5E0DA] bg-white text-[#1F1715] hover:bg-[#FAF8F6]"
            }`}
          >
            Code diffs ({prFindings.length})
          </button>
          <button
            type="button"
            onClick={() => setAssistantOpen(true)}
            className="rounded-xl bg-[#1F1715] px-5 py-2.5 text-[14.5px] font-semibold text-white transition-colors hover:bg-[#322724]"
          >
            Ask repo assistant
          </button>
        </div>
      </div>

      {error ? <ErrorBanner message={error} onRetry={() => void loadData()} /> : null}

      {/* MODE 1: OVERVIEW AND FIXES (PDF Pages 7 & 8) */}
      {activeMode === "summary" ? (
        <div className="grid flex-1 grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left: Security assessment */}
          <section className="cs-card flex flex-col p-8 lg:col-span-8">
            <h2 className="text-[21px] font-bold tracking-tight text-[#1F1715]">
              Security assessment
            </h2>
            <p className="mt-3.5 text-[15.5px] leading-relaxed text-[#2C2623]">
              {formatAssessmentSummary(review)}
            </p>

            {primaryFinding ? (
              <div className="mt-7">
                <h3 className="text-[15.5px] font-bold text-[#1F1715]">Recommended fix</h3>
                <p className="mt-1.5 text-[14.5px] text-[#7A736E]">
                  {primaryFinding.rule_id} · {primaryFinding.file_path}:{primaryFinding.line_number}
                </p>

                {primaryDiffLines.length > 0 ? (
                  <div className="mt-4">
                    <UnifiedDiffCard lines={primaryDiffLines} showLineNumbers />
                  </div>
                ) : null}

                <p className="mt-5 text-[15px] leading-relaxed text-[#2C2623]">
                  {formatFindingExplanation(primaryFinding)}
                </p>

                <div className="mt-6 flex flex-wrap items-center gap-3">
                  <Link
                    to="/security-findings"
                    className="rounded-xl bg-[#1F1715] px-5 py-2.5 text-[14.5px] font-semibold text-white transition-colors hover:bg-[#322724]"
                  >
                    Open findings
                  </Link>
                  <CopyButton text={primaryCopyFix} label="Copy fix" />
                </div>
              </div>
            ) : (
              <div className="mt-6 rounded-xl bg-[#E3F5EB] px-4 py-3.5 text-[15px] text-[#1A6B3E]">
                No security issues detected in the scanned Python files.
              </div>
            )}
          </section>

          {/* Right: Repository summary (auto-generated directly) */}
          <section className="cs-card flex flex-col p-8 lg:col-span-4">
            <h2 className="text-[21px] font-bold tracking-tight text-[#1F1715]">
              Repository summary
            </h2>

            {review.project_summary ? (
              <PlainSummaryPanel raw={review.project_summary} />
            ) : summaryError ? (
              <div className="mt-5 space-y-4">
                <p className="text-[14.5px] leading-relaxed text-[#BC240E]">{summaryError}</p>
                <button
                  type="button"
                  onClick={() => void fetchSummary(review.pull_request_id)}
                  className="inline-flex items-center gap-2 rounded-xl bg-[#1F1715] px-5 py-2.5 text-[14px] font-semibold text-white transition-colors hover:bg-[#322724]"
                >
                  Retry summary
                </button>
              </div>
            ) : (
              <div className="mt-5 space-y-4">
                <div className="flex items-center gap-2.5 text-[14.5px] text-[#7A736E]">
                  <Loader2 className="h-4 w-4 animate-spin text-[#931809]" />
                  <span>{summarizing ? "Generating repository summary..." : "Loading summary..."}</span>
                </div>
                <div className="space-y-2.5">
                  <div className="h-4 w-full animate-pulse rounded-lg bg-[#F5F1EE]" />
                  <div className="h-4 w-11/12 animate-pulse rounded-lg bg-[#F5F1EE]" />
                  <div className="h-4 w-3/4 animate-pulse rounded-lg bg-[#F5F1EE]" />
                </div>
                <div className="flex flex-wrap gap-2 pt-2">
                  <div className="h-7 w-20 animate-pulse rounded-full bg-[#F5F1EE]" />
                  <div className="h-7 w-24 animate-pulse rounded-full bg-[#F5F1EE]" />
                  <div className="h-7 w-20 animate-pulse rounded-full bg-[#F5F1EE]" />
                </div>
              </div>
            )}
          </section>
        </div>
      ) : (
        /* MODE 2: CODE DIFFS */
        <div className="space-y-5">
          {prFindings.length === 0 ? (
            <EmptyState
              title="No code diffs"
              description="Zero security issues were found in this scan, so there are no code patches to review."
            />
          ) : (
            prFindings.map((f) => {
              const lines = buildUnifiedDiffLines(
                f.code_snippet,
                f.line_number,
                f.remediation,
                f.rule_id,
                f.file_path
              );
              const targetLine = getTargetSnippetLine(f.code_snippet, f.line_number);
              const suggested = extractSuggestedCodeLines(
                f.remediation,
                targetLine,
                f.rule_id,
                f.file_path
              );
              const copyText =
                suggested.length > 0 ? suggested.join("\n") : (f.remediation ?? f.message);

              return (
                <article key={f.id} className="cs-card p-8">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2.5">
                        <h3 className="text-[18px] font-bold text-[#1F1715]">{f.message}</h3>
                        <SeverityBadge severity={f.severity} compact />
                      </div>
                      <p className="mt-1.5 text-[14px] text-[#7A736E]">
                        {f.rule_id} · {f.file_path}:{f.line_number}
                      </p>
                    </div>
                    <CopyButton text={copyText} label="Copy fix" />
                  </div>

                  {lines.length > 0 ? (
                    <div className="mt-5">
                      <UnifiedDiffCard lines={lines} showLineNumbers />
                    </div>
                  ) : null}

                  <p className="mt-4 text-[15px] leading-relaxed text-[#2C2623]">
                    {formatFindingExplanation(f)}
                  </p>
                </article>
              );
            })
          )}
        </div>
      )}

      {/* REPO ASSISTANT DRAWER (PDF Page 9) */}
      <SlideOverDrawer
        open={assistantOpen}
        onClose={() => setAssistantOpen(false)}
        title="Repo assistant"
        subtitle={`${repoName} · ${review.findings_count} ${
          review.findings_count === 1 ? "finding" : "findings"
        }`}
        widthClass="max-w-[520px]"
      >
        <div className="flex h-full flex-col bg-white">
          <div className="flex-1 overflow-y-auto px-6 py-6">
            {messages.length === 0 ? (
              <div className="space-y-4">
                <div className="rounded-2xl border border-[#ECE8E3] bg-[#FAF8F6] p-5">
                  <p className="text-[15px] font-semibold text-[#1F1715]">
                    Ask anything about {repoName}
                  </p>
                  <p className="mt-1.5 text-[14px] leading-relaxed text-[#7A736E]">
                    Answers are grounded in the {review.files_scanned} scanned Python files and
                    detected security findings.
                  </p>
                </div>

                <div className="space-y-2.5">
                  {starterPrompts.map((prompt) => (
                    <button
                      key={prompt}
                      type="button"
                      disabled={asking}
                      onClick={() => void handleAsk(prompt)}
                      className="block w-full rounded-xl border border-[#ECE8E3] bg-white px-4 py-3.5 text-left text-[14px] font-medium text-[#1F1715] transition-colors hover:bg-[#FAF8F6]"
                    >
                      {prompt}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="space-y-5">
                {messages.map((msg, i) =>
                  msg.role === "user" ? (
                    <div key={i} className="flex justify-end">
                      <div className="max-w-[85%] rounded-2xl bg-[#1F1715] px-4 py-3 text-[14.5px] font-medium text-white">
                        {msg.text}
                      </div>
                    </div>
                  ) : (
                    <div
                      key={i}
                      className="rounded-2xl border border-[#ECE8E3] bg-white p-5 shadow-[0_2px_10px_rgba(31,23,21,0.04)]"
                    >
                      <AssistantMessageContent
                        text={msg.text}
                        fallbackDiffLines={primaryDiffLines}
                      />
                      <p className="mt-4 text-[13px] text-[#8A837E]">
                        Based on {review.files_scanned} Python{" "}
                        {review.files_scanned === 1 ? "file" : "files"}.
                      </p>
                    </div>
                  )
                )}

                {asking ? (
                  <div className="flex items-center gap-2 text-[14px] text-[#7A736E]">
                    <Loader2 className="h-4 w-4 animate-spin text-[#931809]" />
                    <span>Thinking...</span>
                  </div>
                ) : null}

                <div ref={bottomRef} />
              </div>
            )}
          </div>

          <div className="border-t border-[#ECE8E3] bg-white p-4">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleAsk(question);
              }}
              className="flex items-center gap-2.5"
            >
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                aria-label={`Ask about ${repoName}`}
                placeholder={`Ask about ${repoName}`}
                className="flex-1 rounded-xl border border-[#E5E0DA] bg-[#FAF8F6] px-4 py-3 text-[14.5px] text-[#1F1715] placeholder:text-[#8A837E] focus:border-[#931809] focus:bg-white focus:outline-none"
              />
              <button
                type="submit"
                disabled={asking}
                className="rounded-xl bg-[#1F1715] px-5 py-3 text-[14.5px] font-semibold text-white transition-colors hover:bg-[#322724] disabled:opacity-50"
              >
                Send
              </button>
            </form>
          </div>
        </div>
      </SlideOverDrawer>
    </div>
  );
}
