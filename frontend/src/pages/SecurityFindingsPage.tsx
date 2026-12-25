import { ArrowLeft, ExternalLink, GitCommitHorizontal, Loader2, ShieldAlert } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/endpoints";
import { ErrorBanner } from "../components/common/ErrorBanner";
import {
  buildUnifiedDiffLines,
  CopyButton,
  EmptyState,
  extractRemediationSummary,
  extractSuggestedCodeLines,
  PageHeader,
  SeverityBadge,
  SlideOverDrawer,
  UnifiedDiffCard,
} from "../components/common/WorkbenchPrimitives";
import { useWorkspaceContext } from "../components/layout/AppShell";
import { DEMO_SAMPLE_FINDINGS } from "../data/demoFixtures";
import type { SecurityFinding } from "../types/api";
import { isDemoUser, shortRepoName } from "../utils/severity";

function shortFileName(filePath: string): string {
  const parts = filePath.split("/");
  return parts[parts.length - 1] || filePath;
}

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

function isAutoFixable(finding: SecurityFinding): boolean {
  const targetLine = getTargetSnippetLine(finding.code_snippet, finding.line_number);
  return (
    extractSuggestedCodeLines(
      finding.remediation,
      targetLine,
      finding.rule_id,
      finding.file_path
    ).length > 0
  );
}

function getFindingTitles(finding: SecurityFinding): { listTitle: string; detailTitle: string } {
  const rule = (finding.rule_id || "").toUpperCase();
  const lowPath = finding.file_path.toLowerCase();

  if (rule === "B101") {
    if (lowPath.includes("auth")) {
      return {
        listTitle: "Assert in auth check",
        detailTitle: "Assert used for an auth check",
      };
    }
    return {
      listTitle: "Assert used in runtime check",
      detailTitle: "Assert used for a runtime check",
    };
  }
  if (rule === "B602") {
    return {
      listTitle: "Shell command injection",
      detailTitle: "Shell command built from unchecked input",
    };
  }
  if (rule === "B324") {
    return {
      listTitle: "Weak hash algorithm",
      detailTitle: "Weak cryptographic hash detected",
    };
  }

  const firstClause = finding.message.split(/[.;]/)[0]?.trim() ?? finding.message;
  const listTitle = firstClause.length > 52 ? `${firstClause.slice(0, 49)}...` : firstClause;
  return { listTitle, detailTitle: firstClause };
}

function getWhyItMatters(finding: SecurityFinding): string {
  const rule = (finding.rule_id || "").toUpperCase();
  if (rule === "B101") {
    return "Python drops assert statements under -O, so this check would disappear.";
  }
  const remSummary = extractRemediationSummary(finding.remediation).replace(/`/g, "").trim();
  return remSummary || finding.message.replace(/`/g, "").trim();
}

function buildRecommendedCommitTitle(finding: SecurityFinding): string {
  const filename = shortFileName(finding.file_path);
  const rule = (finding.rule_id || "").toUpperCase();
  const lowPath = finding.file_path.toLowerCase();

  if (rule === "B101") {
    if (lowPath.includes("auth")) {
      return `fix(security): replace assert with explicit auth check in ${filename} (B101)`;
    }
    return `fix(security): replace assert with explicit validation in ${filename} (B101)`;
  }
  if (rule === "B602") {
    return `fix(security): disable shell=True in subprocess call in ${filename} (B602)`;
  }
  if (rule === "B324") {
    return `fix(security): upgrade weak hash algorithm to SHA-256 in ${filename} (B324)`;
  }
  if (rule) {
    return `fix(security): remediate ${rule} in ${filename}`;
  }
  return `fix(security): resolve security finding in ${filename}`;
}

function buildBatchCommitTitle(fixable: SecurityFinding[]): string {
  const uniqueFiles = new Set(fixable.map((f) => f.file_path));
  const uniqueRules = new Set(fixable.map((f) => (f.rule_id || "").toUpperCase()).filter(Boolean));
  const fileNoun = uniqueFiles.size === 1 ? "file" : "files";

  if (uniqueRules.size === 1 && uniqueRules.has("B101")) {
    return `fix(security): replace ${fixable.length} assert checks across ${uniqueFiles.size} ${fileNoun} (B101)`;
  }
  return `fix(security): remediate ${fixable.length} security findings across ${uniqueFiles.size} ${fileNoun}`;
}

export function SecurityFindingsPage() {
  const { user } = useWorkspaceContext();
  const demoAccount = isDemoUser(user);

  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [publishDrawerOpen, setPublishDrawerOpen] = useState(false);
  const [commitScope, setCommitScope] = useState<"all" | "single">("all");
  const [commitTitle, setCommitTitle] = useState("");
  const [publishing, setPublishing] = useState(false);
  const [committedFindingIds, setCommittedFindingIds] = useState<Set<number>>(() => new Set());
  const [publishResult, setPublishResult] = useState<{
    ok: boolean;
    pending?: boolean;
    message: string;
    commentUrl?: string;
  } | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadFindings = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      setFindings(await api.listFindings("ALL"));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load security findings.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadFindings();
  }, [loadFindings]);

  const usingFixtures = demoAccount && !loading && findings.length === 0;
  const activeSource = useMemo(
    () => (usingFixtures ? DEMO_SAMPLE_FINDINGS : findings),
    [usingFixtures, findings]
  );

  useEffect(() => {
    if (activeSource.length === 0) {
      setSelectedId(null);
      return;
    }
    if (!activeSource.some((f) => f.id === selectedId)) {
      setSelectedId(activeSource[0]?.id ?? null);
    }
  }, [activeSource, selectedId]);

  const selected = useMemo(
    () => activeSource.find((f) => f.id === selectedId) ?? null,
    [activeSource, selectedId]
  );

  const sameScanFindings = useMemo(() => {
    if (!selected) return [];
    return activeSource.filter((f) => f.pull_request_id === selected.pull_request_id);
  }, [activeSource, selected]);

  const fixableInScan = useMemo(
    () => sameScanFindings.filter((f) => isAutoFixable(f)),
    [sameScanFindings]
  );

  const fixableFileCount = useMemo(
    () => new Set(fixableInScan.map((f) => f.file_path)).size,
    [fixableInScan]
  );

  const hasBatchOption = fixableInScan.length > 1;

  const openPublishDrawer = () => {
    if (!selected) return;
    setPublishResult(null);
    const defaultScope = fixableInScan.length > 1 ? "all" : "single";
    setCommitScope(defaultScope);
    setCommitTitle(
      defaultScope === "all"
        ? buildBatchCommitTitle(fixableInScan)
        : buildRecommendedCommitTitle(selected)
    );
    setPublishDrawerOpen(true);
  };

  const handleScopeChange = (nextScope: "all" | "single") => {
    if (!selected) return;
    setCommitScope(nextScope);
    setPublishResult(null);
    setCommitTitle(
      nextScope === "all"
        ? buildBatchCommitTitle(fixableInScan)
        : buildRecommendedCommitTitle(selected)
    );
  };

  const subtitle = useMemo(() => {
    const count = activeSource.length;
    if (count === 0) return "No findings detected";
    const uniqueRepos = Array.from(new Set(activeSource.map((f) => shortRepoName(f.repo_full_name))));
    const noun = count === 1 ? "finding" : "findings";
    if (uniqueRepos.length === 1) {
      return `${count} ${noun} in ${uniqueRepos[0]}`;
    }
    return `${count} ${noun} across ${uniqueRepos.length} repositories`;
  }, [activeSource]);

  const diffLines = useMemo(() => {
    if (!selected) return [];
    return buildUnifiedDiffLines(
      selected.code_snippet,
      selected.line_number,
      selected.remediation,
      selected.rule_id,
      selected.file_path
    );
  }, [selected]);

  const whyItMatters = useMemo(() => {
    if (!selected) return "";
    return getWhyItMatters(selected);
  }, [selected]);

  const copyPayload = useMemo(() => {
    if (!selected) return "";
    const targetLine = getTargetSnippetLine(selected.code_snippet, selected.line_number);
    const suggested = extractSuggestedCodeLines(
      selected.remediation,
      targetLine,
      selected.rule_id,
      selected.file_path
    );
    if (suggested.length > 0) return suggested.join("\n");
    return selected.remediation ?? selected.message;
  }, [selected]);

  const canPublish = selected !== null && selected.pull_request_id > 0;

  async function handlePublish() {
    if (!selected || !canPublish) return;
    const useBatch = hasBatchOption && commitScope === "all";
    const targetIds = useBatch ? fixableInScan.map((f) => f.id) : [selected.id];
    const prevCommitted = new Set(committedFindingIds);

    // Optimistic UI: immediately mark targeted finding(s) as fixed before GitHub responds
    setPublishing(true);
    setCommittedFindingIds((prev) => {
      const next = new Set(prev);
      for (const id of targetIds) next.add(id);
      return next;
    });
    setPublishResult({
      ok: true,
      pending: true,
      message: useBatch
        ? `Applying ${targetIds.length} fixes to main in 1 commit...`
        : `Applying fix to ${shortFileName(selected.file_path)} on main...`,
    });

    try {
      const res = await api.publishReview(selected.pull_request_id, {
        ...(useBatch ? { commit_all: true } : { finding_id: selected.id }),
        branch: "main",
        commit_message:
          commitTitle.trim() ||
          (useBatch
            ? buildBatchCommitTitle(fixableInScan)
            : buildRecommendedCommitTitle(selected)),
      });
      setPublishResult({
        ok: res.published,
        pending: false,
        message: res.message,
        commentUrl: res.comment_url,
      });
    } catch (err) {
      // Roll back optimistic fixed state if the commit fails
      setCommittedFindingIds(prevCommitted);
      setPublishResult({
        ok: false,
        pending: false,
        message: err instanceof Error ? err.message : "Failed to commit fix to GitHub.",
      });
    } finally {
      setPublishing(false);
    }
  }

  return (
    <div className="flex flex-1 flex-col gap-6">
      <PageHeader
        title="Security findings"
        description={subtitle}
        actions={
          selected ? (
            <button
              type="button"
              onClick={openPublishDrawer}
              className="rounded-xl bg-[#1F1715] px-5 py-2.5 text-[14.5px] font-medium text-white transition-colors hover:bg-[#322724]"
            >
              Publish to GitHub
            </button>
          ) : null
        }
      />

      {error ? <ErrorBanner message={error} onRetry={() => void loadFindings()} /> : null}

      {loading ? (
        <div className="grid flex-1 grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="cs-card space-y-3 p-4 lg:col-span-4">
            {[1, 2, 3].map((n) => (
              <div key={n} className="h-16 animate-pulse rounded-xl bg-[#F5F1EE]" />
            ))}
          </div>
          <div className="cs-card min-h-[460px] animate-pulse lg:col-span-8" />
        </div>
      ) : activeSource.length === 0 ? (
        <EmptyState
          title="No security findings"
          description="Everything looks clean so far. Scan a repository to inspect its Python files."
          action={
            <Link
              to="/repositories"
              className="rounded-xl bg-[#1F1715] px-4 py-2.5 text-[13px] font-medium text-white hover:bg-[#322724]"
            >
              Browse repositories
            </Link>
          }
        />
      ) : (
        <div className="grid flex-1 grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left: Findings List */}
          <section
            aria-label="Findings list"
            className={`cs-card flex flex-col p-3.5 lg:col-span-4 ${
              mobileDetailOpen ? "hidden lg:flex" : "flex"
            }`}
          >
            <div className="space-y-1.5 overflow-y-auto">
              {activeSource.map((f) => {
                const isSelected = selected?.id === f.id;
                const { listTitle } = getFindingTitles(f);
                return (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => {
                      setSelectedId(f.id);
                      setMobileDetailOpen(true);
                    }}
                    className={`flex w-full items-center justify-between gap-3 rounded-2xl px-4 py-4 text-left transition-colors ${
                      isSelected ? "bg-[#F5F1EE]" : "hover:bg-[#FAF8F6]"
                    }`}
                  >
                    <div className="min-w-0">
                      <p className="truncate text-[15.5px] font-semibold text-[#1F1715]">
                        {listTitle}
                      </p>
                      <p className="mt-1 truncate text-[13.5px] text-[#7A736E]">
                        {shortFileName(f.file_path)}:{f.line_number}
                      </p>
                    </div>
                    {committedFindingIds.has(f.id) ? (
                      <span className="inline-flex rounded-full bg-[#E3F5EB] px-3 py-1 text-[12px] font-semibold text-[#1A6B3E]">
                        {publishing ? "Fixing…" : "Fixed"}
                      </span>
                    ) : (
                      <SeverityBadge severity={f.severity} />
                    )}
                  </button>
                );
              })}
            </div>
          </section>

          {/* Right: Finding Detail */}
          <section
            aria-label="Finding details"
            className={`cs-card p-8 lg:col-span-8 ${
              mobileDetailOpen ? "block" : "hidden lg:block"
            }`}
          >
            {selected ? (
              <div>
                <button
                  type="button"
                  onClick={() => setMobileDetailOpen(false)}
                  className="mb-4 inline-flex items-center gap-1.5 text-[13px] font-medium text-[#7A736E] hover:text-[#1F1715] lg:hidden"
                >
                  <ArrowLeft className="h-4 w-4" />
                  <span>Back to list</span>
                </button>

                <h2 className="text-[26px] font-bold leading-snug tracking-[-0.02em] text-[#1F1715]">
                  {getFindingTitles(selected).detailTitle}
                </h2>
                <p className="mt-2 text-[15px] text-[#7A736E]">
                  {selected.file_path}:{selected.line_number} · {selected.rule_id}
                </p>

                {diffLines.length > 0 ? (
                  <div className="mt-6">
                    <UnifiedDiffCard lines={diffLines} showLineNumbers />
                  </div>
                ) : null}

                <div className="mt-7">
                  <h3 className="text-[17px] font-bold text-[#1F1715]">Why it matters</h3>
                  <p className="mt-2.5 text-[15px] leading-relaxed text-[#3F3A36]">{whyItMatters}</p>
                </div>

                <div className="mt-6 flex flex-wrap items-center gap-3">
                  <CopyButton text={copyPayload} label="Copy fix" />
                </div>
              </div>
            ) : (
              <EmptyState
                title="Select a finding"
                description="Choose any finding on the left to inspect its code diff and fix."
              />
            )}
          </section>
        </div>
      )}

      {/* Publish Drawer */}
      <SlideOverDrawer
        open={publishDrawerOpen}
        onClose={() => setPublishDrawerOpen(false)}
        title="Publish to GitHub"
        subtitle={selected ? `${selected.repo_full_name} · main` : undefined}
      >
        {selected ? (
          <div className="space-y-5 p-6 text-[14px]">
            {!canPublish ? (
              <div className="rounded-xl border border-[#ECE8E3] bg-[#FAF8F6] p-4 text-[#5C5550]">
                <div className="flex items-start gap-2.5">
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#B85104]" />
                  <div>
                    <p className="font-semibold text-[#1F1715]">Publishing unavailable</p>
                    <p className="mt-1 text-[13px] leading-relaxed">
                      Connect your GitHub account and scan a live repository to commit fixes to main.
                    </p>
                  </div>
                </div>
              </div>
            ) : (
              <div className="space-y-4">
                {hasBatchOption ? (
                  <div className="grid grid-cols-2 gap-2 rounded-xl bg-[#F5F1EE] p-1">
                    <button
                      type="button"
                      onClick={() => handleScopeChange("all")}
                      className={`rounded-lg px-3 py-2 text-[13px] font-semibold transition-colors ${
                        commitScope === "all"
                          ? "bg-[#1F1715] text-white"
                          : "text-[#5C5550] hover:text-[#1F1715]"
                      }`}
                    >
                      All {fixableInScan.length} fixes (1 commit)
                    </button>
                    <button
                      type="button"
                      onClick={() => handleScopeChange("single")}
                      className={`rounded-lg px-3 py-2 text-[13px] font-semibold transition-colors ${
                        commitScope === "single"
                          ? "bg-[#1F1715] text-white"
                          : "text-[#5C5550] hover:text-[#1F1715]"
                      }`}
                    >
                      This finding only
                    </button>
                  </div>
                ) : null}

                <div className="rounded-xl border border-[#ECE8E3] bg-[#FAF8F6] p-4">
                  <div className="flex items-center justify-between gap-2 text-[13px]">
                    <span className="font-medium text-[#7A736E]">Target branch</span>
                    <span className="inline-flex items-center gap-1.5 rounded-full bg-[#E8F0FE] px-2.5 py-0.5 font-mono text-[12px] font-semibold text-[#2051D6]">
                      <GitCommitHorizontal className="h-3.5 w-3.5" />
                      main
                    </span>
                  </div>
                  {hasBatchOption && commitScope === "all" ? (
                    <div className="mt-2.5 flex items-center justify-between gap-2 text-[13px]">
                      <span className="font-medium text-[#7A736E]">Scope</span>
                      <span className="font-semibold text-[#1F1715]">
                        {fixableInScan.length} fixes across {fixableFileCount}{" "}
                        {fixableFileCount === 1 ? "file" : "files"} · 1 commit
                      </span>
                    </div>
                  ) : (
                    <div className="mt-2.5 flex items-center justify-between gap-2 text-[13px]">
                      <span className="font-medium text-[#7A736E]">File</span>
                      <span className="truncate font-mono text-[12.5px] text-[#1F1715]">
                        {selected.file_path}:{selected.line_number}
                      </span>
                    </div>
                  )}
                </div>

                <div>
                  <label
                    htmlFor="github-commit-title"
                    className="block text-[13px] font-semibold text-[#1F1715]"
                  >
                    Commit title
                  </label>
                  <input
                    id="github-commit-title"
                    type="text"
                    value={commitTitle}
                    onChange={(e) => setCommitTitle(e.target.value)}
                    className="mt-1.5 w-full rounded-xl border border-[#E5E0DA] bg-white px-3.5 py-2.5 text-[13.5px] text-[#1F1715] focus:border-[#931809] focus:outline-none"
                  />
                </div>

                <button
                  type="button"
                  disabled={publishing || !commitTitle.trim()}
                  onClick={() => void handlePublish()}
                  className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#1F1715] px-4 py-3 text-[14px] font-medium text-white transition-colors hover:bg-[#322724] disabled:opacity-50"
                >
                  {publishing ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
                  <span>
                    {publishing
                      ? "Committing to main..."
                      : hasBatchOption && commitScope === "all"
                        ? `Commit all ${fixableInScan.length} fixes to main (1 commit)`
                        : "Commit fix to main"}
                  </span>
                </button>
              </div>
            )}

            {publishResult ? (
              <div
                role="status"
                className={`rounded-xl p-4 text-[13px] ${
                  publishResult.ok
                    ? "bg-[#E3F5EB] text-[#1A6B3E]"
                    : "bg-[#FCE8E6] text-[#BC240E]"
                }`}
              >
                <p className="font-semibold">{publishResult.message}</p>
                {publishResult.commentUrl ? (
                  <a
                    href={publishResult.commentUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="mt-1.5 inline-flex items-center gap-1 text-[12.5px] font-medium underline"
                  >
                    <span>View commit on GitHub</span>
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                ) : null}
              </div>
            ) : null}
          </div>
        ) : null}
      </SlideOverDrawer>
    </div>
  );
}
