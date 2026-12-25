import { ArrowLeft, ExternalLink, Loader2, ShieldAlert } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../api/endpoints";
import { ErrorBanner } from "../components/common/ErrorBanner";
import {
  buildUnifiedDiffLines,
  EmptyState,
  PageHeader,
  RiskTierBadge,
  ScanModal,
  SlideOverDrawer,
  UnifiedDiffCard,
} from "../components/common/WorkbenchPrimitives";
import { DEMO_SAMPLE_FINDINGS, DEMO_SAMPLE_PRS } from "../data/demoFixtures";
import type { PullRequest, SecurityFinding } from "../types/api";
import { repoOwner, shortRepoName, shortSha } from "../utils/severity";

export function PullRequestsPage() {
  const [prs, setPrs] = useState<PullRequest[]>([]);
  const [allFindings, setAllFindings] = useState<SecurityFinding[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [publishDrawerOpen, setPublishDrawerOpen] = useState(false);
  const [scanModalOpen, setScanModalOpen] = useState(false);

  const [loading, setLoading] = useState(true);
  const [publishing, setPublishing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [publishResult, setPublishResult] = useState<{
    ok: boolean;
    message: string;
    commentUrl?: string;
  } | null>(null);

  const loadData = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      const [prList, findingList] = await Promise.all([
        api.listPullRequests(),
        api.listFindings("ALL"),
      ]);
      setPrs(prList);
      setAllFindings(findingList);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load pull request scans.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  // Only actual pull requests (pr_number > 0) belong here; otherwise show Example data
  const realPrs = useMemo(() => prs.filter((p) => p.pr_number > 0), [prs]);
  const usingFixtures = !loading && realPrs.length === 0;
  const activePrs = usingFixtures ? DEMO_SAMPLE_PRS : realPrs;
  const activeFindings = usingFixtures ? DEMO_SAMPLE_FINDINGS : allFindings;

  useEffect(() => {
    if (activePrs.length === 0) {
      setSelectedId(null);
      return;
    }
    if (!activePrs.some((p) => p.id === selectedId)) {
      setSelectedId(activePrs[0]?.id ?? null);
    }
  }, [activePrs, selectedId]);

  const selectedPr = useMemo(
    () => activePrs.find((p) => p.id === selectedId) ?? null,
    [activePrs, selectedId]
  );

  const selectedPrFindings = useMemo(
    () => (selectedPr ? activeFindings.filter((f) => f.pull_request_id === selectedPr.id) : []),
    [activeFindings, selectedPr]
  );

  const canPublishToGithub =
    selectedPr !== null &&
    selectedPr.id > 0 &&
    selectedPr.pr_number > 0 &&
    selectedPr.html_url.startsWith("http");

  async function handlePublish() {
    if (!selectedPr || !canPublishToGithub) return;
    const prevPrs = prs;

    // Optimistic UI: immediately show published status before the server responds
    setPublishing(true);
    setPublishResult({
      ok: true,
      message: `Publishing review comment to #${selectedPr.pr_number}...`,
    });
    setPrs((prev) =>
      prev.map((p) =>
        p.id === selectedPr.id
          ? { ...p, published_comment_url: p.published_comment_url || selectedPr.html_url }
          : p
      )
    );

    try {
      const res = await api.publishReview(selectedPr.id);
      setPublishResult({
        ok: res.published,
        message: res.message,
        commentUrl: res.comment_url,
      });
      setPrs((prev) =>
        prev.map((p) =>
          p.id === selectedPr.id ? { ...p, published_comment_url: res.comment_url } : p
        )
      );
    } catch (err) {
      // Roll back optimistic state on failure
      setPrs(prevPrs);
      setPublishResult({
        ok: false,
        message: err instanceof Error ? err.message : "Failed to publish review comment to GitHub.",
      });
    } finally {
      setPublishing(false);
    }
  }

  return (
    <div className="flex flex-1 flex-col gap-7">
      <PageHeader
        title="Pull requests"
        description={
          usingFixtures
            ? "Example data"
            : `${activePrs.length} scanned ${activePrs.length === 1 ? "pull request" : "pull requests"}`
        }
        actions={
          <button
            type="button"
            onClick={() => setScanModalOpen(true)}
            className="rounded-xl bg-[#1F1715] px-6 py-3 text-[14.5px] font-semibold text-white transition-colors hover:bg-[#322724]"
          >
            Run scan
          </button>
        }
      />

      {error ? <ErrorBanner message={error} onRetry={() => void loadData()} /> : null}

      {loading ? (
        <div className="grid flex-1 grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="cs-card space-y-3 p-4 lg:col-span-4">
            {[1, 2, 3].map((n) => (
              <div key={n} className="h-18 animate-pulse rounded-xl bg-[#F5F1EE]" />
            ))}
          </div>
          <div className="cs-card min-h-[460px] animate-pulse lg:col-span-8" />
        </div>
      ) : (
        <div className="grid flex-1 grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left: Pull Request List */}
          <section
            aria-label="Pull request list"
            className={`cs-card flex flex-col p-3.5 lg:col-span-4 ${
              mobileDetailOpen ? "hidden lg:flex" : "flex"
            }`}
          >
            <div className="space-y-1.5 overflow-y-auto">
              {activePrs.map((pr) => {
                const isSelected = selectedPr?.id === pr.id;
                const name = shortRepoName(pr.repo_full_name);
                const owner = repoOwner(pr.repo_full_name);
                const prLabel = pr.pr_number > 0 ? `${name} #${pr.pr_number}` : name;

                return (
                  <button
                    key={pr.id}
                    type="button"
                    onClick={() => {
                      setSelectedId(pr.id);
                      setPublishResult(null);
                      setMobileDetailOpen(true);
                    }}
                    className={`flex w-full items-center justify-between gap-3 rounded-xl px-4 py-4 text-left transition-colors ${
                      isSelected ? "bg-[#F5F1EE]" : "hover:bg-[#FAF8F6]"
                    }`}
                  >
                    <div className="min-w-0">
                      <p className="truncate text-[15.5px] font-semibold text-[#1F1715]">
                        {prLabel}
                      </p>
                      <p className="mt-0.5 truncate text-[13.5px] text-[#7A736E]">
                        {owner || pr.author}
                      </p>
                    </div>
                    <RiskTierBadge
                      riskLevel={pr.findings_count === 0 ? "P4" : pr.risk_level}
                    />
                  </button>
                );
              })}
            </div>
          </section>

          {/* Right: Selected PR Detail */}
          <section
            aria-label="Pull request details"
            className={`cs-card p-8 lg:col-span-8 ${
              mobileDetailOpen ? "block" : "hidden lg:block"
            }`}
          >
            {selectedPr ? (
              <div>
                <button
                  type="button"
                  onClick={() => setMobileDetailOpen(false)}
                  className="mb-4 inline-flex items-center gap-1.5 text-[13.5px] font-medium text-[#7A736E] hover:text-[#1F1715] lg:hidden"
                >
                  <ArrowLeft className="h-4 w-4" />
                  <span>Back to list</span>
                </button>

                <h2 className="text-[26px] font-bold tracking-tight text-[#1F1715]">
                  {selectedPr.pr_number > 0
                    ? `${shortRepoName(selectedPr.repo_full_name)} #${selectedPr.pr_number}`
                    : shortRepoName(selectedPr.repo_full_name)}
                </h2>

                {selectedPrFindings.length > 0 ? (
                  <div className="mt-2.5 space-y-6">
                    {selectedPrFindings.map((finding) => {
                      const diffLines = buildUnifiedDiffLines(
                        finding.code_snippet,
                        finding.line_number,
                        finding.remediation,
                        finding.rule_id
                      );
                      const fileBase = finding.file_path.split("/").pop() ?? finding.file_path;
                      const changedOnly = diffLines.filter((l) => l.type !== "context");
                      return (
                        <div key={finding.id} className="space-y-5">
                          <p className="text-[15px] text-[#7A736E]">
                            {finding.message}, {fileBase}:{finding.line_number}
                          </p>
                          <UnifiedDiffCard
                            lines={changedOnly.length > 0 ? changedOnly : diffLines}
                            showLineNumbers={false}
                          />
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div className="mt-5 rounded-xl bg-[#E3F5EB] px-5 py-4 text-[15px] text-[#1A6B3E]">
                    No security issues detected across {selectedPr.files_scanned} scanned files.
                  </div>
                )}

                <div className="mt-7">
                  <button
                    type="button"
                    onClick={() => {
                      setPublishResult(null);
                      setPublishDrawerOpen(true);
                    }}
                    className="rounded-xl bg-[#1F1715] px-6 py-3 text-[14.5px] font-semibold text-white transition-colors hover:bg-[#322724]"
                  >
                    Publish to GitHub
                  </button>
                </div>
              </div>
            ) : (
              <EmptyState
                title="Select a pull request"
                description="Choose a pull request on the left to inspect its findings and diff."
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
        subtitle={
          selectedPr
            ? `${selectedPr.repo_full_name}${selectedPr.pr_number > 0 ? ` #${selectedPr.pr_number}` : ""}`
            : undefined
        }
      >
        {selectedPr ? (
          <div className="space-y-5 p-6 text-[14px]">
            <div className="space-y-3 rounded-2xl border border-[#ECE8E3] bg-[#FAF8F6] p-4">
              <div className="flex items-center justify-between">
                <span className="text-[12px] text-[#7A736E]">Target</span>
                <span className="font-mono text-[12px] font-semibold text-[#1F1715]">
                  {selectedPr.repo_full_name}
                  {selectedPr.pr_number > 0 ? `#${selectedPr.pr_number}` : ""}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[12px] text-[#7A736E]">Commit</span>
                <span className="font-mono text-[12px] text-[#1F1715]">
                  {shortSha(selectedPr.head_sha)}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[12px] text-[#7A736E]">Risk</span>
                <RiskTierBadge
                  riskLevel={selectedPr.findings_count === 0 ? "P4" : selectedPr.risk_level}
                />
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[12px] text-[#7A736E]">Summary</span>
                <span className="font-mono text-[12px] text-[#1F1715]">
                  {selectedPr.findings_count} finding(s) · {selectedPr.files_scanned} files
                </span>
              </div>
            </div>

            {selectedPr.published_comment_url ? (
              <div className="rounded-xl bg-[#E3F5EB] p-4 text-[#1A6B3E]">
                <p className="font-semibold">Previously published to GitHub</p>
                <a
                  href={selectedPr.published_comment_url}
                  target="_blank"
                  rel="noreferrer"
                  className="mt-1 inline-flex items-center gap-1 text-[12px] font-medium underline"
                >
                  <span>Open GitHub comment</span>
                  <ExternalLink className="h-3 w-3" />
                </a>
              </div>
            ) : null}

            {!canPublishToGithub ? (
              <div className="rounded-xl border border-[#ECE8E3] bg-[#FAF8F6] p-4 text-[#5C5550]">
                <div className="flex items-start gap-2.5">
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#B85104]" />
                  <div>
                    <p className="font-semibold text-[#1F1715]">Publishing unavailable</p>
                    <p className="mt-1 text-[12px] leading-relaxed">
                      Example pull requests cannot be published. Click Run scan and paste a live
                      GitHub pull request URL (e.g. /pull/12) to post a review comment.
                    </p>
                  </div>
                </div>
              </div>
            ) : (
              <div className="space-y-4">
                <p className="text-[13px] leading-relaxed text-[#5C5550]">
                  Posts a formatted security summary and findings breakdown to pull request{" "}
                  <span className="font-mono text-[#1F1715]">#{selectedPr.pr_number}</span> on
                  GitHub.
                </p>
                <button
                  type="button"
                  disabled={publishing}
                  onClick={() => void handlePublish()}
                  className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#1F1715] px-4 py-3 text-[14px] font-medium text-white transition-colors hover:bg-[#322724] disabled:opacity-50"
                >
                  {publishing ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
                  <span>{publishing ? "Publishing..." : "Publish review comment"}</span>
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
                    className="mt-1.5 inline-flex items-center gap-1 text-[12px] font-medium underline"
                  >
                    <span>View published comment</span>
                    <ExternalLink className="h-3 w-3" />
                  </a>
                ) : null}
              </div>
            ) : null}
          </div>
        ) : null}
      </SlideOverDrawer>

      <ScanModal
        open={scanModalOpen}
        onClose={() => setScanModalOpen(false)}
        onScanned={() => {
          void loadData();
        }}
      />
    </div>
  );
}
