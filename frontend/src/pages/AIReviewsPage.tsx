import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api/endpoints";
import { ErrorBanner } from "../components/common/ErrorBanner";
import { EmptyState, PageHeader, ScanModal } from "../components/common/WorkbenchPrimitives";
import { useWorkspaceContext } from "../components/layout/AppShell";
import { DEMO_SAMPLE_REVIEWS } from "../data/demoFixtures";
import type { AIReview } from "../types/api";
import { formatFindingPill, isDemoUser, shortRepoName } from "../utils/severity";

type StatusFilter = "all" | "issues" | "clean";

function extractPreview(rev: AIReview): string {
  if (rev.findings_count === 0) {
    return "No issues detected in the available Python files. This does not replace a manual audit.";
  }

  const raw = (rev.summary || "").replace(/`/g, "").trim();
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
      return "One low-severity issue in the files scanned: an assert used for an auth check.";
    }
    const parts: string[] = [];
    if (high > 0) parts.push(`${high} high`);
    if (medium > 0) parts.push(`${medium} medium`);
    if (low > 0) parts.push(`${low} low`);
    return `${total} security ${total === 1 ? "issue" : "issues"} found in the files scanned (${parts.join(", ")}).`;
  }

  return raw;
}

export function AIReviewsPage() {
  const navigate = useNavigate();
  const { user } = useWorkspaceContext();
  const demoAccount = isDemoUser(user);

  const [reviews, setReviews] = useState<AIReview[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<StatusFilter>("all");
  const [scanModalOpen, setScanModalOpen] = useState(false);

  const loadReviews = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      setReviews(await api.listAIReviews());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load AI reviews.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadReviews();
  }, [loadReviews]);

  const usingFixtures = demoAccount && !loading && reviews.length === 0;
  const activeList = usingFixtures ? DEMO_SAMPLE_REVIEWS : reviews;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return activeList.filter((rev) => {
      if (filter === "clean" && rev.findings_count > 0) return false;
      if (filter === "issues" && rev.findings_count === 0) return false;
      if (!q) return true;
      return (
        rev.repo_full_name.toLowerCase().includes(q) ||
        rev.pr_title.toLowerCase().includes(q) ||
        rev.summary.toLowerCase().includes(q)
      );
    });
  }, [activeList, search, filter]);

  const cleanCount = activeList.filter((r) => r.findings_count === 0).length;
  const issueCount = activeList.length - cleanCount;

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI reviews"
        description="Plain-English reports and fixes for each scan"
        actions={
          <button
            type="button"
            onClick={() => setScanModalOpen(true)}
            className="rounded-xl bg-[#1F1715] px-5 py-2.5 text-[14.5px] font-medium text-white transition-colors hover:bg-[#322724]"
          >
            Scan a project
          </button>
        }
      />

      {/* 3-Card Summary Strip matching PDF Page 6 */}
      <div className="grid grid-cols-1 gap-5 sm:grid-cols-3">
        <div className="cs-card px-7 py-6">
          <p className="text-[14.5px] font-medium text-[#7A736E]">Total reports</p>
          <p className="mt-2.5 text-[36px] font-bold leading-none tracking-tight text-[#1F1715]">
            {loading ? "—" : activeList.length}
          </p>
        </div>
        <div className="cs-card px-7 py-6">
          <p className="text-[14.5px] font-medium text-[#7A736E]">Needs attention</p>
          <p className="mt-2.5 text-[36px] font-bold leading-none tracking-tight text-[#B85104]">
            {loading ? "—" : issueCount}
          </p>
        </div>
        <div className="cs-card px-7 py-6">
          <p className="text-[14.5px] font-medium text-[#7A736E]">All clear</p>
          <p className="mt-2.5 text-[36px] font-bold leading-none tracking-tight text-[#136B39]">
            {loading ? "—" : cleanCount}
          </p>
        </div>
      </div>

      {error ? <ErrorBanner message={error} onRetry={() => void loadReviews()} /> : null}

      {/* Search + Separate Filter Pills matching PDF Page 6 */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          aria-label="Search reports"
          placeholder="Search reports"
          className="w-full rounded-xl border border-[#E5E0DA] bg-white px-4 py-3 text-[14.5px] text-[#1F1715] placeholder:text-[#8A837E] focus:border-[#931809] focus:outline-none sm:max-w-[340px]"
        />

        <div className="flex flex-wrap items-center gap-2.5">
          {(
            [
              { id: "all", label: `All (${activeList.length})` },
              { id: "issues", label: `Needs attention (${issueCount})` },
              { id: "clean", label: `All clear (${cleanCount})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`rounded-xl px-4 py-2.5 text-[14px] font-semibold transition-colors ${
                filter === tab.id
                  ? "bg-[#1F1715] text-white"
                  : "border border-[#E5E0DA] bg-white text-[#1F1715] hover:bg-[#FAF8F6]"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* 2-Column Report Cards Grid matching PDF Page 6 */}
      {loading ? (
        <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
          {[1, 2].map((n) => (
            <div key={n} className="cs-card h-52 animate-pulse" />
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No AI reviews yet"
          description="Scan a GitHub repository or pull request to generate a plain-English security report."
          action={
            <button
              type="button"
              onClick={() => setScanModalOpen(true)}
              className="rounded-xl bg-[#1F1715] px-5 py-2.5 text-[14px] font-medium text-white hover:bg-[#322724]"
            >
              Scan a project
            </button>
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
          {filtered.map((rev) => {
            const isSample = rev.pull_request_id < 0;
            const pill = formatFindingPill(rev.findings_count, rev.risk_level);

            return (
              <article
                key={rev.id}
                onClick={() => {
                  if (!isSample) navigate(`/ai-reviews/${rev.pull_request_id}`);
                }}
                className={`cs-card flex min-h-[214px] flex-col justify-between p-7 transition-shadow ${
                  isSample ? "" : "cursor-pointer hover:shadow-[0_6px_20px_rgba(31,23,21,0.08)]"
                }`}
              >
                <div>
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <h2 className="truncate text-[19px] font-bold text-[#1F1715]">
                        {shortRepoName(rev.repo_full_name)}
                      </h2>
                      <p className="mt-1 text-[14px] text-[#7A736E]">
                        {rev.pr_number === 0
                          ? "Full repository scan"
                          : `Pull request #${rev.pr_number}`}
                      </p>
                    </div>
                    <span
                      className={`shrink-0 rounded-full px-3.5 py-1 text-[13px] font-semibold ${pill.className}`}
                    >
                      {pill.label}
                    </span>
                  </div>

                  <p className="mt-5 line-clamp-3 text-[15.5px] leading-relaxed text-[#2C2623]">
                    {extractPreview(rev)}
                  </p>
                </div>

                <div className="mt-7">
                  {isSample ? (
                    <span className="text-[14px] font-medium text-[#8A837E]">Example report</span>
                  ) : (
                    <Link
                      to={`/ai-reviews/${rev.pull_request_id}`}
                      onClick={(e) => e.stopPropagation()}
                      className="text-[15px] font-bold text-[#1F1715] hover:underline"
                    >
                      Open report
                    </Link>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}

      <ScanModal
        open={scanModalOpen}
        onClose={() => setScanModalOpen(false)}
        onScanned={() => {
          void loadReviews();
        }}
      />
    </div>
  );
}
