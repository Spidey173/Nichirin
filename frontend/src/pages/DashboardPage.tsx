import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/endpoints";
import { ErrorBanner } from "../components/common/ErrorBanner";
import { EmptyState, PageHeader, ScanModal } from "../components/common/WorkbenchPrimitives";
import { useWorkspaceContext } from "../components/layout/AppShell";
import { DEMO_SAMPLE_FINDINGS, DEMO_SAMPLE_PRS } from "../data/demoFixtures";
import type { OverviewData, PullRequest } from "../types/api";
import { formatFindingPill, isDemoUser } from "../utils/severity";

interface DonutSegment {
  label: string;
  count: number;
  color: string;
}

function SeverityDonut({
  total,
  segments,
}: {
  total: number;
  segments: DonutSegment[];
}) {
  const size = 192;
  const strokeWidth = 22;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;

  let offset = 0;
  const activeSegments = segments.filter((s) => s.count > 0);

  return (
    <div className="relative mx-auto flex h-[192px] w-[192px] items-center justify-center">
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        className="-rotate-90"
        role="img"
        aria-label={`${total} ${total === 1 ? "finding" : "findings"} severity breakdown`}
      >
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="#ECE8E3"
          strokeWidth={strokeWidth}
        />
        {total > 0
          ? activeSegments.map((seg) => {
              const fraction = seg.count / total;
              const dashLength = fraction * circumference;
              const currentOffset = offset;
              offset += dashLength;
              return (
                <circle
                  key={seg.label}
                  cx={size / 2}
                  cy={size / 2}
                  r={radius}
                  fill="none"
                  stroke={seg.color}
                  strokeWidth={strokeWidth}
                  strokeDasharray={`${dashLength} ${circumference - dashLength}`}
                  strokeDashoffset={-currentOffset}
                  strokeLinecap="butt"
                />
              );
            })
          : null}
      </svg>
      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-[34px] font-bold leading-none tracking-tight text-[#1F1715]">
          {total}
        </span>
        <span className="mt-1.5 text-[13.5px] text-[#7A736E]">
          {total === 1 ? "finding" : "findings"}
        </span>
      </div>
    </div>
  );
}

export function DashboardPage() {
  const { user } = useWorkspaceContext();
  const demoAccount = isDemoUser(user);

  const [data, setData] = useState<OverviewData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [scanModalOpen, setScanModalOpen] = useState(false);

  const loadOverview = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      const overviewData = await api.overview();
      setData(overviewData);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load workspace overview.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const usingFixtures =
    demoAccount && !loading && (data?.recent_pull_requests.length ?? 0) === 0;

  const checkRuns: PullRequest[] = usingFixtures
    ? DEMO_SAMPLE_PRS
    : (data?.recent_pull_requests ?? []);

  const critical = usingFixtures ? 0 : (data?.severity_breakdown?.CRITICAL ?? 0);
  const high = usingFixtures
    ? DEMO_SAMPLE_FINDINGS.filter((f) => f.severity === "HIGH").length
    : (data?.severity_breakdown?.HIGH ?? 0);
  const medium = usingFixtures
    ? DEMO_SAMPLE_FINDINGS.filter((f) => f.severity === "MEDIUM").length
    : (data?.severity_breakdown?.MEDIUM ?? 0);
  const low = usingFixtures
    ? DEMO_SAMPLE_FINDINGS.filter((f) => f.severity === "LOW").length
    : (data?.severity_breakdown?.LOW ?? 0);
  const totalFindings = critical + high + medium + low;

  const repoCount = usingFixtures ? 3 : (data?.total_repositories ?? 0);
  const runCount = usingFixtures ? DEMO_SAMPLE_PRS.length : (data?.total_pull_requests ?? 0);
  const cleanCount = checkRuns.filter((r) => r.findings_count === 0).length;

  const severityCards = [
    { label: "Critical", count: critical, color: "#6E1FAA" },
    { label: "High", count: high, color: "#C2220B" },
    { label: "Medium", count: medium, color: "#D87504" },
    { label: "Low", count: low, color: "#2163E9" },
  ];

  return (
    <div className="flex flex-1 flex-col gap-6">
      <PageHeader
        title="Overview"
        description="Your latest security results"
        actions={
          <button
            type="button"
            onClick={() => setScanModalOpen(true)}
            className="rounded-xl bg-[#1F1715] px-5 py-2.5 text-[14px] font-medium text-white transition-colors hover:bg-[#322724]"
          >
            New scan
          </button>
        }
      />

      {error ? <ErrorBanner message={error} onRetry={() => void loadOverview()} /> : null}

      {/* 4-Card KPI Strip */}
      <section
        aria-label="Workspace summary"
        className="grid grid-cols-1 gap-5 sm:grid-cols-2 xl:grid-cols-4"
      >
        {/* Hero Crimson-Ember Projects Card */}
        <div className="cs-hero-card-bg rounded-[18px] px-6 py-6 text-white shadow-[0_10px_26px_rgba(120,20,8,0.22)]">
          <p className="text-[13.5px] font-medium text-white/85">Projects</p>
          <p className="mt-3 text-[36px] font-bold leading-none tracking-tight text-white">
            {loading ? "—" : repoCount}
          </p>
        </div>

        {/* Total scans */}
        <div className="cs-card px-6 py-6">
          <p className="text-[13.5px] font-medium text-[#7A736E]">Total scans</p>
          <p className="mt-3 text-[36px] font-bold leading-none tracking-tight text-[#1F1715]">
            {loading ? "—" : runCount}
          </p>
        </div>

        {/* Issues found */}
        <div className="cs-card px-6 py-6">
          <p className="text-[13.5px] font-medium text-[#7A736E]">Issues found</p>
          <p className="mt-3 text-[36px] font-bold leading-none tracking-tight text-[#B85104]">
            {loading ? "—" : totalFindings}
          </p>
        </div>

        {/* Clean scans */}
        <div className="cs-card px-6 py-6">
          <p className="text-[13.5px] font-medium text-[#7A736E]">Clean scans</p>
          <p className="mt-3 text-[36px] font-bold leading-none tracking-tight text-[#136B39]">
            {loading ? "—" : cleanCount}
          </p>
        </div>
      </section>

      {/* Main 2-Column Content */}
      <div className="grid flex-1 grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left: Recent scans (clean, divider-less rows) */}
        <section
          aria-label="Recent scans"
          className="cs-card flex flex-col p-6 sm:p-7 lg:col-span-8"
        >
          <h2 className="text-[15.5px] font-bold tracking-tight text-[#1F1715]">Recent scans</h2>

          <div className="mt-5 flex-1">
            {loading ? (
              <div className="space-y-3">
                {[1, 2, 3].map((n) => (
                  <div key={n} className="h-14 animate-pulse rounded-xl bg-[#F5F1EE]" />
                ))}
              </div>
            ) : checkRuns.length === 0 ? (
              <div className="py-6">
                <EmptyState
                  title="No scans yet"
                  description="Click New scan to analyze a GitHub repository or pull request."
                  action={
                    <button
                      type="button"
                      onClick={() => setScanModalOpen(true)}
                      className="rounded-xl bg-[#1F1715] px-4 py-2 text-[13px] font-medium text-white hover:bg-[#322724]"
                    >
                      New scan
                    </button>
                  }
                />
              </div>
            ) : (
              <div className="space-y-2">
                {checkRuns.map((pr) => {
                  const isSample = pr.id < 0;
                  const pill = formatFindingPill(pr.findings_count, pr.risk_level);
                  const subtitle =
                    pr.files_scanned > 0
                      ? `${pr.files_scanned} Python ${pr.files_scanned === 1 ? "file" : "files"}`
                      : "Python files only";

                  return (
                    <Link
                      key={pr.id}
                      to={isSample ? "/security-findings" : `/ai-reviews/${pr.id}`}
                      className="flex items-center justify-between gap-4 rounded-xl px-3 py-3.5 transition-colors hover:bg-[#FAF8F6]"
                    >
                      <div className="min-w-0">
                        <p className="truncate text-[14.5px] font-semibold text-[#1F1715]">
                          {pr.repo_full_name}
                        </p>
                        <p className="mt-0.5 truncate text-[13px] text-[#7A736E]">{subtitle}</p>
                      </div>
                      <span
                        className={`shrink-0 rounded-full px-3 py-1 text-[12px] font-semibold ${pill.className}`}
                      >
                        {pill.label}
                      </span>
                    </Link>
                  );
                })}
              </div>
            )}
          </div>
        </section>

        {/* Right: Severity Donut & Breakdown stacked directly below */}
        <aside
          aria-label="Severity"
          className="cs-card flex flex-col p-6 sm:p-7 lg:col-span-4"
        >
          <h2 className="text-[15.5px] font-bold tracking-tight text-[#1F1715]">Severity</h2>

          <div className="my-6">
            <SeverityDonut
              total={totalFindings}
              segments={[
                { label: "Critical", count: critical, color: "#6E1FAA" },
                { label: "High", count: high, color: "#C2220B" },
                { label: "Medium", count: medium, color: "#D87504" },
                { label: "Low", count: low, color: "#2164EE" },
              ]}
            />
          </div>

          <div className="mt-2 grid grid-cols-2 gap-3.5">
            {severityCards.map((item) => (
              <div
                key={item.label}
                className="overflow-hidden rounded-xl border border-[#F0ECE7] bg-[#FAF8F6]"
              >
                <div className="h-[3.5px] w-full" style={{ backgroundColor: item.color }} />
                <div className="px-4 py-3.5">
                  <p className="text-[22px] font-bold leading-tight text-[#1F1715]">
                    {loading ? "—" : item.count}
                  </p>
                  <p className="mt-1 text-[13px] text-[#7A736E]">{item.label}</p>
                </div>
              </div>
            ))}
          </div>
        </aside>
      </div>

      <ScanModal
        open={scanModalOpen}
        onClose={() => setScanModalOpen(false)}
        onScanned={() => {
          void loadOverview();
        }}
      />
    </div>
  );
}
