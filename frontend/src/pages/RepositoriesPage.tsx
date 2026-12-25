import { ExternalLink, Loader2 } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/endpoints";
import { ErrorBanner } from "../components/common/ErrorBanner";
import { EmptyState, PageHeader } from "../components/common/WorkbenchPrimitives";
import { useWorkspaceContext } from "../components/layout/AppShell";
import type { GitHubRemoteRepo, PullRequest, Repository } from "../types/api";
import { formatFindingPill, shortRepoName } from "../utils/severity";

interface UnifiedRepoRow {
  key: string;
  fullName: string;
  displayName: string;
  description: string;
  language: string;
  htmlUrl: string;
  scanned: boolean;
  latestPr?: PullRequest;
  trackedRepoId?: number;
}

export function RepositoriesPage() {
  const { user: me } = useWorkspaceContext();

  const [repos, setRepos] = useState<Repository[]>([]);
  const [pullRequests, setPullRequests] = useState<PullRequest[]>([]);
  const [myGhRepos, setMyGhRepos] = useState<GitHubRemoteRepo[]>([]);
  const [loadingTracked, setLoadingTracked] = useState(true);
  const [loadingMyGh, setLoadingMyGh] = useState(false);
  const [search, setSearch] = useState("");

  // Optional profile lookup (available for both GitHub and demo users)
  const [showProfileLookup, setShowProfileLookup] = useState(!me.github_connected);
  const [profileInput, setProfileInput] = useState("");
  const [profileLoadedName, setProfileLoadedName] = useState("");
  const [profileRepos, setProfileRepos] = useState<GitHubRemoteRepo[]>([]);
  const [loadingProfile, setLoadingProfile] = useState(false);

  const [scanningKey, setScanningKey] = useState<string | null>(null);
  const [lastScannedPrId, setLastScannedPrId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadTracked = useCallback(async () => {
    setLoadingTracked(true);
    try {
      const [repoList, prList] = await Promise.all([
        api.listRepositories(),
        api.listPullRequests(),
      ]);
      setRepos(repoList);
      setPullRequests(prList);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load repositories.");
    } finally {
      setLoadingTracked(false);
    }
  }, []);

  const loadMyGithubRepos = useCallback(async () => {
    setLoadingMyGh(true);
    setError(null);
    try {
      setMyGhRepos(await api.listMyGithubRepos());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load your GitHub repositories.");
    } finally {
      setLoadingMyGh(false);
    }
  }, []);

  useEffect(() => {
    void loadTracked();
    if (me.github_connected) {
      void loadMyGithubRepos();
    }
  }, [me.github_connected, loadTracked, loadMyGithubRepos]);

  const latestPrByRepo = useMemo(() => {
    const map = new Map<string, PullRequest>();
    for (const pr of pullRequests) {
      const key = pr.repo_full_name.toLowerCase();
      if (!map.has(key)) {
        map.set(key, pr);
      }
    }
    return map;
  }, [pullRequests]);

  const viewingOtherProfile = Boolean(profileLoadedName && profileRepos.length > 0);

  const rows = useMemo<UnifiedRepoRow[]>(() => {
    const q = search.trim().toLowerCase();

    let source: UnifiedRepoRow[];
    if (viewingOtherProfile) {
      source = profileRepos.map((r) => {
        const latestPr = latestPrByRepo.get(r.full_name.toLowerCase());
        return {
          key: r.full_name,
          fullName: r.full_name,
          displayName: r.name || shortRepoName(r.full_name),
          description: r.description || "",
          language: r.language || "—",
          htmlUrl: r.html_url || `https://github.com/${r.full_name}`,
          scanned: Boolean(latestPr) || r.already_tracked,
          latestPr,
        };
      });
    } else if (me.github_connected && myGhRepos.length > 0) {
      source = myGhRepos.map((r) => {
        const latestPr = latestPrByRepo.get(r.full_name.toLowerCase());
        return {
          key: r.full_name,
          fullName: r.full_name,
          displayName: r.name || shortRepoName(r.full_name),
          description: r.description || "",
          language: r.language || "—",
          htmlUrl: r.html_url || `https://github.com/${r.full_name}`,
          scanned: Boolean(latestPr) || r.already_tracked,
          latestPr,
        };
      });
    } else {
      source = repos.map((r) => {
        const latestPr = latestPrByRepo.get(r.full_name.toLowerCase());
        return {
          key: String(r.id),
          fullName: r.full_name,
          displayName: shortRepoName(r.full_name),
          description: r.full_name,
          language: "Python",
          htmlUrl: r.html_url.startsWith("http")
            ? r.html_url
            : `https://github.com/${r.full_name}`,
          scanned: Boolean(latestPr) || r.pr_count > 0,
          latestPr,
          trackedRepoId: r.id,
        };
      });
    }

    const sorted = [...source].sort((a, b) => {
      if (a.scanned !== b.scanned) return a.scanned ? -1 : 1;
      const aFindings = a.latestPr?.findings_count ?? -1;
      const bFindings = b.latestPr?.findings_count ?? -1;
      if (aFindings !== bFindings) return bFindings - aFindings;
      return 0;
    });

    if (!q) return sorted;
    return sorted.filter(
      (r) =>
        r.displayName.toLowerCase().includes(q) ||
        r.fullName.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q) ||
        r.language.toLowerCase().includes(q)
    );
  }, [
    viewingOtherProfile,
    me.github_connected,
    myGhRepos,
    profileRepos,
    repos,
    latestPrByRepo,
    search,
  ]);

  async function handleLookupProfile(e: React.FormEvent) {
    e.preventDefault();
    if (!profileInput.trim()) return;
    setError(null);
    setNotice(null);
    setLoadingProfile(true);
    try {
      const list = await api.listProfileGithubRepos(profileInput.trim());
      setProfileRepos(list);
      setProfileLoadedName(profileInput.trim());
    } catch (err) {
      setProfileRepos([]);
      setProfileLoadedName("");
      setError(err instanceof Error ? err.message : "Failed to fetch GitHub profile repositories.");
    } finally {
      setLoadingProfile(false);
    }
  }

  function handleClearProfile() {
    setProfileInput("");
    setProfileLoadedName("");
    setProfileRepos([]);
    if (me.github_connected) {
      setShowProfileLookup(false);
    }
  }

  async function handleScanRow(row: UnifiedRepoRow) {
    setError(null);
    setNotice(`Scanning ${row.displayName}...`);
    setScanningKey(row.key);

    // Snapshot previous state for automatic rollback if the scan fails
    const prevPullRequests = pullRequests;
    const prevMyGhRepos = myGhRepos;
    const prevProfileRepos = profileRepos;

    // Optimistic UI: immediately mark the repository as tracked/active before the server responds
    setMyGhRepos((prev) =>
      prev.map((r) => (r.full_name === row.fullName ? { ...r, already_tracked: true } : r))
    );
    setProfileRepos((prev) =>
      prev.map((r) => (r.full_name === row.fullName ? { ...r, already_tracked: true } : r))
    );

    try {
      const result = row.trackedRepoId
        ? await api.scanRepository(row.trackedRepoId)
        : await api.scanDirectRepo(row.fullName);
      setLastScannedPrId(result.id);
      setNotice(
        `Scanned ${row.displayName} (${result.files_scanned} files) — ${result.findings_count} ${
          result.findings_count === 1 ? "finding" : "findings"
        }.`
      );
      // Merge server result directly into local state without flashing the loading skeleton
      setPullRequests((prev) => [
        result,
        ...prev.filter(
          (p) => p.id !== result.id && p.repo_full_name.toLowerCase() !== result.repo_full_name.toLowerCase()
        ),
      ]);
      void api.listRepositories().then(setRepos).catch(() => undefined);
    } catch (err) {
      // Roll back optimistic state on failure
      setPullRequests(prevPullRequests);
      setMyGhRepos(prevMyGhRepos);
      setProfileRepos(prevProfileRepos);
      setNotice(null);
      setError(err instanceof Error ? err.message : "Failed to scan repository.");
    } finally {
      setScanningKey(null);
    }
  }

  const isLoading = (me.github_connected && loadingMyGh) || loadingTracked || loadingProfile;

  return (
    <div className="space-y-7">
      <PageHeader
        title="Repositories"
        description={
          viewingOtherProfile
            ? `Showing public repositories for @${profileLoadedName}`
            : "Pick a project to scan"
        }
        actions={
          <div className="flex flex-wrap items-center gap-2.5">
            {me.github_connected ? (
              <button
                type="button"
                onClick={() => setShowProfileLookup((prev) => !prev)}
                className="rounded-xl border border-[#E5E0DA] bg-white px-4 py-3 text-[14px] font-medium text-[#1F1715] transition-colors hover:bg-[#FAF8F6]"
              >
                {showProfileLookup ? "Hide profile" : "Browse profile"}
              </button>
            ) : null}
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Search repositories"
              placeholder="Search repositories"
              className="w-full rounded-xl border border-[#E5E0DA] bg-white px-4 py-3 text-[14.5px] text-[#1F1715] placeholder:text-[#8A837E] focus:border-[#931809] focus:outline-none sm:w-[320px]"
            />
          </div>
        }
      />

      {showProfileLookup ? (
        <form
          onSubmit={(e) => void handleLookupProfile(e)}
          className="flex flex-wrap items-center gap-2.5"
        >
          <input
            type="text"
            required
            value={profileInput}
            onChange={(e) => setProfileInput(e.target.value)}
            placeholder="Enter any GitHub username (e.g. Spidey173)"
            className="w-full max-w-md rounded-xl border border-[#E5E0DA] bg-white px-4 py-2.5 text-[14px] text-[#1F1715] placeholder:text-[#8A837E] focus:border-[#931809] focus:outline-none"
          />
          <button
            type="submit"
            disabled={loadingProfile}
            className="inline-flex items-center gap-1.5 rounded-xl bg-[#1F1715] px-5 py-2.5 text-[14px] font-medium text-white hover:bg-[#322724] disabled:opacity-50"
          >
            {loadingProfile ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
            <span>Load profile</span>
          </button>
          {viewingOtherProfile ? (
            <button
              type="button"
              onClick={handleClearProfile}
              className="rounded-xl border border-[#E5E0DA] bg-white px-4 py-2.5 text-[14px] font-medium text-[#7A736E] hover:bg-[#FAF8F6] hover:text-[#1F1715]"
            >
              Back to my repos
            </button>
          ) : null}
        </form>
      ) : null}

      {notice ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl bg-[#E3F5EB] px-6 py-4 text-[14.5px] text-[#1A6B3E]">
          <span>{notice}</span>
          <div className="flex items-center gap-5 text-[13.5px] font-semibold">
            <Link to="/security-findings" className="hover:underline">
              View findings
            </Link>
            <Link
              to={lastScannedPrId ? `/ai-reviews/${lastScannedPrId}` : "/ai-reviews"}
              className="hover:underline"
            >
              Open report
            </Link>
          </div>
        </div>
      ) : null}

      {error ? <ErrorBanner message={error} onRetry={() => void loadTracked()} /> : null}

      {isLoading ? (
        <div className="cs-card space-y-3.5 p-7">
          {[1, 2, 3, 4, 5, 6].map((n) => (
            <div key={n} className="h-16 animate-pulse rounded-xl bg-[#F5F1EE]" />
          ))}
        </div>
      ) : rows.length === 0 ? (
        <EmptyState
          title="No repositories found"
          description="Try a different search term or browse another GitHub profile above."
        />
      ) : (
        <div className="cs-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-[#F0ECE7] text-[13.5px] font-medium text-[#7A736E]">
                  <th className="py-4 pr-4 pl-7 font-medium">Repository</th>
                  <th className="w-[160px] px-4 py-4 font-medium">Language</th>
                  <th className="w-[180px] px-4 py-4 font-medium">Status</th>
                  <th className="w-[160px] py-4 pr-7 pl-4 text-right font-medium" />
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0ECE7]">
                {rows.map((row) => {
                  const isScanning = scanningKey === row.key;
                  const statusPill = row.latestPr
                    ? formatFindingPill(row.latestPr.findings_count, row.latestPr.risk_level)
                    : row.scanned
                      ? { label: "0 findings", className: "bg-[#F0EEEC] text-[#5C5652]" }
                      : { label: "Not scanned", className: "bg-[#F0EEEC] text-[#5C5652]" };

                  return (
                    <tr key={row.key} className="transition-colors hover:bg-[#FAF8F6]">
                      <td className="py-5 pr-6 pl-7">
                        <a
                          href={row.htmlUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="group inline-flex items-center gap-1.5 text-[16px] font-semibold text-[#1F1715] transition-colors hover:text-[#931809]"
                        >
                          <span>{row.displayName}</span>
                          <ExternalLink className="h-3.5 w-3.5 text-[#8A837E] opacity-0 transition-opacity group-hover:opacity-100" />
                        </a>
                        {row.description ? (
                          <p className="mt-1 line-clamp-1 text-[14px] text-[#7A736E]">
                            {row.description}
                          </p>
                        ) : null}
                      </td>
                      <td className="px-4 py-5 text-[15px] text-[#1F1715]">{row.language}</td>
                      <td className="px-4 py-5">
                        <span
                          className={`inline-flex rounded-full px-3.5 py-1.5 text-[13px] font-semibold ${statusPill.className}`}
                        >
                          {statusPill.label}
                        </span>
                      </td>
                      <td className="py-5 pr-7 pl-4 text-right">
                        <button
                          type="button"
                          disabled={isScanning}
                          onClick={() => void handleScanRow(row)}
                          className="inline-flex min-w-[116px] items-center justify-center gap-1.5 rounded-xl border border-[#E5E0DA] bg-white px-5 py-2.5 text-[14px] font-semibold text-[#1F1715] transition-colors hover:bg-[#F5F1EE] disabled:opacity-50"
                        >
                          {isScanning ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
                          <span>
                            {isScanning ? "Scanning" : row.scanned ? "Re-scan" : "Scan"}
                          </span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
