import type { AIReview, PullRequest, SecurityFinding } from "../types/api";

/**
 * Read-only example fixtures displayed when no live pull request scans exist yet.
 * Never written to the backend database and never mixed with real scans.
 */

export const DEMO_SAMPLE_PRS: PullRequest[] = [
  {
    id: -101,
    repository_id: -1,
    repo_full_name: "acme-sec/payments-service",
    pr_number: 148,
    title: "Add ledger export runner",
    author: "acme-sec",
    state: "open",
    head_sha: "a4f91c2e7b3d8a0f12e4c9b87a1d5e3f9c0b2a11",
    html_url: "",
    scan_status: "completed",
    risk_score: 84,
    risk_level: "P1",
    files_scanned: 14,
    findings_count: 1,
    ai_reviews_count: 1,
    published_comment_url: null,
    scanned_at: new Date(Date.now() - 1000 * 60 * 18).toISOString(),
  },
  {
    id: -102,
    repository_id: -1,
    repo_full_name: "acme-sec/payments-service",
    pr_number: 147,
    title: "Add auth guard helper",
    author: "acme-sec",
    state: "open",
    head_sha: "7c2e8b109d44f6a2e01b3c5d7f9e1a3b5c7d9e0f",
    html_url: "",
    scan_status: "completed",
    risk_score: 22,
    risk_level: "P3",
    files_scanned: 9,
    findings_count: 1,
    ai_reviews_count: 1,
    published_comment_url: null,
    scanned_at: new Date(Date.now() - 1000 * 60 * 95).toISOString(),
  },
  {
    id: -103,
    repository_id: -2,
    repo_full_name: "acme-sec/web",
    pr_number: 92,
    title: "Migrate batch reconciliation queries to parameterized SQL",
    author: "acme-sec",
    state: "open",
    head_sha: "3b91e04f2a6c8d1e5f7a9b0c2d4e6f8a0b1c2d3e",
    html_url: "",
    scan_status: "completed",
    risk_score: 0,
    risk_level: "P4",
    files_scanned: 11,
    findings_count: 0,
    ai_reviews_count: 1,
    published_comment_url: null,
    scanned_at: new Date(Date.now() - 1000 * 60 * 240).toISOString(),
  },
];

export const DEMO_SAMPLE_FINDINGS: SecurityFinding[] = [
  {
    id: -201,
    pull_request_id: -101,
    repo_full_name: "acme-sec/payments-service",
    pr_number: 148,
    tool: "bandit",
    rule_id: "B602",
    severity: "HIGH",
    confidence: "HIGH",
    file_path: "export_runner.py",
    line_number: 48,
    message: "Shell command built from unchecked input",
    cwe_id: "CWE-78",
    code_snippet: [
      "46 | def export_ledger(path: str):",
      "47 |     cmd = f'pg_dump --file {path}'",
      "48 |     subprocess.run(cmd, shell=True)",
    ].join("\n"),
    remediation:
      "Pass an argument list with shell=False to prevent shell injection.\nsubprocess.run([\"pg_dump\", \"--file\", path])",
    created_at: new Date(Date.now() - 1000 * 60 * 18).toISOString(),
  },
  {
    id: -204,
    pull_request_id: -102,
    repo_full_name: "acme-sec/payments-service",
    pr_number: 147,
    tool: "bandit",
    rule_id: "B101",
    severity: "LOW",
    confidence: "HIGH",
    file_path: "app/dependencies/auth.py",
    line_number: 97,
    message: "Assert used for an auth check",
    cwe_id: "CWE-703",
    code_snippet: [
      "96 | user = await _resolve_user_from_request(...)",
      "97 | assert user is not None",
      "99 | return user",
    ].join("\n"),
    remediation:
      "Python drops assert statements under -O, so this check would disappear.\nif user is None:\n    raise HTTPException(status_code=401)",
    created_at: new Date(Date.now() - 1000 * 60 * 95).toISOString(),
  },
];

export const DEMO_SAMPLE_REVIEWS: AIReview[] = [
  {
    id: -301,
    pull_request_id: -101,
    repo_full_name: "acme-sec/payments-service",
    pr_number: 148,
    pr_title: "Add ledger export runner",
    risk_level: "P1",
    risk_score: 84,
    files_scanned: 14,
    findings_count: 1,
    provider: "static_fallback",
    model_name: "deterministic-ast",
    status: "completed",
    summary:
      "One high-severity issue in the files scanned: shell command built from unchecked input in export_runner.py:48.",
    recommendations:
      "- [P1 · B602 · export_runner.py:48] Replace subprocess.run(cmd, shell=True) with an argument list.",
    project_summary: [
      "What it does: Processes incoming payment webhooks and exports ledger snapshots for accounting teams.",
      "Tech stack: Python, FastAPI, PostgreSQL",
      "Access control: JWT bearer tokens and webhook signature verification.",
    ].join("\n"),
    created_at: new Date(Date.now() - 1000 * 60 * 18).toISOString(),
  },
];
