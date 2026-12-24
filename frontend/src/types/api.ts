export type ConnectionState = "connecting" | "connected" | "degraded" | "offline";

export interface HealthResponse {
  status: string;
  database: string;
  version: string;
}

export interface User {
  id: number;
  email: string;
  full_name: string;
  github_username?: string | null;
  github_avatar_url?: string | null;
  github_connected?: boolean;
  created_at: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user: User;
}

export interface GitHubRemoteRepo {
  full_name: string;
  name: string;
  owner: string;
  description: string;
  html_url: string;
  default_branch: string;
  language: string | null;
  is_private: boolean;
  stargazers_count: number;
  updated_at: string;
  already_tracked: boolean;
}

export interface Repository {
  id: number;
  full_name: string;
  html_url: string;
  default_branch: string;
  is_private: boolean;
  pr_count: number;
  created_at: string;
}

export interface PullRequest {
  id: number;
  repository_id: number;
  repo_full_name: string;
  pr_number: number;
  title: string;
  author: string;
  state: string;
  head_sha: string;
  html_url: string;
  scan_status: string;
  risk_score: number;
  risk_level: string;
  files_scanned: number;
  findings_count: number;
  ai_reviews_count: number;
  published_comment_url: string | null;
  scanned_at: string;
}

export interface SecurityFinding {
  id: number;
  pull_request_id: number;
  repo_full_name: string;
  pr_number: number;
  tool: string;
  rule_id: string;
  severity: "HIGH" | "MEDIUM" | "LOW" | string;
  confidence: string;
  file_path: string;
  line_number: number;
  message: string;
  cwe_id: string | null;
  code_snippet: string | null;
  remediation: string | null;
  created_at: string;
}

export interface AIReview {
  id: number;
  pull_request_id: number;
  repo_full_name: string;
  pr_number: number;
  pr_title: string;
  risk_level: string;
  risk_score: number;
  files_scanned: number;
  findings_count: number;
  provider: string;
  model_name: string;
  status: string;
  summary: string;
  recommendations: string;
  project_summary: string | null;
  created_at: string;
}

export interface RepoSummaryResponse {
  pull_request_id: number;
  project_summary: string;
  provider: string;
}

export interface RepoChatResponse {
  pull_request_id: number;
  answer: string;
  provider: string;
  grounded_files: string[];
}

export interface OverviewData {
  total_repositories: number;
  total_pull_requests: number;
  total_findings: number;
  high_severity_findings: number;
  total_ai_reviews: number;
  average_risk_score: number;
  severity_breakdown: Record<string, number>;
  recent_pull_requests: PullRequest[];
}

export interface PublishReviewResponse {
  pull_request_id: number;
  published: boolean;
  comment_url: string;
  message: string;
}
