import type {
  AIReview,
  AuthResponse,
  GitHubRemoteRepo,
  HealthResponse,
  OverviewData,
  PublishReviewResponse,
  PullRequest,
  Repository,
  SecurityFinding,
  User,
} from "../types/api";
import { API_BASE_URL, apiRequest } from "./client";

export const api = {
  health: () => apiRequest<HealthResponse>("/health"),

  demoLogin: () =>
    apiRequest<AuthResponse>("/api/v1/auth/demo", {
      method: "POST",
    }),

  githubAuthConfig: () =>
    apiRequest<{ oauth_enabled: boolean }>("/api/v1/auth/github/config"),

  getGithubOAuthLoginUrl: () => `${API_BASE_URL}/api/v1/auth/github/login`,

  githubTokenLogin: (accessToken: string) =>
    apiRequest<AuthResponse>("/api/v1/auth/github/token", {
      method: "POST",
      body: JSON.stringify({ access_token: accessToken }),
    }),

  me: () => apiRequest<User>("/api/v1/auth/me"),

  overview: () => apiRequest<OverviewData>("/api/v1/overview"),

  listRepositories: () => apiRequest<Repository[]>("/api/v1/repositories"),

  listMyGithubRepos: () =>
    apiRequest<GitHubRemoteRepo[]>("/api/v1/repositories/github/mine"),

  listProfileGithubRepos: (username: string) =>
    apiRequest<GitHubRemoteRepo[]>(
      `/api/v1/repositories/github/profile/${encodeURIComponent(username)}`
    ),

  scanDirectRepo: (fullName: string) =>
    apiRequest<PullRequest>("/api/v1/repositories/scan-direct", {
      method: "POST",
      body: JSON.stringify({ full_name: fullName }),
    }),

  addRepository: (fullName: string) =>
    apiRequest<Repository>("/api/v1/repositories", {
      method: "POST",
      body: JSON.stringify({ full_name: fullName }),
    }),

  deleteRepository: (repoId: number) =>
    apiRequest<void>(`/api/v1/repositories/${repoId}`, {
      method: "DELETE",
    }),

  scanRepository: (repoId: number) =>
    apiRequest<PullRequest>(`/api/v1/repositories/${repoId}/scan`, {
      method: "POST",
    }),

  listPullRequests: (repositoryId?: number) => {
    const query = repositoryId ? `?repository_id=${repositoryId}` : "";
    return apiRequest<PullRequest[]>(`/api/v1/pull-requests${query}`);
  },

  scanPullRequest: (prUrl: string) =>
    apiRequest<PullRequest>("/api/v1/pull-requests/scan", {
      method: "POST",
      body: JSON.stringify({ pr_url: prUrl }),
    }),

  demoScan: () =>
    apiRequest<PullRequest>("/api/v1/pull-requests/demo-scan", {
      method: "POST",
    }),

  publishReview: (
    prId: number,
    options?: {
      finding_id?: number;
      commit_all?: boolean;
      branch?: string;
      commit_message?: string;
    }
  ) =>
    apiRequest<PublishReviewResponse>(`/api/v1/pull-requests/${prId}/publish`, {
      method: "POST",
      ...(options ? { body: JSON.stringify(options) } : {}),
    }),

  listFindings: (severity?: string) => {
    const query = severity && severity !== "ALL" ? `?severity=${encodeURIComponent(severity)}` : "";
    return apiRequest<SecurityFinding[]>(`/api/v1/findings${query}`);
  },

  listAIReviews: () => apiRequest<AIReview[]>("/api/v1/ai-reviews"),

  summarizeRepo: (prId: number) =>
    apiRequest<{ pull_request_id: number; project_summary: string; provider: string }>(
      `/api/v1/ai-reviews/${prId}/summarize`,
      { method: "POST" }
    ),

  chatRepo: (
    prId: number,
    question: string,
    history: Array<{ role: "user" | "assistant"; content: string }> = []
  ) =>
    apiRequest<{
      pull_request_id: number;
      answer: string;
      provider: string;
      grounded_files: string[];
    }>(`/api/v1/ai-reviews/${prId}/chat`, {
      method: "POST",
      body: JSON.stringify({ question, history }),
    }),
};
