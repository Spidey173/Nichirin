import { Route, Routes } from "react-router-dom";
import { AppShell } from "../components/layout/AppShell";
import type { UseBackendHealthResult } from "../hooks/useBackendHealth";
import { AIReviewDetailPage } from "../pages/AIReviewDetailPage";
import { AIReviewsPage } from "../pages/AIReviewsPage";
import { DashboardPage } from "../pages/DashboardPage";
import { NotFoundPage } from "../pages/NotFoundPage";
import { PullRequestsPage } from "../pages/PullRequestsPage";
import { RepositoriesPage } from "../pages/RepositoriesPage";
import { SecurityFindingsPage } from "../pages/SecurityFindingsPage";
import type { User } from "../types/api";

interface AppRoutesProps {
  health: UseBackendHealthResult;
  user: User;
  onLogout: () => void;
}

export function AppRoutes({ health, user, onLogout }: AppRoutesProps) {
  return (
    <Routes>
      <Route element={<AppShell health={health} user={user} onLogout={onLogout} />}>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/repositories" element={<RepositoriesPage />} />
        <Route path="/pull-requests" element={<PullRequestsPage />} />
        <Route path="/security-findings" element={<SecurityFindingsPage />} />
        <Route path="/ai-reviews" element={<AIReviewsPage />} />
        <Route path="/ai-reviews/:prId" element={<AIReviewDetailPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
