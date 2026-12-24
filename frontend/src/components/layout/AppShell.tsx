import { Menu } from "lucide-react";
import { useState } from "react";
import { Outlet, useOutletContext } from "react-router-dom";
import type { UseBackendHealthResult } from "../../hooks/useBackendHealth";
import type { User } from "../../types/api";
import { Sidebar } from "./Sidebar";

export interface WorkspaceOutletContext {
  user: User;
  health: UseBackendHealthResult;
}

export function useWorkspaceContext(): WorkspaceOutletContext {
  return useOutletContext<WorkspaceOutletContext>();
}

interface AppShellProps {
  health: UseBackendHealthResult;
  user: User;
  onLogout: () => void;
}

export function AppShell({ health, user, onLogout }: AppShellProps) {
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <div className="flex min-h-screen bg-[#F9F8F6] text-[#1F1715]">
      <Sidebar
        mobileOpen={mobileOpen}
        onClose={() => setMobileOpen(false)}
        user={user}
        connectionState={health.connectionState}
        onRefreshHealth={() => {
          void health.refresh();
        }}
        onLogout={onLogout}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile Header */}
        <header className="cs-sidebar-bg sticky top-0 z-20 flex h-14 items-center justify-between px-4 text-white md:hidden">
          <span className="text-[17px] font-bold tracking-tight">Nichirin</span>
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            aria-label="Open navigation menu"
            className="inline-flex h-9 w-9 items-center justify-center rounded-xl bg-white/15 text-white hover:bg-white/25"
          >
            <Menu className="h-4 w-4" />
          </button>
        </header>

        <main className="flex w-full flex-1 flex-col px-6 py-8 sm:px-10 sm:py-9 lg:px-12 lg:py-10">
          <Outlet context={{ user, health } satisfies WorkspaceOutletContext} />
        </main>
      </div>
    </div>
  );
}
