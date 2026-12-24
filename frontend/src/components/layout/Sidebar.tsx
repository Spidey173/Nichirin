import {
  Folder,
  GitPullRequest,
  LayoutGrid,
  LogOut,
  MessageSquare,
  Shield,
  X,
} from "lucide-react";
import { NavLink } from "react-router-dom";
import type { ConnectionState, User } from "../../types/api";

interface SidebarProps {
  mobileOpen: boolean;
  onClose: () => void;
  user?: User;
  connectionState?: ConnectionState;
  onRefreshHealth?: () => void;
  onLogout?: () => void;
}

export const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutGrid, end: true },
  { to: "/repositories", label: "Repositories", icon: Folder, end: false },
  { to: "/pull-requests", label: "Pull requests", icon: GitPullRequest, end: false },
  { to: "/security-findings", label: "Security findings", icon: Shield, end: false },
  { to: "/ai-reviews", label: "AI review", icon: MessageSquare, end: false },
] as const;

export function Sidebar({ mobileOpen, onClose, user, onLogout }: SidebarProps) {
  const handle = user
    ? user.github_username
      ? `@${user.github_username}`
      : user.full_name
    : "";

  const navContent = (
    <div className="cs-sidebar-bg flex h-full flex-col justify-between text-white">
      <div>
        {/* Brand Header */}
        <div className="flex items-center justify-between px-6 pt-8 pb-7">
          <span className="text-[21px] font-bold tracking-tight text-white">Nichirin</span>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close navigation menu"
            className="rounded-lg p-1.5 text-white/75 transition-colors hover:bg-white/10 hover:text-white md:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav aria-label="Main navigation" className="space-y-2 px-3.5">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={onClose}
                className={({ isActive }) =>
                  `group flex items-center gap-3.5 rounded-xl px-4 py-3 text-[15px] transition-all ${
                    isActive
                      ? "bg-white font-semibold text-[#931809] shadow-[0_2px_10px_rgba(0,0,0,0.14)]"
                      : "font-medium text-white/90 hover:bg-white/10 hover:text-white"
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    <Icon
                      className={`h-[18px] w-[18px] shrink-0 transition-colors ${
                        isActive ? "text-[#931809]" : "text-white/85 group-hover:text-white"
                      }`}
                      strokeWidth={1.9}
                    />
                    <span className="truncate">{item.label}</span>
                  </>
                )}
              </NavLink>
            );
          })}
        </nav>
      </div>

      {/* Bottom Handle (clean @handle at rest, sign-out reveals on hover) */}
      {user ? (
        <div className="group flex items-center justify-between gap-2 px-6 pt-4 pb-7">
          <span className="truncate text-[14.5px] font-medium text-white/90">{handle}</span>
          {onLogout ? (
            <button
              type="button"
              onClick={onLogout}
              aria-label="Sign out"
              title="Sign out"
              className="rounded-lg p-1.5 text-white/75 opacity-0 transition-all hover:bg-white/15 hover:text-white group-hover:opacity-100 focus-visible:opacity-100"
            >
              <LogOut className="h-4 w-4" />
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  );

  return (
    <>
      {mobileOpen ? (
        <div
          className="fixed inset-0 z-30 bg-black/40 backdrop-blur-[1px] md:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      ) : null}

      <aside
        aria-label="Workspace sidebar"
        className={`fixed inset-y-0 left-0 z-40 w-[244px] shrink-0 transition-transform duration-200 md:sticky md:top-0 md:h-screen md:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        {navContent}
      </aside>
    </>
  );
}
