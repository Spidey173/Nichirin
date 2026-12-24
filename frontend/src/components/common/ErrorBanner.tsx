import { AlertTriangle, RefreshCw } from "lucide-react";

interface ErrorBannerProps {
  title?: string;
  message: string;
  onRetry?: () => void;
  retrying?: boolean;
}

export function ErrorBanner({
  title = "Something went wrong",
  message,
  onRetry,
  retrying = false,
}: ErrorBannerProps) {
  return (
    <div
      role="alert"
      className="flex flex-col justify-between gap-4 rounded-2xl border border-[#F5C6C0] bg-[#FCE8E6] px-5 py-4 text-[#7F1D1D] sm:flex-row sm:items-center"
    >
      <div className="flex items-start gap-3">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#BC240E]" />
        <div>
          <p className="text-sm font-semibold text-[#7F1D1D]">{title}</p>
          <p className="mt-0.5 text-sm text-[#991B1B]">{message}</p>
        </div>
      </div>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          disabled={retrying}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-[#E5B4AE] bg-white px-3.5 py-2 text-xs font-medium text-[#BC240E] transition-colors hover:bg-[#FFF5F5] disabled:cursor-not-allowed disabled:opacity-60"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${retrying ? "animate-spin" : ""}`} />
          <span>Try again</span>
        </button>
      ) : null}
    </div>
  );
}
