import { Link } from "react-router-dom";

export function NotFoundPage() {
  return (
    <div className="cs-card mx-auto max-w-lg px-8 py-16 text-center">
      <p className="font-mono text-xs font-semibold text-[#931809]">404</p>
      <h1 className="mt-2 text-2xl font-bold tracking-tight text-[#1F1715]">Page not found</h1>
      <p className="mt-2 text-sm text-[#7A736E]">
        The route you requested doesn&apos;t exist. Head back to Overview to continue.
      </p>
      <Link
        to="/"
        className="mt-6 inline-flex items-center rounded-xl bg-[#1F1715] px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-[#322724]"
      >
        Back to Overview
      </Link>
    </div>
  );
}
