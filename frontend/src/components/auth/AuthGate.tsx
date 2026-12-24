import { Loader2 } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../../api/endpoints";
import type { UseAuthResult } from "../../hooks/useAuth";

interface AuthGateProps {
  auth: UseAuthResult;
}

export function AuthGate({ auth }: AuthGateProps) {
  const [oauthEnabled, setOauthEnabled] = useState<boolean | null>(null);
  const [showSetupHint, setShowSetupHint] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(auth.oauthError);

  useEffect(() => {
    setError(auth.oauthError);
  }, [auth.oauthError]);

  useEffect(() => {
    api
      .githubAuthConfig()
      .then((cfg) => setOauthEnabled(cfg.oauth_enabled))
      .catch(() => setOauthEnabled(false));
  }, []);

  async function handleDemo() {
    setError(null);
    setSubmitting(true);
    try {
      await auth.demoLogin();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Demo login failed. Is the backend running?");
    } finally {
      setSubmitting(false);
    }
  }

  function handleGithubLogin() {
    setError(null);
    if (oauthEnabled === false) {
      setShowSetupHint(true);
      return;
    }
    window.location.href = api.getGithubOAuthLoginUrl();
  }

  return (
    <div className="cs-login-bg flex min-h-screen items-center justify-center px-4 py-10">
      <section
        aria-label="Sign in"
        className="w-full max-w-[388px] rounded-[20px] bg-white px-8 py-9 shadow-[0_24px_60px_rgba(0,0,0,0.28)]"
      >
        <div className="text-center">
          <h1 className="text-[24px] font-bold tracking-tight text-[#1F1715]">
            Nichirin
          </h1>
          <p className="mt-1.5 text-[14px] text-[#7A736E]">Sign in to continue</p>
        </div>

        {error ? (
          <div
            role="alert"
            className="mt-5 rounded-xl bg-[#FCE8E6] px-4 py-3 text-[13px] text-[#BC240E]"
          >
            {error}
          </div>
        ) : null}

        <div className="mt-7 space-y-3">
          <button
            type="button"
            disabled={submitting}
            onClick={handleGithubLogin}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#C2230E] px-5 py-3 text-[14px] font-semibold text-white transition-colors hover:bg-[#A61C0A] disabled:opacity-50"
          >
            <span>Continue with GitHub</span>
          </button>

          <button
            type="button"
            disabled={submitting}
            onClick={() => void handleDemo()}
            className="flex w-full items-center justify-center gap-2 rounded-xl border border-[#E5E0DA] bg-white px-5 py-3 text-[14px] font-medium text-[#1F1715] transition-colors hover:bg-[#FAF8F6] disabled:opacity-50"
          >
            {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
            <span>Continue with demo account</span>
          </button>
        </div>

        {showSetupHint ? (
          <div className="mt-5 rounded-xl border border-[#F3DFC1] bg-[#FEF9F0] p-3.5 text-xs leading-relaxed text-[#7C4A03]">
            <p className="font-semibold">GitHub OAuth not configured</p>
            <p className="mt-1">
              Add <code className="font-mono">GITHUB_CLIENT_ID</code> and{" "}
              <code className="font-mono">GITHUB_CLIENT_SECRET</code> to{" "}
              <code className="font-mono">infrastructure/.env</code> with callback URL{" "}
              <code className="font-mono">
                http://localhost:8000/api/v1/auth/github/callback
              </code>
              , then restart the backend.
            </p>
          </div>
        ) : null}
      </section>
    </div>
  );
}
