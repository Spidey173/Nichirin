import { useCallback, useEffect, useState } from "react";
import { getStoredToken, setStoredToken } from "../api/client";
import { api } from "../api/endpoints";
import type { User } from "../types/api";

export interface UseAuthResult {
  user: User | null;
  loading: boolean;
  oauthError: string | null;
  connectGithubToken: (accessToken: string) => Promise<void>;
  demoLogin: () => Promise<void>;
  logout: () => void;
}

export function useAuth(): UseAuthResult {
  const [user, setUser] = useState<User | null>(null);
  const [oauthError, setOauthError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const callbackToken = params.get("token");
    const ghError = params.get("github_error");

    if (ghError) {
      setOauthError(ghError);
      window.history.replaceState({}, "", window.location.pathname);
    }
    if (callbackToken) {
      setStoredToken(callbackToken);
      window.history.replaceState({}, "", window.location.pathname);
    }

    if (!getStoredToken()) {
      setLoading(false);
      return;
    }

    api
      .me()
      .then((u) => setUser(u))
      .catch(() => {
        setStoredToken(null);
        setUser(null);
      })
      .finally(() => setLoading(false));
  }, []);

  const connectGithubToken = useCallback(async (accessToken: string) => {
    setOauthError(null);
    const res = await api.githubTokenLogin(accessToken);
    setStoredToken(res.access_token);
    setUser(res.user);
  }, []);

  const demoLogin = useCallback(async () => {
    setOauthError(null);
    const res = await api.demoLogin();
    setStoredToken(res.access_token);
    setUser(res.user);
  }, []);

  const logout = useCallback(() => {
    setStoredToken(null);
    setUser(null);
  }, []);

  return { user, loading, oauthError, connectGithubToken, demoLogin, logout };
}
