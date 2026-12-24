import { useCallback, useEffect, useState } from "react";
import { api } from "../api/endpoints";
import type { ConnectionState, HealthResponse } from "../types/api";

export interface UseBackendHealthResult {
  connectionState: ConnectionState;
  health: HealthResponse | null;
  refresh: () => Promise<void>;
}

export function useBackendHealth(): UseBackendHealthResult {
  const [connectionState, setConnectionState] = useState<ConnectionState>("connecting");
  const [health, setHealth] = useState<HealthResponse | null>(null);

  const refresh = useCallback(async () => {
    setConnectionState("connecting");
    try {
      const res = await api.health();
      setHealth(res);
      setConnectionState(res.status === "ok" ? "connected" : "degraded");
    } catch {
      setHealth(null);
      setConnectionState("offline");
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { connectionState, health, refresh };
}
