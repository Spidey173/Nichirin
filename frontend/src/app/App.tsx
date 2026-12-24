import { BrowserRouter } from "react-router-dom";
import { AuthGate } from "../components/auth/AuthGate";
import { useAuth } from "../hooks/useAuth";
import { useBackendHealth } from "../hooks/useBackendHealth";
import { AppRoutes } from "./router";

export function App() {
  const health = useBackendHealth();
  const auth = useAuth();

  if (auth.loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#F9F8F6] text-sm font-medium text-[#7A736E]">
        Loading Nichirin...
      </div>
    );
  }

  if (!auth.user) {
    return <AuthGate auth={auth} />;
  }

  return (
    <BrowserRouter>
      <AppRoutes health={health} user={auth.user} onLogout={auth.logout} />
    </BrowserRouter>
  );
}
