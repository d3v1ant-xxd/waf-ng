import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { Loader2 } from "lucide-react";
import { api } from "@/lib/api";

const AuthCtx = createContext({ user: null, logout: () => {} });
export const useAuthUser = () => useContext(AuthCtx);

export default function AuthGate({ children }) {
  const navigate = useNavigate();
  const [state, setState] = useState({ status: "loading", user: null });

  useEffect(() => {
    api.get("/auth/me").then((r) => setState({ status: "ok", user: r.data })).catch(() => setState({ status: "out", user: null }));
    const onUnauth = () => setState({ status: "out", user: null });
    window.addEventListener("waf-unauthorized", onUnauth);
    return () => window.removeEventListener("waf-unauthorized", onUnauth);
  }, []);

  const logout = useCallback(async () => {
    await api.post("/auth/logout").catch(() => {});
    navigate("/sign-in", { replace: true });
  }, [navigate]);

  if (state.status === "loading")
    return <div className="min-h-screen grid place-items-center bg-[#06090e] text-zinc-500"><Loader2 className="w-5 h-5 animate-spin" /></div>;
  if (state.status === "out") return <Navigate to="/sign-in" replace />;
  return <AuthCtx.Provider value={{ user: state.user, logout }}>{children}</AuthCtx.Provider>;
}
