import { useEffect, useState } from "react";
import { SignOutButton } from "@clerk/react";
import { ShieldX, Loader2 } from "lucide-react";
import { useApi, errMsg } from "@/lib/api";

export default function OwnerGate({ children }) {
  const api = useApi();
  const [state, setState] = useState({ status: "loading" });

  useEffect(() => {
    api.get("/me").then(() => setState({ status: "ok" })).catch((e) =>
      setState({ status: e?.response?.status === 403 ? "refused" : "error", msg: errMsg(e) }));
  }, [api]);

  if (state.status === "loading")
    return <div className="min-h-screen grid place-items-center bg-[#06090e] text-zinc-500 font-mono text-sm"><Loader2 className="w-5 h-5 animate-spin" /></div>;
  if (state.status === "ok") return children;
  return (
    <div className="min-h-screen grid place-items-center bg-[#06090e] p-6">
      <div data-testid="owner-refused" className="max-w-md bg-[#0d131a] border border-red-500/30 rounded-sm p-8">
        <ShieldX className="w-8 h-8 text-red-400 mb-4" />
        <h1 className="text-xl font-semibold text-zinc-100">{state.status === "refused" ? "Access refused" : "Could not load"}</h1>
        <p className="text-sm text-zinc-400 mt-2">{state.msg}</p>
        <SignOutButton><button data-testid="refused-sign-out" className="mt-6 text-sm font-mono text-emerald-400 hover:text-emerald-300 transition-colors">Sign out →</button></SignOutButton>
      </div>
    </div>
  );
}
