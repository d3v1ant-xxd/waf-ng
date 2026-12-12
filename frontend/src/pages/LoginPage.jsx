import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Loader2, LogIn } from "lucide-react";
import { Input } from "@/components/ui/input";
import AuthLayout from "@/components/layout/AuthLayout";
import { api, errMsg } from "@/lib/api";

export default function LoginPage() {
  const navigate = useNavigate();
  const [f, setF] = useState({ username: "", password: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.post("/auth/login", f);
      navigate("/", { replace: true });
    } catch (err) {
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthLayout>
      <form onSubmit={submit} data-testid="login-form" className="w-full max-w-sm bg-[#0d131a] border border-white/10 rounded-sm p-8 flex flex-col gap-4">
        <div>
          <h2 className="text-xl font-semibold text-zinc-100">Owner sign-in</h2>
          <p className="text-xs text-zinc-500 mt-1 font-mono">5 failed attempts lock the account for 15 minutes</p>
        </div>
        <label className="text-[11px] font-mono uppercase tracking-[0.14em] text-zinc-500">username
          <Input data-testid="login-username-input" autoComplete="username" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} className="mt-1.5 bg-[#080c10] border-white/10 rounded-sm font-mono normal-case tracking-normal" />
        </label>
        <label className="text-[11px] font-mono uppercase tracking-[0.14em] text-zinc-500">password
          <Input data-testid="login-password-input" type="password" autoComplete="current-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} className="mt-1.5 bg-[#080c10] border-white/10 rounded-sm normal-case tracking-normal" />
        </label>
        {error && <p data-testid="login-error" className="text-sm text-red-400">{error}</p>}
        <button data-testid="login-submit-button" disabled={busy || !f.username || !f.password} className="inline-flex items-center justify-center gap-2 text-sm px-4 py-2.5 bg-emerald-500 text-emerald-950 font-medium rounded-sm hover:bg-emerald-400 disabled:opacity-50 transition-colors">
          {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <LogIn className="w-4 h-4" />}Sign in
        </button>
      </form>
    </AuthLayout>
  );
}
