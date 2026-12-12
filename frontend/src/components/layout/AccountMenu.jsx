import { useState } from "react";
import { KeyRound, Loader2, LogOut } from "lucide-react";
import { toast } from "sonner";
import { Input } from "@/components/ui/input";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from "@/components/ui/dialog";
import { api, errMsg } from "@/lib/api";
import { useAuthUser } from "@/components/layout/AuthGate";

export default function AccountMenu() {
  const { user, logout } = useAuthUser();
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ current_password: "", new_password: "" });
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true);
    try { await api.post("/auth/password", f); toast.success("Password changed. Other sessions are signed out."); setOpen(false); setF({ current_password: "", new_password: "" }); }
    catch (e) { toast.error(errMsg(e)); }
    finally { setBusy(false); }
  };
  return (
    <div className="flex items-center gap-2">
      <span className="hidden sm:inline text-xs font-mono text-zinc-400" data-testid="account-username">{user?.username}</span>
      <button data-testid="account-change-password" onClick={() => setOpen(true)} title="Change password" className="h-8 w-8 grid place-items-center border border-white/10 rounded-sm text-zinc-400 hover:text-emerald-300 transition-colors"><KeyRound className="w-3.5 h-3.5" /></button>
      <button data-testid="account-logout" onClick={logout} title="Sign out" className="h-8 w-8 grid place-items-center border border-white/10 rounded-sm text-zinc-400 hover:text-red-300 transition-colors"><LogOut className="w-3.5 h-3.5" /></button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="bg-[#0d131a] border-white/10 rounded-sm">
          <DialogHeader>
            <DialogTitle className="text-zinc-100">Change password</DialogTitle>
            <DialogDescription className="text-zinc-400">At least 10 characters. Every other session is signed out.</DialogDescription>
          </DialogHeader>
          <Input data-testid="current-password-input" type="password" placeholder="Current password" value={f.current_password} onChange={(e) => setF({ ...f, current_password: e.target.value })} className="bg-[#080c10] border-white/10 rounded-sm" />
          <Input data-testid="new-password-input" type="password" placeholder="New password" value={f.new_password} onChange={(e) => setF({ ...f, new_password: e.target.value })} className="bg-[#080c10] border-white/10 rounded-sm" />
          <DialogFooter>
            <button data-testid="change-password-submit" onClick={save} disabled={busy || f.new_password.length < 10} className="inline-flex items-center gap-2 text-sm px-4 py-2 bg-emerald-500 text-emerald-950 font-medium rounded-sm hover:bg-emerald-400 disabled:opacity-50 transition-colors">{busy && <Loader2 className="w-4 h-4 animate-spin" />}Save</button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
