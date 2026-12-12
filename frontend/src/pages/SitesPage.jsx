import { useState } from "react";
import { Plus, Trash2, Copy, ExternalLink, ShieldOff, Loader2, Server } from "lucide-react";
import { toast } from "sonner";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from "@/components/ui/dialog";
import { useApi, errMsg, wafUrl, API } from "@/lib/api";
import { useSites } from "@/lib/siteContext";
import { PageTitle, Micro, Tag } from "@/components/soc";
import { cn } from "@/lib/utils";

function SiteCard({ s, onChanged }) {
  const api = useApi();
  const url = wafUrl(s.slug, "/");
  const patch = async (body, msg) => {
    try { await api.patch(`/sites/${s.slug}`, body); toast.success(msg); onChanged(); } catch (e) { toast.error(errMsg(e)); }
  };
  const del = async () => {
    if (!window.confirm(`Delete ${s.name}? Its custom settings are removed too; logged events stay.`)) return;
    try { await api.delete(`/sites/${s.slug}`); toast.success("Site deleted"); onChanged(); } catch (e) { toast.error(errMsg(e)); }
  };
  const copy = (t) => { navigator.clipboard.writeText(t); toast.success("Copied"); };
  const testId = s.builtin ? "site-card-acme-shop" : `site-card-${s.slug}`;

  return (
    <div data-testid={testId} className={cn("bg-[#0d131a] border rounded-sm p-5 flex flex-col gap-4 transition-colors fade-up", s.attached ? "border-emerald-500/25" : "border-white/[0.08]")}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className={cn("w-2 h-2 rounded-full", s.attached ? "bg-emerald-500 animate-pulse" : "bg-zinc-600")} />
            <span className="text-base font-medium text-zinc-100 truncate">{s.name}</span>
            {s.builtin && <Tag>demo</Tag>}
          </div>
          <div className="text-[11px] font-mono text-zinc-500 mt-1">slug: {s.slug} · profile: {s.use_default_profile ? "default" : "custom"}</div>
        </div>
        <div className="flex items-center gap-2">
          <span className={cn("text-[11px] font-mono uppercase tracking-wider", s.attached ? "text-emerald-400" : "text-zinc-500")}>{s.attached ? "attached" : "detached"}</span>
          <Switch data-testid="site-attach-detach-toggle" checked={s.attached} onCheckedChange={(v) => patch({ attached: v }, v ? `${s.name} attached: traffic is inspected and forwarded` : `${s.name} detached: WAF stopped forwarding`)} />
        </div>
      </div>

      <div className="font-mono text-xs leading-6 bg-[#080c10] border border-white/[0.06] rounded-sm px-3 py-2 overflow-x-auto soc-scroll whitespace-nowrap">
        <span className="text-zinc-500">client</span> <span className="text-zinc-600">──▶</span> <span className="text-emerald-300">WAF {`/s/${s.slug}`}</span> <span className="text-zinc-600">{s.attached ? "──▶" : "─╳─"}</span> <span className={s.attached ? "text-zinc-200" : "text-zinc-600 line-through"}>{s.builtin ? "acme origin (hidden)" : s.upstream}</span>
      </div>

      <div>
        <Micro className="mb-1">WAF address</Micro>
        <div className="flex items-center gap-2">
          <code className="text-xs font-mono text-zinc-300 truncate flex-1">{url}</code>
          <button data-testid={`site-copy-url-${s.slug}`} onClick={() => copy(url)} className="text-zinc-500 hover:text-emerald-300 transition-colors"><Copy className="w-3.5 h-3.5" /></button>
          <a data-testid={s.builtin ? "site-view-victim-shop-link" : `site-open-${s.slug}`} href={url} target="_blank" rel="noreferrer" className="text-zinc-500 hover:text-emerald-300 transition-colors"><ExternalLink className="w-3.5 h-3.5" /></a>
        </div>
      </div>

      {!s.builtin && (
        <div>
          <Micro className="mb-1">origin lock token (sent as X-WAF-Origin-Token)</Micro>
          <div className="flex items-center gap-2">
            <code className="text-xs font-mono text-amber-300/90 truncate flex-1">{s.origin_token}</code>
            <button onClick={() => copy(s.origin_token)} className="text-zinc-500 hover:text-emerald-300 transition-colors"><Copy className="w-3.5 h-3.5" /></button>
          </div>
          <p className="text-[11px] text-zinc-500 mt-1">Make your server reject requests without this header so nobody can bypass the WAF.</p>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pt-1 border-t border-white/[0.06]">
        <label className="flex items-center gap-2 text-xs text-zinc-400 pt-3">
          <Switch data-testid={`site-custom-profile-${s.slug}`} checked={!s.use_default_profile} onCheckedChange={(v) => patch({ use_default_profile: !v }, v ? "Custom profile created (copied from default)" : "Site now follows the default profile")} />
          own rule settings
        </label>
        {s.builtin && (
          <a href={`${API}/_origin/acme/`} target="_blank" rel="noreferrer" data-testid="site-try-bypass-link" className="pt-3 inline-flex items-center gap-1.5 text-xs font-mono text-zinc-400 hover:text-red-300 transition-colors"><ShieldOff className="w-3.5 h-3.5" />try bypassing the WAF (direct origin)</a>
        )}
        {!s.builtin && <button data-testid={`site-delete-${s.slug}`} onClick={del} className="pt-3 ml-auto inline-flex items-center gap-1.5 text-xs font-mono text-zinc-500 hover:text-red-400 transition-colors"><Trash2 className="w-3.5 h-3.5" />delete</button>}
      </div>
    </div>
  );
}

function AddSite({ open, setOpen, onDone }) {
  const api = useApi();
  const [f, setF] = useState({ name: "", slug: "", upstream: "https://" });
  const [busy, setBusy] = useState(false);
  const submit = async () => {
    setBusy(true);
    try { await api.post("/sites", f); toast.success("Site attached"); setOpen(false); setF({ name: "", slug: "", upstream: "https://" }); onDone(); }
    catch (e) { toast.error(errMsg(e)); }
    finally { setBusy(false); }
  };
  const onName = (e) => setF({ ...f, name: e.target.value, slug: e.target.value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32) });
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent data-testid="add-site-dialog" className="bg-[#0d131a] border-white/10 rounded-sm">
        <DialogHeader>
          <DialogTitle className="text-zinc-100">Attach a website</DialogTitle>
          <DialogDescription className="text-zinc-400">The WAF only needs an upstream address, with no changes to the site itself. Only attach sites you own or have permission to test.</DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-3">
          <div><Micro className="mb-1">name</Micro><Input data-testid="site-name-input" value={f.name} onChange={onName} placeholder="My blog" className="bg-[#080c10] border-white/10 rounded-sm" /></div>
          <div><Micro className="mb-1">slug (WAF path /s/&lt;slug&gt;)</Micro><Input data-testid="site-slug-input" value={f.slug} onChange={(e) => setF({ ...f, slug: e.target.value })} className="font-mono bg-[#080c10] border-white/10 rounded-sm" /></div>
          <div><Micro className="mb-1">upstream URL (public only)</Micro><Input data-testid="site-upstream-input" value={f.upstream} onChange={(e) => setF({ ...f, upstream: e.target.value })} className="font-mono bg-[#080c10] border-white/10 rounded-sm" /></div>
          <p className="text-[11px] text-zinc-500">Private addresses (localhost, 10.x, 192.168.x…) are refused to stop the WAF being used to reach internal systems (SSRF). Sites with absolute links or strict cookie domains may partly break on a path-based address.</p>
        </div>
        <DialogFooter>
          <button data-testid="site-add-submit" onClick={submit} disabled={busy} className="inline-flex items-center gap-2 text-sm px-4 py-2 bg-emerald-500 text-emerald-950 font-medium rounded-sm hover:bg-emerald-400 disabled:opacity-50 transition-colors">{busy && <Loader2 className="w-4 h-4 animate-spin" />}Attach site</button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default function SitesPage() {
  const { sites, reloadSites } = useSites();
  const [open, setOpen] = useState(false);
  return (
    <>
      <PageTitle title="Sites" sub="The WAF is a reverse proxy that knows nothing about a site except its upstream address. Attach to start inspecting and forwarding; detach and the site behind is untouched. Rule tuning lives in profiles, so it carries over when you switch sites."
        right={<button data-testid="site-add-upstream-button" onClick={() => setOpen(true)} className="inline-flex items-center gap-2 text-sm px-4 py-2 bg-emerald-500 text-emerald-950 font-medium rounded-sm hover:bg-emerald-400 transition-colors"><Plus className="w-4 h-4" />Attach a site</button>} />
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {sites.map((s) => <SiteCard key={s.slug} s={s} onChanged={reloadSites} />)}
      </div>
      <div className="flex items-start gap-3 text-sm text-zinc-400 border border-white/[0.08] rounded-sm p-4 bg-[#0d131a]">
        <Server className="w-4 h-4 text-cyan-300 mt-0.5 shrink-0" />
        <p>In production you'd point <span className="font-mono text-zinc-200">xyz.com</span>'s DNS at the WAF, then lock the origin: firewall it to the WAF's IPs only and require the origin token (or mutual TLS). See the Setup Guide.</p>
      </div>
      <AddSite open={open} setOpen={setOpen} onDone={reloadSites} />
    </>
  );
}
