import { useCallback, useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { Activity, ShieldAlert, Sliders, Terminal, Globe, Crosshair, BarChart3, FileText, BookOpen, ShieldCheck, Gavel, Code2 } from "lucide-react";
import AccountMenu from "@/components/layout/AccountMenu";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SiteCtx } from "@/lib/siteContext";
import { useApi } from "@/lib/api";
import { cn } from "@/lib/utils";

const NAV = [
  { to: "/", label: "Live Feed", icon: Activity, id: "nav-live-feed", end: true },
  { to: "/attackers", label: "Attackers", icon: ShieldAlert, id: "nav-attackers" },
  { to: "/stats", label: "Threat Stats", icon: BarChart3, id: "nav-stats" },
  { to: "/playground", label: "Attack Playground", icon: Terminal, id: "nav-playground" },
  { to: "/modules", label: "Detection Modules", icon: Sliders, id: "nav-modules" },
  { to: "/policy", label: "Enforcement", icon: Gavel, id: "nav-policy" },
  { to: "/custom-rules", label: "Custom Rules", icon: Code2, id: "nav-custom-rules" },
  { to: "/honeypots", label: "Web Honeypots", icon: Crosshair, id: "nav-honeypots" },
  { to: "/sites", label: "Sites", icon: Globe, id: "nav-sites" },
  { to: "/integrations", label: "SIEM & Wazuh", icon: FileText, id: "nav-integrations" },
  { to: "/guide", label: "Setup Guide", icon: BookOpen, id: "nav-guide" },
];

function NavItems({ compact }) {
  return NAV.map(({ to, label, icon: Icon, id, end }) => (
    <NavLink key={to} to={to} end={end} data-testid={id}
      className={({ isActive }) => cn("flex items-center gap-3 px-3 py-2 text-sm rounded-sm transition-colors whitespace-nowrap",
        isActive ? "bg-emerald-500/10 text-emerald-300 border-l-2 border-emerald-400" : "text-zinc-400 hover:text-zinc-100 hover:bg-white/[0.04] border-l-2 border-transparent",
        compact && "border-l-0 px-2.5 py-1.5 text-xs")}>
      <Icon className="w-4 h-4 shrink-0" />{label}
    </NavLink>
  ));
}

export default function Shell() {
  const api = useApi();
  const [sites, setSites] = useState([]);
  const [site, setSite] = useState("");
  const reloadSites = useCallback(() => api.get("/sites").then((r) => setSites(r.data)), [api]);
  const [mode, setMode] = useState("detect");
  useEffect(() => { reloadSites(); }, [reloadSites]);
  useEffect(() => {
    const load = () => api.get("/settings/default").then((r) => setMode(r.data.settings.mode)).catch(() => {});
    load();
    const t = setInterval(load, 10000);
    return () => clearInterval(t);
  }, [api]);
  const attached = sites.filter((s) => s.attached).length;

  return (
    <SiteCtx.Provider value={{ sites, site, setSite, reloadSites }}>
      <div className="dark min-h-screen bg-[#06090e] text-zinc-200 flex">
        <aside className="hidden lg:flex w-60 shrink-0 bg-[#090e15] border-r border-white/10 flex-col h-screen sticky top-0 select-none">
          <div className="h-14 flex items-center gap-2 px-5 border-b border-white/10">
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
            <span className="font-semibold tracking-tight text-zinc-100">WAF Lab</span>
            <span className="ml-auto text-[10px] font-mono text-zinc-500">v1</span>
          </div>
          <nav className="flex-1 p-3 flex flex-col gap-0.5 overflow-y-auto soc-scroll"><NavItems /></nav>
          <div className="p-4 border-t border-white/10 text-[11px] font-mono text-zinc-500 leading-5">
            <div>mode: <span className={mode === "enforce" ? "text-red-400" : "text-amber-400"} data-testid="sidebar-mode">{mode === "enforce" ? "ENFORCE" : "DETECT"}</span> <span className="text-zinc-600">(default)</span></div>
            <div>sites attached: <span className="text-zinc-300" data-testid="sidebar-attached-count">{attached}/{sites.length}</span></div>
          </div>
        </aside>
        <div className="flex-1 min-w-0 flex flex-col">
          <header className="h-14 bg-[#090e15]/95 backdrop-blur-md border-b border-white/10 px-4 sm:px-6 flex items-center justify-between gap-3 sticky top-0 z-40">
            <div className="flex items-center gap-3 min-w-0">
              <span className="flex items-center gap-2 text-[11px] font-mono text-emerald-400 uppercase tracking-[0.14em]">
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />proxy live
              </span>
              <span className="hidden sm:inline text-[11px] font-mono text-zinc-600">|</span>
              <Select value={site || "all"} onValueChange={(v) => setSite(v === "all" ? "" : v)}>
                <SelectTrigger data-testid="global-site-select" className="h-8 w-[200px] bg-[#0d131a] border-white/10 text-xs font-mono rounded-sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-[#0d131a] border-white/10">
                  <SelectItem value="all">All sites</SelectItem>
                  {sites.map((s) => <SelectItem key={s.slug} value={s.slug}>{s.name}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <AccountMenu />
          </header>
          <nav className="lg:hidden flex gap-1 overflow-x-auto soc-scroll px-3 py-2 border-b border-white/10 bg-[#090e15]"><NavItems compact /></nav>
          <main className="flex-1 bg-[#06090e] p-4 sm:p-6 lg:p-8 flex flex-col gap-6 min-w-0">
            <Outlet />
          </main>
        </div>
      </div>
    </SiteCtx.Provider>
  );
}
