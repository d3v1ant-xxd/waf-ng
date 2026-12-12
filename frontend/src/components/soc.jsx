import { cn } from "@/lib/utils";

export const VERDICT = {
  clean: { label: "CLEAN", cls: "text-emerald-400 bg-emerald-500/10 border-emerald-500/25", dot: "bg-emerald-500", hex: "#10b981" },
  suspicious: { label: "SUSPICIOUS", cls: "text-amber-400 bg-amber-500/10 border-amber-500/30", dot: "bg-amber-500", hex: "#f59e0b" },
  would_block: { label: "WOULD BLOCK", cls: "text-red-400 bg-red-500/10 border-red-500/30", dot: "bg-red-500", hex: "#ef4444" },
};
export const HONEY_CLS = "text-pink-400 bg-pink-500/10 border-pink-500/35";

export const MODULE_LABEL = {
  sqli: "SQLi", xss: "XSS", traversal: "TRAVERSAL", cmdi: "CMDi", ratelimit: "RATE", bot: "BOT", iplists: "IP/GEO", honeypot: "HONEYPOT",
  protocol: "PROTOCOL", injection: "CODE-INJ", custom: "CUSTOM", jail: "JAIL", outbound: "LEAK",
};

const ACTION = { blocked: "BLOCKED", jailed: "JAILED", blocked_response: "RESP BLOCKED" };

export function ActionBadge({ action }) {
  if (!ACTION[action]) return null;
  return <span data-testid="action-badge" className="inline-flex px-1.5 py-0.5 text-[10px] font-mono rounded-sm border bg-red-600 text-white border-red-500 whitespace-nowrap">{ACTION[action]}</span>;
}

export function VerdictBadge({ verdict, testId }) {
  const v = VERDICT[verdict] || VERDICT.clean;
  return (
    <span data-testid={testId} className={cn("inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-mono rounded-sm border whitespace-nowrap", v.cls)}>
      <span className={cn("w-1.5 h-1.5 rounded-full", v.dot)} />
      {v.label}
    </span>
  );
}

export function Tag({ children, honey, className }) {
  return (
    <span className={cn("inline-flex px-1.5 py-0.5 text-[10px] font-mono rounded-sm border uppercase tracking-wider",
      honey ? HONEY_CLS : "text-cyan-300 bg-cyan-500/10 border-cyan-500/25", className)}>
      {children}
    </span>
  );
}

export function ModuleTags({ modules = [] }) {
  return (
    <div className="flex gap-1">
      {modules.map((m) => <Tag key={m} honey={m === "honeypot"}>{MODULE_LABEL[m] || m}</Tag>)}
    </div>
  );
}

export function Micro({ children, className }) {
  return <div className={cn("text-[11px] font-mono uppercase tracking-[0.16em] text-zinc-500", className)}>{children}</div>;
}

export function Panel({ title, right, children, className, testId, bodyClass }) {
  return (
    <section data-testid={testId} className={cn("bg-[#0d131a] border border-white/[0.08] rounded-sm", className)}>
      {(title || right) && (
        <header className="flex items-center justify-between gap-3 px-4 py-3 border-b border-white/[0.08]">
          <Micro className="text-zinc-400">{title}</Micro>
          {right}
        </header>
      )}
      <div className={cn("p-4 sm:p-5", bodyClass)}>{children}</div>
    </section>
  );
}

export function Metric({ label, value, tone, testId, sub }) {
  const toneCls = { red: "text-red-400", amber: "text-amber-400", green: "text-emerald-400", pink: "text-pink-400", cyan: "text-cyan-300" }[tone] || "text-zinc-100";
  return (
    <div data-testid={testId} className="bg-[#0d131a] border border-white/[0.08] rounded-sm px-4 py-3 fade-up">
      <Micro>{label}</Micro>
      <div className={cn("font-mono text-2xl sm:text-3xl font-semibold tracking-tight tabular-nums mt-1", toneCls)}>{value}</div>
      {sub && <div className="text-[11px] text-zinc-500 mt-0.5">{sub}</div>}
    </div>
  );
}

export function ScoreBar({ score, threshold }) {
  const pct = Math.min(100, (score / Math.max(threshold * 3, 1)) * 100);
  const color = score >= threshold ? "bg-red-500" : score > 0 ? "bg-amber-500" : "bg-emerald-500";
  return (
    <div className="flex items-center gap-2 min-w-[70px]">
      <div className="h-1 flex-1 bg-white/5 rounded-full overflow-hidden">
        <div className={cn("h-full transition-[width] duration-500", color)} style={{ width: `${Math.max(pct, score > 0 ? 6 : 0)}%` }} />
      </div>
      <span className="font-mono text-xs tabular-nums text-zinc-300 w-8 text-right">{score}</span>
    </div>
  );
}

export function PageTitle({ title, sub, right }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-zinc-100">{title}</h1>
        {sub && <p className="text-sm text-zinc-400 mt-1 max-w-3xl leading-relaxed">{sub}</p>}
      </div>
      {right}
    </div>
  );
}

export function Code({ children, className, testId }) {
  return (
    <pre data-testid={testId} className={cn("soc-scroll bg-[#080c10] border border-white/[0.08] rounded-sm p-3 text-xs leading-5 text-emerald-300/90 overflow-auto whitespace-pre-wrap break-all", className)}>
      {children}
    </pre>
  );
}

export function Empty({ children }) {
  return <div className="text-sm text-zinc-500 font-mono py-10 text-center">{children}</div>;
}
