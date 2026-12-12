import { ShieldCheck } from "lucide-react";

export default function AuthLayout({ children }) {
  return (
    <div className="min-h-screen grid lg:grid-cols-2 bg-[#06090e]">
      <div className="hidden lg:flex flex-col justify-between p-12 border-r border-white/10 soc-grid-bg">
        <div className="flex items-center gap-2 text-zinc-100 font-semibold"><ShieldCheck className="w-5 h-5 text-emerald-400" /> WAF Lab</div>
        <div className="max-w-md">
          <div className="text-[11px] font-mono uppercase tracking-[0.16em] text-emerald-400 mb-4">reverse proxy · anomaly scoring · honeypots</div>
          <h1 className="text-4xl sm:text-5xl font-semibold tracking-tight text-zinc-100 leading-[1.05]">Watch every attack hit the wire.</h1>
          <p className="text-zinc-400 mt-5 leading-relaxed">A detachable, modular web application firewall for learning. Attach a site, attack it, and read exactly which module caught what.</p>
        </div>
        <pre className="font-mono text-xs text-zinc-500 leading-5">{`client ──▶ [ WAF Lab ]──▶ origin (hidden)
             │ sqli xss lfi cmdi
             │ rate  bot  ip/geo
             └──▶ honeypot decoys`}</pre>
      </div>
      <div className="flex items-center justify-center p-6" data-testid="auth-panel">{children}</div>
    </div>
  );
}
