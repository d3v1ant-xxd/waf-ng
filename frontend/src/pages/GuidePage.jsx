import { Copy } from "lucide-react";
import { toast } from "sonner";
import { wafUrl } from "@/lib/api";
import { PageTitle, Panel, Code, Micro } from "@/components/soc";

const DIAGRAM = `                 DNS: xyz.com ──▶ WAF public IP
   ┌──────────┐      ┌───────────────────────────────┐      ┌──────────────────┐
   │ visitors │ ───▶ │   WAF  (reverse proxy, public)│ ───▶ │ ORIGIN (hidden)  │
   │ attackers│ HTTPS│  normalize → modules → score  │ token│ no public DNS    │
   └──────────┘      │  log → block / jail / tarpit  │ /mTLS│ firewall: WAF IPs│
                     └──────┬───────────────┬────────┘      └──────────────────┘
                            │               │
                    decoy paths        JSON events
                  (web honeypots)   ──▶ Wazuh / SIEM`;

const Section = ({ n, title, children }) => (
  <Panel title={`${n} · ${title}`}><div className="text-sm text-zinc-400 leading-relaxed flex flex-col gap-3">{children}</div></Panel>
);

export default function GuidePage() {
  const base = wafUrl("acme", "/");
  const cmds = `# sqlmap against the demo shop search box
sqlmap -u "${base}search?q=drill" --batch --level 2

# nikto web scan (watch the bot + honeypot modules light up)
nikto -h ${base}

# directory brute force: walks straight into the honeypots
gobuster dir -u ${base} -w /usr/share/wordlists/dirb/common.txt

# manual traversal (keep ../ intact)
curl --path-as-is "${base}files?name=../../../../etc/passwd"`;
  return (
    <div className="max-w-5xl flex flex-col gap-6">
      <PageTitle title="Setup guide" sub="How this lab maps to a real WAF deployment, and what changed from the original plan." />
      <Panel title="architecture"><Code className="text-cyan-200/90 whitespace-pre overflow-x-auto break-normal">{DIAGRAM}</Code></Panel>
      <Section n="01" title="the WAF isn't hidden, the origin is">
        <p>A WAF is a <span className="text-zinc-200">reverse proxy at the public address</span>: <span className="font-mono text-zinc-200">xyz.com</span> resolves to the WAF (Cloudflare, AWS WAF, ModSecurity/Coraza on Nginx all work this way). What stays hidden is the <span className="text-zinc-200">origin</span>.</p>
        <p>Lock the origin three ways: give it no public DNS name, firewall it so only the WAF's IPs can connect, and require a shared secret header (this lab's <span className="font-mono text-amber-300">X-WAF-Origin-Token</span>) or mutual TLS. Otherwise attackers find the origin IP through old DNS records, certificate transparency logs or email headers, and walk around the WAF.</p>
        <p>Try it: Sites → "try bypassing the WAF" hits the demo shop's origin directly and gets a 403.</p>
      </Section>
      <Section n="02" title="modular, two ways">
        <p><span className="text-zinc-200">Detachable:</span> the WAF only knows an upstream address per site. Switching sites means changing that address, with no change to the site's code.</p>
        <p><span className="text-zinc-200">Pluggable modules:</span> each detector is an independent stage that adds to an anomaly score (OWASP Core Rule Set model). Inputs are normalized first (URL and double-URL decoding, HTML entities, SQL comments, case), so encoded payloads can't sneak past.</p>
      </Section>
      <Section n="03" title="detect first, then enforce">
        <p>Real rollouts begin in Detect mode to tune false positives. Raise paranoia levels, watch what fires on normal browsing, adjust weights and thresholds, then switch to Enforce on the Enforcement page: requests get a 403, honeypot visitors and rate-limit offenders are jailed and tarpitted, and leaking responses are withheld. Keep noisy modules observe-only with their enforce switch.</p>
      </Section>
      <Section n="04" title="honeypots, done safely">
        <p>Port honeypots (Cowrie for SSH/Telnet, Dionaea, T-Pot) go on a <span className="text-zinc-200">separate, isolated machine</span>, never on your production server: an open fake port on prod is still an open port. Here only web traffic exists, so the lab uses web decoys that legitimate users never touch.</p>
      </Section>
      <Section n="05" title="what a WAF does not cover">
        <p>Network-level DDoS (needs upstream scrubbing / CDN), insecure application code, patching, authentication and access control. A WAF is one layer of defence in depth, a virtual patch rather than a fix.</p>
      </Section>
      <Panel title="06 · attack it with real tools" right={<button data-testid="guide-copy-commands" onClick={() => { navigator.clipboard.writeText(cmds); toast.success("Commands copied"); }} className="text-zinc-500 hover:text-emerald-300 transition-colors"><Copy className="w-3.5 h-3.5" /></button>}>
        <Code className="text-zinc-300 whitespace-pre overflow-x-auto break-normal">{cmds}</Code>
        <Micro className="mt-3">only attach and attack sites you own or are authorised to test</Micro>
      </Panel>
    </div>
  );
}
