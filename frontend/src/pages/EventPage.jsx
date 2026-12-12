import { useParams, Link } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import EventInspector from "@/components/EventInspector";
import { Panel } from "@/components/soc";

export default function EventPage() {
  const { id } = useParams();
  return (
    <div className="max-w-4xl w-full flex flex-col gap-4">
      <Link to="/" data-testid="event-back-link" className="inline-flex items-center gap-1.5 text-xs font-mono text-zinc-400 hover:text-emerald-300 transition-colors"><ArrowLeft className="w-3.5 h-3.5" />Back to feed</Link>
      <Panel title="Request detail"><EventInspector id={id} /></Panel>
    </div>
  );
}
