import { useEffect, useState, useCallback } from "react";
import { toast } from "sonner";
import { useApi, errMsg } from "@/lib/api";
import { useSites } from "@/lib/siteContext";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";

export function useProfile(profile) {
  const api = useApi();
  const [settings, setSettings] = useState(null);
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    setSettings(null);
    api.get(`/settings/${profile}`).then((r) => setSettings(r.data.settings)).catch((e) => toast.error(errMsg(e)));
  }, [api, profile]);
  const save = useCallback(async (s) => {
    setSaving(true);
    try {
      const r = await api.put(`/settings/${profile}`, s);
      setSettings(r.data.settings);
      toast.success(`Saved profile: ${profile}`);
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setSaving(false);
    }
  }, [api, profile]);
  return { settings, setSettings, save, saving };
}

export function ProfilePicker({ profile, setProfile }) {
  const api = useApi();
  const { sites, reloadSites } = useSites();
  const site = sites.find((s) => s.slug === profile);
  const useCustom = async () => {
    try {
      await api.patch(`/sites/${profile}`, { use_default_profile: false });
      await reloadSites();
      toast.success("This site now has its own custom profile (copied from default)");
      setProfile("default");
      setTimeout(() => setProfile(profile), 0);
    } catch (e) { toast.error(errMsg(e)); }
  };
  return (
    <div className="flex flex-wrap items-center gap-3">
      <span className="text-[11px] font-mono uppercase tracking-[0.14em] text-zinc-500">profile</span>
      <Select value={profile} onValueChange={setProfile}>
        <SelectTrigger data-testid="profile-select" className="h-8 w-[240px] text-xs font-mono bg-[#0d131a] border-white/10 rounded-sm"><SelectValue /></SelectTrigger>
        <SelectContent className="bg-[#0d131a] border-white/10">
          <SelectItem value="default">Default profile (shared)</SelectItem>
          {sites.map((s) => <SelectItem key={s.slug} value={s.slug}>{s.name}{s.use_default_profile ? " · uses default" : " · custom"}</SelectItem>)}
        </SelectContent>
      </Select>
      {site && site.use_default_profile && (
        <span className="text-xs text-amber-400/90 flex items-center gap-2">
          This site follows the default profile, so changes here won't apply.
          <button data-testid="profile-make-custom" onClick={useCustom} className="underline underline-offset-2 hover:text-amber-300 transition-colors">Give it its own settings</button>
        </span>
      )}
    </div>
  );
}
