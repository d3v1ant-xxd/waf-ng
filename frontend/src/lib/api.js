import axios from "axios";
import { useEffect, useRef, useState, useCallback } from "react";

export const BACKEND_URL = process.env.REACT_APP_BACKEND_URL || "";
export const API = `${BACKEND_URL}/api`;
export const wafUrl = (slug, path = "/") => `${API}/s/${slug}${path.startsWith("/") ? path : "/" + path}`;

// Session lives in an httpOnly cookie; the custom header is the CSRF check for state-changing calls.
export const api = axios.create({ baseURL: API, withCredentials: true, headers: { "X-Requested-With": "waf-lab" } });
api.interceptors.response.use((r) => r, (e) => {
  if (e?.response?.status === 401 && !String(e.config?.url).startsWith("/auth/")) window.dispatchEvent(new Event("waf-unauthorized"));
  return Promise.reject(e);
});

export function useApi() {
  return api;
}

export function errMsg(e) {
  const d = e?.response?.data?.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d)) return d.map((x) => x.msg).join("; ");
  return e?.message || "Something went wrong";
}

export function useLoad(fn, deps = [], intervalMs = 0) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const reload = useCallback(async () => {
    try {
      setData(await fnRef.current());
      setError(null);
    } catch (e) {
      setError(errMsg(e));
    }
  }, []);
  useEffect(() => {
    reload();
    if (!intervalMs) return undefined;
    const t = setInterval(reload, intervalMs);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, intervalMs]);
  return { data, error, reload, setData };
}

export async function downloadFile(api, url, filename) {
  const r = await api.get(url, { responseType: "blob" });
  const href = URL.createObjectURL(r.data);
  const a = document.createElement("a");
  a.href = href;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(href);
}

export const fmtTime = (iso) => {
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour12: false }) + "." + String(d.getMilliseconds()).padStart(3, "0");
};
export const fmtDate = (iso) => new Date(iso).toLocaleString([], { hour12: false });
