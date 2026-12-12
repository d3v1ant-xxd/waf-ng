import { createContext, useContext } from "react";

export const SiteCtx = createContext({ sites: [], site: "", setSite: () => {}, reloadSites: () => {} });
export const useSites = () => useContext(SiteCtx);
