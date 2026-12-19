import { createContext, useContext } from "react";

// Whether findings show their control tags (SOC 2, OWASP, ATLAS chips).
// Hidden by default in the app, a setting remembered like the theme.
// Exports, evidence bundles and SIEM output always carry the controls; the
// HTML export shows them (it has no provider, so the default applies).

const STORAGE_KEY = "helmlock.showControlTags";

export function initialShowControlTags(): boolean {
  try {
    return window.localStorage.getItem(STORAGE_KEY) === "1";
  } catch {
    // storage unavailable (privacy mode)
    return false;
  }
}

export function saveShowControlTags(show: boolean) {
  try {
    window.localStorage.setItem(STORAGE_KEY, show ? "1" : "0");
  } catch {
    // ignore
  }
}

export interface ControlTagsSetting {
  show: boolean;
  /** `null` where the setting can't be changed (the HTML export). */
  setShow: ((show: boolean) => void) | null;
}

export const ControlTagsContext = createContext<ControlTagsSetting>({ show: true, setShow: null });

export function useControlTags(): ControlTagsSetting {
  return useContext(ControlTagsContext);
}
