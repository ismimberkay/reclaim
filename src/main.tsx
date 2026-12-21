import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./i18n";
import "./index.css";
import { App } from "./App";

function readStoredOption<T extends string>(key: string, fallback: T, allowed: readonly T[]): T {
  try {
    const val = window.localStorage.getItem(key) as T | null;
    if (val && allowed.includes(val)) {
      return val;
    }
  } catch {
    return fallback;
  }
  return fallback;
}

const docRoot = document.documentElement;
docRoot.dataset.theme = readStoredOption("reclaim.theme", "dark", ["dark", "light"]);
docRoot.dataset.surface = readStoredOption("reclaim.surface", "neutral", ["warm", "neutral"]);
docRoot.dataset.accent = readStoredOption("reclaim.accent", "terracotta", [
  "terracotta",
  "indigo",
  "steel",
  "teal",
]);

const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
