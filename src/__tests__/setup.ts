import "@testing-library/jest-dom/vitest";
import { afterEach, beforeEach, vi } from "vitest";
import { cleanup } from "@testing-library/react";
import i18n from "../i18n";
import { resetMockState } from "../lib/mockBackend";

beforeEach(() => {
  resetMockState();
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  delete window.__TAURI_INTERNALS__;
  window.localStorage.clear();
  resetMockState();
  await i18n.changeLanguage("en");
});
