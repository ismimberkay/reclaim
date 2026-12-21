import i18n from "i18next";
import { initReactI18next } from "react-i18next";
import en from "./en.json";
import tr from "./tr.json";

export const resources = {
  en: { translation: en },
  tr: { translation: tr },
} as const;

export function detectSystemLocale(): "en" | "tr" {
  return typeof navigator !== "undefined" &&
    typeof navigator.language === "string" &&
    navigator.language.toLowerCase().startsWith("tr")
    ? "tr"
    : "en";
}

function readInitialLocale(): "en" | "tr" {
  try {
    const stored = window.localStorage.getItem("reclaim.locale");
    if (stored === "tr" || stored === "en") {
      return stored;
    }
  } catch {
    return detectSystemLocale();
  }
  return detectSystemLocale();
}

if (!i18n.isInitialized) {
  void i18n.use(initReactI18next).init({
    resources,
    lng: readInitialLocale(),
    fallbackLng: "en",
    showSupportNotice: false,
    interpolation: {
      escapeValue: false,
    },
  });
}

export default i18n;
