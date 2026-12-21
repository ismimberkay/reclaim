import { describe, expect, it } from "vitest";
import en from "../i18n/en.json";
import tr from "../i18n/tr.json";
import { detectSystemLocale } from "../i18n";

function collectLeafEntries(
  obj: Record<string, unknown>,
  prefix = "",
): Array<[string, unknown]> {
  const result: Array<[string, unknown]> = [];
  for (const [key, value] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value !== null && typeof value === "object" && !Array.isArray(value)) {
      result.push(...collectLeafEntries(value as Record<string, unknown>, path));
    } else {
      result.push([path, value]);
    }
  }
  return result;
}

describe("i18n TR/EN parity", () => {
  it("has 100% identical nested key sets between en.json and tr.json", () => {
    const enKeys = collectLeafEntries(en).map(([k]) => k).sort();
    const trKeys = collectLeafEntries(tr).map(([k]) => k).sort();
    expect(trKeys).toEqual(enKeys);
  });

  it("has non-empty string values for every key in both locales", () => {
    for (const [key, value] of collectLeafEntries(en)) {
      expect(typeof value, `en.${key} must be string`).toBe("string");
      expect((value as string).trim().length, `en.${key} must be non-empty`).toBeGreaterThan(0);
      expect((value as string).includes("..."), `en.${key} should use typographic ellipsis`).toBe(false);
    }
    for (const [key, value] of collectLeafEntries(tr)) {
      expect(typeof value, `tr.${key} must be string`).toBe("string");
      expect((value as string).trim().length, `tr.${key} must be non-empty`).toBeGreaterThan(0);
      expect((value as string).includes("..."), `tr.${key} should use typographic ellipsis`).toBe(false);
    }
  });

  it("contains zero raw CLI flags or internal schema keys in user-facing copy", () => {
    const forbidden = ["--skip-admin", "key_check_tag"];
    for (const [localeName, dict] of [
      ["en", en],
      ["tr", tr],
    ] as const) {
      for (const [key, value] of collectLeafEntries(dict)) {
        for (const token of forbidden) {
          expect(
            (value as string).includes(token),
            `${localeName}.${key} must not contain raw internal token "${token}"`,
          ).toBe(false);
        }
      }
    }
  });

  it("auto-detects Turkish and English system locales from navigator.language", () => {
    const originalLanguage = navigator.language;
    try {
      Object.defineProperty(navigator, "language", {
        value: "tr-TR",
        configurable: true,
      });
      expect(detectSystemLocale()).toBe("tr");

      Object.defineProperty(navigator, "language", {
        value: "en-US",
        configurable: true,
      });
      expect(detectSystemLocale()).toBe("en");
    } finally {
      Object.defineProperty(navigator, "language", {
        value: originalLanguage,
        configurable: true,
      });
    }
  });
});
