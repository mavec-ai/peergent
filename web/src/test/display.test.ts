import { describe, expect, it } from "vitest";
import { displaySafeLine, displaySafeText } from "@/lib/display";

function hasNoLoneSurrogates(value: string): boolean {
  for (const ch of Array.from(value)) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xd800 && cp <= 0xdfff) return false;
  }
  return true;
}

describe("displaySafeText", () => {
  it("preserves newlines/tabs and normalizes CRLF/CR", () => {
    expect(displaySafeText("a\r\nb\rc\td\ne")).toBe("a\nb\nc\td\ne");
  });

  it("escapes controls, bidi, zero-width, format and line separators", () => {
    expect(displaySafeText("x\u0000y\u001b[31m")).toBe("x\\u{0}y\\u{1B}[31m");
    expect(displaySafeText("a\u202Eb\u2066c\u200Bd")).toBe("a\\u{202E}b\\u{2066}c\\u{200B}d");
    expect(displaySafeText("l\u2028p\u2029m\uFEFF\u00AD\uFE0F")).toBe(
      "l\\u{2028}p\\u{2029}m\\u{FEFF}\\u{AD}\\u{FE0F}",
    );
  });

  it("escapes Default_Ignorable and filler chars shared with the Rust predicate", () => {
    expect(displaySafeText("a\u3164b\uFFF0c\u2800d\u{E0080}e\u{13440}f")).toBe(
      "a\\u{3164}b\\u{FFF0}c\\u{2800}d\\u{E0080}e\\u{13440}f",
    );
  });

  it("leaves markup characters for React escaping, never interpreting HTML", () => {
    expect(displaySafeText('<img src=x onerror="alert(1)">')).toBe('<img src=x onerror="alert(1)">');
  });

  it("displaySafeLine collapses whitespace and caps length", () => {
    const line = displaySafeLine("  Bob\n\u202E  Smith  ", 20);
    expect(line).toBe("Bob \\u{202E} Smith");
    expect(displaySafeLine("abcdefghij", 5)).toBe("abcd…");
  });

  it("displaySafeLine caps by Unicode scalar values without splitting surrogate pairs", () => {
    const emoji = "😀".repeat(90);
    const capped = displaySafeLine(emoji, 80);
    const scalars = Array.from(capped);
    expect(scalars).toHaveLength(80);
    expect(scalars.slice(0, 79).join("")).toBe("😀".repeat(79));
    expect(scalars[79]).toBe("…");
    expect(hasNoLoneSurrogates(capped)).toBe(true);
    expect(displaySafeLine(emoji, 80)).not.toContain("\uFFFD");
  });
});
