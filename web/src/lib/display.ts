const UNSAFE_RANGES: [number, number][] = [
  [0x00ad, 0x00ad],
  [0x034f, 0x034f],
  [0x061c, 0x061c],
  [0x180e, 0x180e],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x206f],
  [0xfe00, 0xfe0f],
  [0xfeff, 0xfeff],
  [0xe0000, 0xe007f],
  [0xe0100, 0xe01ef],
];

function inRanges(cp: number): boolean {
  return UNSAFE_RANGES.some(([start, end]) => cp >= start && cp <= end);
}

function isUnsafeCodePoint(cp: number, char: string): boolean {
  if (cp === 0x0a || cp === 0x09) return false;
  if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) return true;
  if (cp === 0x2028 || cp === 0x2029) return true;
  if (inRanges(cp)) return true;
  return /\p{Cf}/u.test(char);
}

/**
 * Escape controls, bidi/zero-width/format characters and line/paragraph
 * separators for display. Newlines and tabs are preserved; React supplies HTML
 * escaping for markup characters. Copy actions must use the raw value.
 */
export function displaySafeText(value: string): string {
  const normalized = value.replace(/\r\n?/g, "\n");
  let out = "";
  for (const char of normalized) {
    const cp = char.codePointAt(0) ?? 0;
    if (isUnsafeCodePoint(cp, char)) {
      out += `\\u{${cp.toString(16).toUpperCase()}}`;
    } else {
      out += char;
    }
  }
  return out;
}

/** Single-line sanitized label for prompt headers and compact UI labels. */
export function displaySafeLine(value: string, maxChars?: number): string {
  const safe = displaySafeText(value).replace(/\s+/g, " ").trim();
  if (!maxChars) return safe;
  const scalars = Array.from(safe);
  if (scalars.length > maxChars) {
    return `${scalars.slice(0, Math.max(0, maxChars - 1)).join("")}…`;
  }
  return safe;
}
