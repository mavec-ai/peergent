const UNSAFE_RANGES: [number, number][] = [
  [0x00ad, 0x00ad],
  [0x034f, 0x034f],
  [0x0600, 0x0605],
  [0x061c, 0x061c],
  [0x06dd, 0x06dd],
  [0x070f, 0x070f],
  [0x0890, 0x0891],
  [0x08e2, 0x08e2],
  [0x115f, 0x1160],
  [0x17b4, 0x17b5],
  [0x180b, 0x180f],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x206f],
  [0x2800, 0x2800],
  [0x3164, 0x3164],
  [0xfe00, 0xfe0f],
  [0xfeff, 0xfeff],
  [0xffa0, 0xffa0],
  [0xfff0, 0xfffb],
  [0x110bd, 0x110bd],
  [0x110cd, 0x110cd],
  [0x13430, 0x13455],
  [0x1bca0, 0x1bca3],
  [0x1d173, 0x1d17a],
  [0xe0000, 0xe0fff],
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
