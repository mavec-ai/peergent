export const QR_FRAME_PREFIX = "PGRQR1";
export const QR_CHUNK_CHARS = 400;
export const QR_MAX_FRAMES = 100;

let crcTable: Uint32Array | null = null;

function getCrcTable(): Uint32Array {
  if (crcTable) return crcTable;
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  crcTable = table;
  return table;
}

export function crc32Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const table = getCrcTable();
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc = table[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, "0");
}

export interface QrChunking {
  frames: string[];
  total: number;
  crc32: string;
}

/** Split a full invite link into deterministic multi-frame QR payloads. */
export function chunkInviteLink(link: string): QrChunking {
  if (link.length === 0) throw new Error("Invite link is empty");
  const total = Math.ceil(link.length / QR_CHUNK_CHARS);
  if (total > QR_MAX_FRAMES) {
    throw new Error("Invite link is too long for multi-frame QR");
  }
  const crc = crc32Hex(link);
  const frames: string[] = [];
  for (let index = 0; index < total; index++) {
    const chunk = link.slice(index * QR_CHUNK_CHARS, (index + 1) * QR_CHUNK_CHARS);
    frames.push(`${QR_FRAME_PREFIX}|${index + 1}|${total}|${crc}|${chunk}`);
  }
  return { frames, total, crc32: crc };
}

export interface ParsedQrFrame {
  index: number;
  total: number;
  crc32: string;
  chunk: string;
}

export function parseQrFrame(frame: string): ParsedQrFrame {
  const parts = frame.split("|");
  if (parts.length !== 5 || parts[0] !== QR_FRAME_PREFIX) {
    throw new Error("Not a PGRQR1 frame");
  }
  const index = Number(parts[1]);
  const total = Number(parts[2]);
  const crc = parts[3];
  const chunk = parts[4];
  if (!Number.isInteger(index) || !Number.isInteger(total) || total < 1 || total > QR_MAX_FRAMES) {
    throw new Error("Invalid frame index");
  }
  if (index < 1 || index > total) throw new Error("Frame index out of range");
  if (!/^[0-9a-f]{8}$/.test(crc)) throw new Error("Invalid frame CRC");
  if (chunk.length === 0 || chunk.length > QR_CHUNK_CHARS) throw new Error("Invalid frame chunk");
  return { index, total, crc32: crc, chunk };
}

/** Reassemble frames (order-independent) and verify total count + CRC. */
export function reassembleFrames(frames: string[]): string {
  if (frames.length === 0) throw new Error("No frames");
  const parsed = frames.map(parseQrFrame);
  const total = parsed[0].total;
  const crc = parsed[0].crc32;
  if (!parsed.every((frame) => frame.total === total && frame.crc32 === crc)) {
    throw new Error("Mixed frames");
  }
  if (parsed.length !== total) throw new Error("Missing frames");
  parsed.sort((left, right) => left.index - right.index);
  for (let i = 0; i < parsed.length; i++) {
    if (parsed[i].index !== i + 1) throw new Error("Duplicate or missing frame");
  }
  const link = parsed.map((frame) => frame.chunk).join("");
  if (crc32Hex(link) !== crc) throw new Error("CRC mismatch");
  return link;
}
