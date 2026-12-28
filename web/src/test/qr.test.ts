import { describe, expect, it } from "vitest";
import jsQR from "jsqr";
import { PNG } from "pngjs";
import QRCode from "qrcode";
import {
  QR_CHUNK_CHARS,
  QR_MAX_FRAMES,
  chunkInviteLink,
  crc32Hex,
  parseQrFrame,
  reassembleFrames,
} from "@/lib/qr";

describe("multi-frame QR encoding", () => {
  it("computes deterministic CRC32 and chunks a long invite link", () => {
    expect(crc32Hex("123456789")).toBe("cbf43926");
    const link = `peergent://pair#${"A".repeat(900)}`;
    const chunked = chunkInviteLink(link);
    expect(chunked.total).toBe(3);
    expect(chunked.frames).toHaveLength(3);
    expect(chunked.frames[0].startsWith(`PGRQR1|1|3|${chunked.crc32}|`)).toBe(true);
    expect(chunked.frames[2].startsWith(`PGRQR1|3|3|${chunked.crc32}|`)).toBe(true);
    for (const frame of chunked.frames) {
      const parsed = parseQrFrame(frame);
      expect(parsed.chunk.length).toBeLessThanOrEqual(QR_CHUNK_CHARS);
    }
    expect(reassembleFrames([...chunked.frames].reverse())).toBe(link);
  });

  it("handles 32 KiB invite codes within the frame cap", () => {
    const link = `peergent://pair#${"b".repeat(32 * 1024)}`;
    const chunked = chunkInviteLink(link);
    expect(chunked.total).toBeLessThanOrEqual(QR_MAX_FRAMES);
    expect(chunked.total).toBeGreaterThan(1);
    expect(chunked.frames.every((frame) => frame.length <= QR_CHUNK_CHARS + 40)).toBe(true);
    expect(reassembleFrames(chunked.frames)).toBe(link);
  });

  it("rejects malformed frames, mixed sets, duplicates, missing frames and CRC tampering", () => {
    const chunked = chunkInviteLink(`peergent://pair#${"c".repeat(810)}`);
    expect(() => parseQrFrame("not a frame")).toThrow("Not a PGRQR1 frame");
    expect(() => parseQrFrame("PGRQR1|0|3|deadbeef|x")).toThrow("out of range");
    expect(() => parseQrFrame("PGRQR1|1|3|zzzzzzzz|x")).toThrow("CRC");
    expect(() => reassembleFrames([chunked.frames[0]])).toThrow("Missing frames");
    expect(() => reassembleFrames([chunked.frames[0], chunked.frames[0], chunked.frames[2]])).toThrow(
      "Duplicate or missing",
    );
    const other = chunkInviteLink(`peergent://pair#${"d".repeat(810)}`);
    expect(() => reassembleFrames([chunked.frames[0], other.frames[1], chunked.frames[2]])).toThrow("Mixed frames");
    const tampered = chunked.frames[1].replace(/.$/, "Z");
    expect(() => reassembleFrames([chunked.frames[0], tampered, chunked.frames[2]])).toThrow("CRC mismatch");
    expect(() => chunkInviteLink("")).toThrow("empty");
    expect(() => chunkInviteLink("x".repeat(QR_CHUNK_CHARS * QR_MAX_FRAMES + 1))).toThrow("too long");
  });

  it("round-trips rendered multi-frame QR PNGs through jsQR decoding", async () => {
    const link = `peergent://pair#${"Q".repeat(730)}`;
    const chunked = chunkInviteLink(link);
    expect(chunked.total).toBeGreaterThan(1);
    const decoded: string[] = [];
    for (const frame of chunked.frames) {
      const buffer = await QRCode.toBuffer(frame, {
        type: "png",
        errorCorrectionLevel: "L",
        margin: 4,
        scale: 4,
      });
      const png = PNG.sync.read(buffer);
      const result = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
      expect(result?.data).toBe(frame);
      decoded.push(result!.data);
    }
    expect(reassembleFrames(decoded)).toBe(link);
  });
});
