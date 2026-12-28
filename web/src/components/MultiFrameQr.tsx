import { ChevronLeft, ChevronRight, Pause, Play } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { QrSvg } from "@/components/QrSvg";
import { Button } from "@/components/ui/button";
import { chunkInviteLink } from "@/lib/qr";

export const QR_FRAME_INTERVAL_MS = 600;

function prefersReducedMotion(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function MultiFrameQr({ value, className }: { value: string; className?: string }) {
  const chunking = useMemo(() => chunkInviteLink(value), [value]);
  const [index, setIndex] = useState(0);
  const [playing, setPlaying] = useState(() => !prefersReducedMotion());

  useEffect(() => {
    setIndex(0);
  }, [value]);

  useEffect(() => {
    if (!playing || chunking.total <= 1) return;
    const timer = window.setInterval(() => {
      setIndex((current) => (current + 1) % chunking.total);
    }, QR_FRAME_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [playing, chunking.total]);

  const frame = chunking.frames[index] ?? chunking.frames[0];
  return (
    <div className={className}>
      <div className="mx-auto w-full max-w-[300px] overflow-hidden rounded-[12px] border border-border bg-white p-2">
        <QrSvg
          value={frame}
          label={`Multi-frame invite QR, frame ${index + 1} of ${chunking.total}`}
        />
      </div>
      <div className="mt-2 flex items-center justify-between gap-2">
        <div className="flex items-center gap-1">
          <Button
            variant="secondary"
            size="icon"
            aria-label="Previous QR frame"
            disabled={chunking.total <= 1}
            onClick={() => setIndex((current) => (current - 1 + chunking.total) % chunking.total)}
          >
            <ChevronLeft className="h-3.5 w-3.5" />
          </Button>
          <Button
            variant="secondary"
            size="icon"
            aria-label={playing ? "Pause QR frames" : "Play QR frames"}
            disabled={chunking.total <= 1}
            onClick={() => setPlaying((value) => !value)}
          >
            {playing ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
          </Button>
          <Button
            variant="secondary"
            size="icon"
            aria-label="Next QR frame"
            disabled={chunking.total <= 1}
            onClick={() => setIndex((current) => (current + 1) % chunking.total)}
          >
            <ChevronRight className="h-3.5 w-3.5" />
          </Button>
        </div>
        <div className="text-right font-mono text-[11px] text-muted" aria-live="polite">
          <div>
            Frame {index + 1} / {chunking.total}
          </div>
          <div className="text-[10px]">CRC {chunking.crc32}</div>
        </div>
      </div>
      {chunking.total > 1 ? (
        <p className="mt-1.5 text-center text-[11px] leading-4 text-muted">
          {playing ? "Frames advance automatically." : "Frames are paused."} A compatible scanner needs every frame;
          the copied link below always works.
        </p>
      ) : null}
    </div>
  );
}
