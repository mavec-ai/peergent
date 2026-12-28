import QRCode from "qrcode";
import { useMemo } from "react";
import { cn } from "@/lib/utils";

export function qrMatrix(value: string): { size: number; data: Uint8Array } {
  const qr = QRCode.create(value, { errorCorrectionLevel: "L" });
  return { size: qr.modules.size, data: qr.modules.data as Uint8Array };
}

export function QrSvg({
  value,
  label = "QR code",
  className,
}: {
  value: string;
  label?: string;
  className?: string;
}) {
  const matrix = useMemo(() => qrMatrix(value), [value]);
  const path = useMemo(() => {
    let d = "";
    for (let row = 0; row < matrix.size; row++) {
      for (let col = 0; col < matrix.size; col++) {
        if (matrix.data[row * matrix.size + col]) {
          d += `M${col} ${row}h1v1h-1z`;
        }
      }
    }
    return d;
  }, [matrix]);
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`-4 -4 ${matrix.size + 8} ${matrix.size + 8}`}
      shapeRendering="crispEdges"
      className={cn("block h-auto w-full bg-white", className)}
    >
      <rect x="-4" y="-4" width={matrix.size + 8} height={matrix.size + 8} fill="#ffffff" />
      <path d={path} fill="#000000" />
    </svg>
  );
}
