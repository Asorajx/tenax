import { useEffect, useRef } from "react";
import type { Outline } from "../app/qrImage";
import type { FindingStatus } from "./Finding";

/* =========================
   QR Preview
   ========================= */

/* The most pixels kept for the preview, on its longest side. */
const MAX_SIDE = 1200;

export interface PreviewCode {
  places: Outline[];
  status: FindingStatus;
  /* The code gives away a password or a secret, so it is painted over. */
  secret: boolean;
}

interface QrPreviewProps {
  image: Blob;
  codes: PreviewCode[];
  selected: number;
  onSelect: (index: number) => void;
}

/* The picture with each code that was read outlined and numbered. It is drawn on a canvas, which */
/* holds it in memory only, and a secret code is painted out of the pixels, not just hidden. */
export default function QrPreview({ image, codes, selected, onSelect }: QrPreviewProps) {
  const canvas = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    let dropped = false;
    const target = canvas.current;
    void createImageBitmap(image).then((bitmap) => {
      const context = target?.getContext("2d");
      if (dropped || !target || !context) return bitmap.close();
      const scale = Math.min(1, MAX_SIDE / Math.max(bitmap.width, bitmap.height));
      target.width = Math.max(1, Math.round(bitmap.width * scale));
      target.height = Math.max(1, Math.round(bitmap.height * scale));
      context.drawImage(bitmap, 0, 0, target.width, target.height);
      bitmap.close();

      context.fillStyle = "#444";
      context.strokeStyle = "#444";
      for (const code of codes.filter((code) => code.secret)) {
        for (const place of code.places) {
          context.beginPath();
          place.forEach(([x, y]) => context.lineTo(x * target.width, y * target.height));
          context.closePath();
          /* A wide edge covers the corners that fall just outside the outline. */
          context.lineWidth = Math.hypot((place[1][0] - place[0][0]) * target.width, (place[1][1] - place[0][1]) * target.height) * 0.12;
          context.stroke();
          context.fill();
        }
      }
    });
    return () => {
      dropped = true;
      target?.getContext("2d")?.clearRect(0, 0, target.width, target.height);
    };
  }, [image, codes]);

  return (
    <div className="qr-preview">
      <div className="qr-frame">
        <canvas ref={canvas} role="img" aria-label="The image you checked" />
        <svg viewBox="0 0 1 1" preserveAspectRatio="none" aria-hidden="true">
          {codes.map((code, index) =>
            code.places.map((place, at) => (
              <polygon
                key={`${index}-${at}`}
                points={place.map((point) => point.join(",")).join(" ")}
                data-status={code.status}
                data-selected={index === selected || undefined}
                onClick={() => onSelect(index)}
              />
            )),
          )}
        </svg>
        {codes.map((code, index) =>
          code.places.map((place, at) => (
            <button
              key={`${index}-${at}`}
              type="button"
              className="qr-number"
              style={{
                left: `${Math.min(...place.map(([x]) => x)) * 100}%`,
                top: `${Math.min(...place.map(([, y]) => y)) * 100}%`,
              }}
              data-status={code.status}
              aria-pressed={index === selected}
              aria-label={`Show the result for QR code ${index + 1}`}
              onClick={() => onSelect(index)}
            >
              {index + 1}
            </button>
          )),
        )}
      </div>
    </div>
  );
}
