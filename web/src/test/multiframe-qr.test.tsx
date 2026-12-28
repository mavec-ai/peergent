import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MultiFrameQr } from "@/components/MultiFrameQr";
import { QR_FRAME_INTERVAL_MS } from "@/components/MultiFrameQr";

const LONG_LINK = `peergent://pair#${"Z".repeat(900)}`;

afterEach(() => {
  vi.useRealTimers();
});

describe("MultiFrameQr", () => {
  it("renders frames, advances on the 600ms interval, and supports pause/step", () => {
    vi.useFakeTimers();
    render(<MultiFrameQr value={LONG_LINK} />);
    expect(screen.getByText(/Frame 1 \/ 3/)).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /frame 1 of 3/i })).toBeInTheDocument();
    act(() => {
      vi.advanceTimersByTime(QR_FRAME_INTERVAL_MS);
    });
    expect(screen.getByText(/Frame 2 \/ 3/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Pause QR frames" }));
    act(() => {
      vi.advanceTimersByTime(QR_FRAME_INTERVAL_MS * 3);
    });
    expect(screen.getByText(/Frame 2 \/ 3/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Next QR frame" }));
    expect(screen.getByText(/Frame 3 \/ 3/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Previous QR frame" }));
    expect(screen.getByText(/Frame 2 \/ 3/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Play QR frames" }));
    act(() => {
      vi.advanceTimersByTime(QR_FRAME_INTERVAL_MS);
    });
    expect(screen.getByText(/Frame 3 \/ 3/)).toBeInTheDocument();
  });

  it("does not autoplay under prefers-reduced-motion", () => {
    vi.useFakeTimers();
    const original = window.matchMedia;
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      value: (query: string) => ({
        matches: query === "(prefers-reduced-motion: reduce)",
        media: query,
        onchange: null,
        addEventListener: () => {},
        removeEventListener: () => {},
        addListener: () => {},
        removeListener: () => {},
        dispatchEvent: () => false,
      }),
    });
    try {
      render(<MultiFrameQr value={LONG_LINK} />);
      expect(screen.getByText(/Frames are paused/)).toBeInTheDocument();
      act(() => {
        vi.advanceTimersByTime(QR_FRAME_INTERVAL_MS * 4);
      });
      expect(screen.getByText(/Frame 1 \/ 3/)).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Next QR frame" }));
      expect(screen.getByText(/Frame 2 \/ 3/)).toBeInTheDocument();
    } finally {
      Object.defineProperty(window, "matchMedia", { writable: true, value: original });
    }
  });

  it("renders a single-frame QR without movement controls enabled", () => {
    render(<MultiFrameQr value="peergent://pair#short" />);
    expect(screen.getByText(/Frame 1 \/ 1/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Next QR frame" })).toBeDisabled();
    expect(screen.getByRole("img", { name: /frame 1 of 1/i })).toBeInTheDocument();
  });
});
