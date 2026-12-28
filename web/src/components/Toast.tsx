import { useEffect, useState } from "react";

interface ToastItem {
  id: number;
  message: string;
}

let nextId = 1;
const listeners = new Set<(items: ToastItem[]) => void>();
let items: ToastItem[] = [];

export function showToast(message: string) {
  const item = { id: nextId++, message };
  items = [...items, item];
  for (const listener of listeners) listener(items);
  window.setTimeout(() => {
    items = items.filter((entry) => entry.id !== item.id);
    for (const listener of listeners) listener(items);
  }, 3200);
}

export function ToastViewport() {
  const [current, setCurrent] = useState<ToastItem[]>(items);
  useEffect(() => {
    listeners.add(setCurrent);
    return () => {
      listeners.delete(setCurrent);
    };
  }, []);
  if (current.length === 0) return null;
  return (
    <div
      className="pointer-events-none fixed bottom-4 left-1/2 z-[60] flex w-max max-w-[90vw] -translate-x-1/2 flex-col gap-2"
      aria-live="polite"
      aria-atomic="true"
    >
      {current.map((item) => (
        <div
          key={item.id}
          className="rounded-[8px] border border-border bg-ink px-3.5 py-2 text-[13px] text-panel shadow-lg"
        >
          {item.message}
        </div>
      ))}
    </div>
  );
}
