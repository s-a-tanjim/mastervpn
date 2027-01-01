import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useState,
  type RefObject,
} from "react";
import type { Point } from "../wires";

/** Where wires can start and end: each `data-port` of a board, by its name. */
export type Geometry = {
  width: number;
  height: number;
  ports: Record<string, Point>;
};

export const round = (value: number) => Math.round(value * 2) / 2;

/** The measured ports inside `board`; null before the first layout. */
export function usePorts(board: RefObject<HTMLElement | null>) {
  const [geometry, setGeometry] = useState<Geometry | null>(null);
  const measure = useCallback(() => {
    const element = board.current;
    if (!element) return;
    const origin = element.getBoundingClientRect();
    const ports: Record<string, Point> = {};
    element.querySelectorAll<HTMLElement>("[data-port]").forEach((port) => {
      if (port.offsetParent === null) return;
      const box = port.getBoundingClientRect();
      ports[port.dataset.port!] = {
        x: round(box.left + box.width / 2 - origin.left),
        y: round(box.top + box.height / 2 - origin.top),
      };
    });
    const next = {
      width: round(origin.width),
      height: round(origin.height),
      ports,
    };
    setGeometry((current) =>
      current && JSON.stringify(current) === JSON.stringify(next)
        ? current
        : next,
    );
  }, [board]);
  // Port positions follow the DOM layout, so wires are re-measured after each render.
  useLayoutEffect(measure);
  useEffect(() => {
    const element = board.current;
    if (!element || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    void document.fonts?.ready.then(measure);
    return () => observer.disconnect();
  }, [board, measure]);
  return geometry;
}
