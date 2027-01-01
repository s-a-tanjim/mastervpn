import { createContext, useContext, type ReactNode } from "react";
import { createPortal } from "react-dom";

/** The shell's element above the tab bar; null until it is drawn. */
export const DockContext = createContext<HTMLElement | null>(null);

/** Puts a page's actions above the tab bar, where they do not scroll away. */
export function PhoneDock({ children }: { children: ReactNode }) {
  const dock = useContext(DockContext);
  return (
    dock &&
    createPortal(
      <div className="mx-auto flex w-full max-w-xl items-center gap-2 border-t px-4 py-2">
        {children}
      </div>,
      dock,
    )
  );
}
