import { useLayoutEffect, useRef } from "react";

/** Something open over the page; `close` may refuse by leaving it open. */
type Layer = { close: () => void };

/**
 * Keeps the webview's history as deep as what is open, so that a phone's
 * back button, which walks that history, closes the top dialog or sheet or
 * returns to the previous page, and leaves the app only from the first page.
 *
 * Nothing touches the history until `start`, which only phones call.
 */
export class BackStack {
  private layers: Layer[] = [];
  private pages = 0;
  private previousPage: () => void = () => {};
  /** Entries above the one the app opened with. */
  private entries = 0;
  /** Going back over entries whose layers the app closed itself. */
  private unwinding = false;
  private queued = false;
  private running = false;

  constructor(
    private readonly history: () => Pick<History, "pushState" | "go" | "state">,
  ) {}

  start(): () => void {
    this.running = true;
    // Entries outlive a reload of the page, what was open does not.
    this.entries = this.depth();
    const onPop = () => this.popped();
    window.addEventListener("popstate", onPop);
    this.sync();
    return () => {
      this.running = false;
      this.unwinding = false;
      window.removeEventListener("popstate", onPop);
    };
  }

  /** Puts a dialog or sheet on top; returns how to take it off. */
  open(close: () => void): () => void {
    const layer = { close };
    this.layers.push(layer);
    this.sync();
    return () => {
      this.layers = this.layers.filter((item) => item !== layer);
      this.sync();
    };
  }

  /** How many pages back the first page is, and how to go back one. */
  setPages(count: number, previous: () => void) {
    this.pages = count;
    this.previousPage = previous;
    this.sync();
  }

  private depth(): number {
    const state: unknown = this.history().state;
    return typeof state === "object" && state !== null && "depth" in state
      ? Number(state.depth)
      : 0;
  }

  private popped() {
    this.entries = this.depth();
    if (this.unwinding) this.unwinding = false;
    else if (this.layers.length > 0) this.layers.at(-1)!.close();
    else if (this.pages > 0) this.previousPage();
    this.sync();
  }

  /**
   * Waits for the current changes to settle: a sheet that closes as a page
   * opens leaves the depth as it was, and a layer that refused to close gets
   * its entry back.
   */
  private sync() {
    if (this.queued) return;
    this.queued = true;
    setTimeout(() => {
      this.queued = false;
      if (!this.running || this.unwinding) return;
      const wanted = this.pages + this.layers.length;
      while (this.entries < wanted)
        this.history().pushState({ depth: ++this.entries }, "");
      if (this.entries > wanted) {
        this.unwinding = true;
        this.history().go(wanted - this.entries);
      }
    });
  }
}

export const backStack = new BackStack(() => window.history);

/** Lets the back button close a dialog or sheet while it is open. */
export function useBackToClose(open: boolean, close: () => void) {
  const latest = useRef(close);
  useLayoutEffect(() => {
    latest.current = close;
  });
  // A layout effect, so that a layer is off the stack before `sync` runs.
  useLayoutEffect(
    () => (open ? backStack.open(() => latest.current()) : undefined),
    [open],
  );
}

/**
 * The pages behind and including the one shown, without the first page. A
 * page is in it once, so that going between two pages does not pile up.
 */
export function visit<Page>(trail: Page[], page: Page, first: Page): Page[] {
  return page === first ? [] : [...trail.filter((item) => item !== page), page];
}
