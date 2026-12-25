import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { BackStack, visit } from "./back-stack";

/** A webview's history, whose back button and `go` tell of it with an event. */
class FakeHistory {
  private entries: unknown[] = [null];
  private index = 0;
  readonly events = new EventTarget();
  get state() {
    return this.entries[this.index];
  }
  get depth() {
    return this.index;
  }
  pushState(state: unknown) {
    this.entries = [...this.entries.slice(0, ++this.index), state];
  }
  go(delta = 0) {
    this.index += delta;
    setTimeout(() => this.events.dispatchEvent(new Event("popstate")));
  }
}

let history: FakeHistory;
let stack: BackStack;
const back = () => {
  history.go(-1);
  vi.runAllTimers();
};

beforeEach(() => {
  vi.useFakeTimers();
  history = new FakeHistory();
  vi.stubGlobal("window", history.events);
  stack = new BackStack(() => history);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("back stack", () => {
  it("leaves the history alone until started", () => {
    stack.setPages(1, () => {});
    stack.open(() => {});
    vi.runAllTimers();
    expect(history.depth).toBe(0);
    stack.start();
    vi.runAllTimers();
    expect(history.depth).toBe(2);
  });

  it("closes the top layer first, then goes back a page", () => {
    const seen: string[] = [];
    stack.start();
    stack.setPages(1, () => {
      seen.push("page");
      stack.setPages(0, () => {});
    });
    for (const name of ["sheet", "dialog"]) {
      const remove = stack.open(() => {
        seen.push(name);
        remove();
      });
    }
    vi.runAllTimers();
    expect(history.depth).toBe(3);
    back();
    back();
    back();
    expect(seen).toEqual(["dialog", "sheet", "page"]);
    expect(history.depth).toBe(0);
  });

  it("drops the entry of a layer the app closed, closing nothing else", () => {
    const close = vi.fn();
    stack.start();
    stack.open(close);
    const remove = stack.open(close);
    vi.runAllTimers();
    remove();
    vi.runAllTimers();
    expect(history.depth).toBe(1);
    expect(close).not.toHaveBeenCalled();
  });

  it("keeps a layer that refuses to close", () => {
    const refuse = vi.fn();
    stack.start();
    stack.open(refuse);
    vi.runAllTimers();
    back();
    back();
    expect(refuse).toHaveBeenCalledTimes(2);
    expect(history.depth).toBe(1);
  });

  it("drops the entries a reload left behind", () => {
    history.pushState({ depth: 1 });
    history.pushState({ depth: 2 });
    stack.start();
    vi.runAllTimers();
    expect(history.depth).toBe(0);
  });
});

describe("visited pages", () => {
  it("hold each page once and end at the first", () => {
    let trail: string[] = [];
    for (const page of ["routing", "settings", "routing"])
      trail = visit(trail, page, "overview");
    expect(trail).toEqual(["settings", "routing"]);
    expect(visit(trail, "overview", "overview")).toEqual([]);
  });
});
