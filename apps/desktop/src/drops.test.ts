import { describe, expect, it } from "vitest";
import { refuseDrops } from "./drops";

function drag(type: string, taken = false) {
  const event = Object.assign(new Event(type, { cancelable: true }), {
    dataTransfer: { dropEffect: "copy" },
  });
  if (taken) event.preventDefault();
  return event;
}

describe("drops on the window", () => {
  it("are refused, and left to a drop zone that takes them", () => {
    const target = new EventTarget();
    refuseDrops(target);
    const over = drag("dragover");
    target.dispatchEvent(over);
    expect(over.defaultPrevented).toBe(true);
    expect(over.dataTransfer.dropEffect).toBe("none");
    const taken = drag("dragover", true);
    target.dispatchEvent(taken);
    expect(taken.dataTransfer.dropEffect).toBe("copy");
    const drop = drag("drop");
    target.dispatchEvent(drop);
    expect(drop.defaultPrevented).toBe(true);
  });
});
