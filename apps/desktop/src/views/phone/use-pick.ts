import { useEffect, useRef, useState, type RefObject } from "react";
import { useBackToClose } from "../../back-stack";
import type { AreaItem } from "../../routing-areas";
import { FALLBACK } from "../../routing-plan";
import type { RoutingBoard } from "../../use-routing-board";

/** Moving an item to another area: a tap picks it, the next says where to. */
export type ItemPick = {
  item: AreaItem | null;
  /** Whether it can be moved to this exit, null being "Not wired". */
  offers: (exit: string | null) => boolean;
  /** Picks an item, or puts the picked one back. */
  toggle: (id: string) => void;
  end: () => void;
  moveTo: (exit: string | null) => void;
  /** Has its names looked up where its traffic goes, if they are not. */
  followTraffic?: () => void;
};

/** Where an item went, as its name's sentence goes on. */
function movedTo(board: RoutingBoard, exit: string | null): string {
  if (board.lens === "dns")
    return `is looked up by ${board.shortLabel(exit ?? "")}`;
  if (exit === null) return "is not wired";
  return board.pathOf(exit) === "direct"
    ? "goes Direct"
    : `goes through ${board.labelOf(exit)}`;
}

export function usePick(
  board: RoutingBoard,
  items: AreaItem[],
  onMoved: (message: string) => void,
): ItemPick {
  const [picked, setPicked] = useState<string | null>(null);
  const item = items.find(({ id, rewirable }) => id === picked && rewirable);
  const end = () => setPicked(null);
  useBackToClose(item !== undefined, end);

  const plug = (exit: string | null, outcome: string) => {
    if (!item) return;
    board.plug(item.id, exit);
    onMoved(`${item.name} ${outcome}`);
    end();
  };
  return {
    item: item ?? null,
    offers: (exit) => {
      if (!item || item.wire?.exit === (exit ?? undefined)) return false;
      if (exit !== null) return board.targets(item.id).includes(exit);
      return board.lens === "traffic" && item.id !== FALLBACK;
    },
    toggle: (id) => setPicked(id === picked ? null : id),
    end,
    moveTo: (exit) => plug(exit, movedTo(board, exit)),
    followTraffic:
      board.lens === "dns" && item && !item.wire?.follows
        ? () => plug(null, "follows its traffic")
        : undefined,
  };
}

/**
 * Keeps the picked item and the nearest area it can go to in view, and leaves
 * the focus on the item once it is moved or put back.
 */
export function useShownPick(
  graph: RefObject<HTMLElement | null>,
  picked: string | null,
) {
  const last = useRef(picked);
  useEffect(() => {
    const id = picked ?? last.current;
    last.current = picked;
    const chip = [
      ...(graph.current?.querySelectorAll<HTMLElement>("[data-item]") ?? []),
    ].find((element) => element.dataset.item === id);
    if (!chip) return;
    chip.scrollIntoView({ block: "nearest" });
    if (picked === null) {
      chip.focus({ preventScroll: true });
      return;
    }
    const distance = (element: Element) =>
      Math.abs(
        element.getBoundingClientRect().top - chip.getBoundingClientRect().top,
      );
    [...graph.current!.querySelectorAll('[data-offer="offered"] > button')]
      .sort((a, b) => distance(a) - distance(b))[0]
      ?.scrollIntoView({ block: "nearest" });
  }, [graph, picked]);
}
