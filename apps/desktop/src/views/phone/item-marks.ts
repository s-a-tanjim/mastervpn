import type { AreaItem } from "../../routing-areas";
import type { Lens } from "../LensBar";

export type Mark = {
  kind: "problem" | "note" | "unused" | "unsaved" | "follows";
  text: string;
};

/** Everything to say of an item beside where it goes, the worst first. */
export function marksOf(
  { issues, look, session, draft, was, wire }: AreaItem,
  connected?: string,
): Mark[] {
  const marks: Mark[] = issues.map(({ blocking, message }) => ({
    kind: blocking ? "problem" : "note",
    text: message,
  }));
  marks.sort(
    (a, b) => Number(b.kind === "problem") - Number(a.kind === "problem"),
  );
  marks.push(...look.tags.map((text): Mark => ({ kind: "note", text })));
  if (session === "unused")
    marks.push({ kind: "unused", text: `Not used by ${connected}` });
  else if (session !== null && session !== "used")
    marks.push({ kind: "unused", text: `Direct with ${connected}` });
  if (draft)
    marks.push({
      kind: "unsaved",
      text: was ? `Unsaved, was ${was}` : "Unsaved",
    });
  if (wire?.follows) marks.push({ kind: "follows", text: "Follows traffic" });
  return marks;
}

/** Where an item goes, in words that follow its name. */
export function wayOf({ wire, look }: AreaItem, lens: Lens): string {
  if (!wire) return look.dimmed ? "has no names" : "is not wired";
  if (lens === "dns")
    return wire.path === "blocked"
      ? "is blocked"
      : `is looked up by ${look.via}`;
  return wire.path === "direct" ? "goes Direct" : `goes through ${look.via}`;
}
