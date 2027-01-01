import { Info } from "lucide-react";
import { FALLBACK, MAX_RULES, moveRule } from "../../routing-plan";
import type { MapIssue, MapRule, RoutingMap } from "../../routing-plan";
import type { RoutingBoard } from "../../use-routing-board";
import { HelpText } from "@/components/app/form-field";
import { APPS_ROW, AppsEditor, useAppsRow } from "../RoutingApps";
import { Issues } from "../RoutingIssues";
import {
  AutomaticEditor,
  FallbackEditor,
  RuleEditor,
  beyondField,
} from "../RoutingNodes";
import { BottomSheet, useLast } from "./BottomSheet";

/** Everything that can be changed about one row of the map. */
export function RowSheet({
  id,
  board,
  saved,
  onOpen,
  onClose,
}: {
  /** The row, or null while the sheet is closed. */
  id: string | null;
  board: RoutingBoard;
  /** The map connections use, if one is saved. */
  saved?: RoutingMap;
  /** Shows another row in its place. */
  onOpen: (id: string) => void;
  onClose: () => void;
}) {
  const shown = useLast(id);
  if (shown === null) return null;
  const rule = board.map.rules.find((item) => item.id === shown);
  const automatic = board.automatic.find((row) => row.id === shown);
  // What the lens says of it: a lookup outside the tunnel, and the like.
  const notes = board.rows.includes(shown)
    ? board.look(shown, board.exitOf(shown)).tags
    : [];
  const fix = (issue: MapIssue) => {
    // The profile's settings are a dialog of their own.
    if (issue.fix?.kind === "editProfile") onClose();
    board.fix(issue);
  };
  return (
    <BottomSheet
      open={id !== null}
      title={board.rowName(shown)}
      onClose={() => {
        board.discardUntouched(shown);
        onClose();
      }}
    >
      {rule && (
        <DestinationEditor
          key={rule.id}
          rule={rule}
          board={board}
          onClose={onClose}
        />
      )}
      {automatic && (
        <AutomaticEditor
          row={automatic}
          full={board.map.rules.length >= MAX_RULES}
          onCopy={() => onOpen(board.copyAutomatic(automatic))}
        />
      )}
      {shown === APPS_ROW && <AppsRowEditor board={board} saved={saved} />}
      {shown === FALLBACK && (
        <FallbackEditor
          exit={board.live(board.map.fallback)}
          options={board.options}
          lookup={board.lookup(FALLBACK)}
          onWire={(exit) => board.wire(FALLBACK, exit)}
        />
      )}
      {notes.map((note) => (
        <HelpText
          key={note}
          className="flex items-center gap-2 px-4 pb-3 text-xs"
        >
          <Info aria-hidden="true" className="size-3.5 shrink-0" />
          {note}
        </HelpText>
      ))}
      <Issues
        issues={board
          .issuesFor(shown)
          .filter((issue) => !rule || beyondField(issue))}
        onFix={fix}
      />
    </BottomSheet>
  );
}

function DestinationEditor({
  rule,
  board,
  onClose,
}: {
  rule: MapRule;
  board: RoutingBoard;
  onClose: () => void;
}) {
  const { map } = board;
  const place = map.rules.indexOf(rule);
  return (
    <RuleEditor
      rule={rule}
      map={map}
      first={place === 0}
      last={place === map.rules.length - 1}
      exit={board.live(rule.exit)}
      options={board.options}
      lookup={board.lookup(rule.id)}
      issues={board.issuesFor(rule.id)}
      onUpdate={(patch) => board.update(rule.id, patch)}
      onMap={board.change}
      onMove={(by) => board.change(moveRule(map, rule.id, by))}
      onRemove={() => {
        board.removeRule(rule.id);
        onClose();
      }}
    />
  );
}

function AppsRowEditor({
  board,
  saved,
}: {
  board: RoutingBoard;
  saved?: RoutingMap;
}) {
  const row = useAppsRow({
    map: board.map,
    saved,
    supported: board.canSetApart,
  });
  return (
    <AppsEditor
      row={row}
      map={board.map}
      supported={board.canSetApart}
      onMap={board.change}
    />
  );
}
