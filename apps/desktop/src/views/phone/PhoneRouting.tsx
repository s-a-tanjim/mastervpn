import { useState } from "react";
import { Info } from "lucide-react";
import type { ProfileRecord } from "../../bindings/models";
import { loadAllowLan } from "../../lan-access";
import {
  areaExits,
  areaItems,
  areas,
  namelessItems,
} from "../../routing-areas";
import { MAX_RESOLVERS, MAX_RULES, type RoutingMap } from "../../routing-plan";
import { useRoutingBoard } from "../../use-routing-board";
import {
  outcomeNote,
  useRoutingPage,
  type RoutingProps,
} from "../../use-routing-page";
import { FormError, HelpText } from "@/components/app/form-field";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ItemGroup } from "@/components/ui/item";
import { LensBar, useLens } from "../LensBar";
import { NoProfile, Outcome, RoutingState, UnusedMap } from "../Routing";
import { APPS_ROW } from "../RoutingApps";
import { GroupsSheet, Overlaps } from "../RoutingGroups";
import { AreasGraph } from "./AreasGraph";
import { BottomSheet } from "./BottomSheet";
import { ExitSheet, NewResolverSheet } from "./ExitSheet";
import { marksOf } from "./item-marks";
import { OrderSheet } from "./OrderSheet";
import { PhoneDock } from "./PhoneDock";
import { PickBar } from "./PickBar";
import { RouteLegend } from "./RouteLegend";
import { AddButton, AppDnsSwitch, PageRow } from "./RoutingControls";
import { RowSheet } from "./RowSheet";
import { usePick } from "./use-pick";

/** The one sheet that is open. */
type Opened =
  | { kind: "row" | "exit"; id: string }
  | { kind: "resolver" | "groups" | "order" | "outcome" };

/** The routing map on a phone: an area per exit, with sheets to edit it. */
export function PhoneRouting(props: RoutingProps) {
  return props.selected ? (
    <PhoneMap {...props} selected={props.selected} />
  ) : (
    <NoProfile onImport={props.onImport} />
  );
}

function PhoneMap(props: RoutingProps & { selected: ProfileRecord }) {
  const { profiles, selected, saved, connectedId, session, dns, features } =
    props;
  const [message, setMessage] = useState("");
  const [opened, setOpened] = useState<Opened | null>(null);
  const [lens, setLens] = useLens();
  const [question, setQuestion] = useState("");
  const page = useRoutingPage(props);
  const { map, check, connected, dirty, inUse, base } = page;
  const change = (next: RoutingMap) => {
    setMessage("");
    props.onDraft(next);
  };
  const board = useRoutingBoard({
    profiles,
    selected,
    connected,
    session,
    dns,
    features,
    map,
    check,
    issues: page.issues,
    hostRouting: page.hostRouting,
    others: props.others,
    lens,
    question,
    // There is no "Show all VPNs" here, and an exit without items is not drawn.
    everyProfile: true,
    onChange: change,
    onEditProfile: props.onEditProfile,
  });
  const exits = areaExits(board, {
    profiles,
    features,
    unsupported: page.unsupported ?? undefined,
  });
  const items = areaItems(board, { base, inUse });
  const pick = usePick(board, items, setMessage);
  const close = () => setOpened(null);
  const openId = (kind: "row" | "exit") =>
    opened?.kind === kind ? opened.id : null;

  const { subject } = board;
  const note =
    page.appsAlone || check.valid
      ? outcomeNote(subject, check.uses[subject.id], page.appsAlone)
      : null;
  const nameless = lens === "dns" ? namelessItems(board) : 0;

  return (
    <section
      className="phone-routing flex min-w-0 flex-col gap-4"
      aria-label="Routing map"
    >
      <div className="flex items-start justify-between gap-1.5">
        {/* A long profile name gives way, so that the state stays on a line. */}
        <p className="flex max-w-[calc(100%-5.5rem)] shrink-0 flex-wrap items-center gap-1.5 only:max-w-full">
          <RoutingState page={page} />
        </p>
        {profiles.length > 1 && (
          <Badge variant="outline" className="min-w-0 shrink">
            <span className="truncate">{subject.name}</span>
          </Badge>
        )}
      </div>
      <p className="sr-only" role="status">
        {message}
      </p>
      {page.unused && connected && <UnusedMap name={connected.name} />}
      {check.issues
        .filter((issue) => issue.target === "plan")
        .map((issue) => (
          <FormError key={issue.message}>{issue.message}</FormError>
        ))}
      {note && <HelpText>{note}</HelpText>}

      <LensBar
        lens={lens}
        onLens={setLens}
        question={question}
        onQuestion={setQuestion}
        line={board.line}
      />
      <AreasGraph
        board={board}
        areas={areas(items, exits, pick.offers)}
        pick={pick}
        onOpenItem={(id) => {
          pick.end();
          setOpened({ kind: "row", id });
        }}
        onOpenExit={(id) => setOpened({ kind: "exit", id })}
        onFix={board.fix}
      />
      {nameless > 0 && (
        <p className="flex items-center gap-2 text-xs text-muted-foreground">
          <Info aria-hidden="true" className="size-3.5 shrink-0" />
          {nameless === 1
            ? "1 destination has no names."
            : `${nameless} destinations have no names.`}
        </p>
      )}

      <div className="flex flex-wrap gap-2">
        <AddButton
          disabled={map.rules.length >= MAX_RULES}
          onClick={() => setOpened({ kind: "row", id: board.addRule() })}
        >
          Add destination
        </AddButton>
        {lens === "traffic" && board.canSetApart && !map.apps && (
          <AddButton onClick={() => setOpened({ kind: "row", id: APPS_ROW })}>
            Add app
          </AddButton>
        )}
        {lens === "dns" && board.rewires && (
          <AddButton
            disabled={(map.resolvers?.length ?? 0) >= MAX_RESOLVERS}
            onClick={() => setOpened({ kind: "resolver" })}
          >
            Add resolver
          </AddButton>
        )}
      </div>
      {lens === "dns" && features.includes("blockAppDns") && (
        <AppDnsSwitch
          blocked={dns.blockAppDns}
          onBlocked={(blockAppDns) => props.onDns({ ...dns, blockAppDns })}
        />
      )}
      <RouteLegend lens={lens} />
      {board.compiled && <Overlaps map={map} compiled={board.compiled} />}

      <ItemGroup className="divide-y rounded-lg border">
        <PageRow
          marked={page.groupMarked}
          onClick={() => setOpened({ kind: "groups" })}
        >
          Groups
        </PageRow>
        {map.rules.length > 1 && (
          <PageRow onClick={() => setOpened({ kind: "order" })}>Order</PageRow>
        )}
        <PageRow onClick={() => setOpened({ kind: "outcome" })}>
          When you connect
        </PageRow>
        {saved && (
          <PageRow
            opens={false}
            onClick={() => {
              props.onSave(null);
              setMessage(
                "Saved map removed. Each VPN uses its profile's own routing.",
              );
            }}
          >
            Remove saved map
          </PageRow>
        )}
      </ItemGroup>

      {pick.item && (
        <PickBar
          pick={pick}
          marks={marksOf(pick.item, connected?.name)}
          onEdit={(id) => setOpened({ kind: "row", id })}
        />
      )}
      {dirty && !pick.item && (
        <PhoneDock>
          <Button
            variant="outline"
            className="h-11 flex-1"
            aria-label="Discard changes"
            onClick={() => change(base)}
          >
            Discard
          </Button>
          <Button
            className="h-11 flex-1"
            aria-label="Save routing"
            disabled={!check.valid}
            onClick={() => {
              props.onSave(map);
              setMessage("Routing map saved.");
            }}
          >
            Save
          </Button>
        </PhoneDock>
      )}

      <RowSheet
        id={openId("row")}
        board={board}
        saved={saved}
        onOpen={(id) => setOpened({ kind: "row", id })}
        onClose={close}
      />
      <ExitSheet
        exit={exits.find(({ id }) => id === openId("exit")) ?? null}
        board={board}
        dns={dns}
        onDns={features.includes("dnsServers") ? props.onDns : undefined}
        host={props.host}
        onClose={close}
      />
      <NewResolverSheet
        open={opened?.kind === "resolver"}
        board={board}
        onClose={close}
      />
      <GroupsSheet
        open={opened?.kind === "groups"}
        onOpenChange={(open) => !open && close()}
        map={map}
        issues={check.issues}
        onChange={change}
      />
      <OrderSheet
        open={opened?.kind === "order"}
        board={board}
        onClose={close}
      />
      <BottomSheet
        open={opened?.kind === "outcome"}
        title="When you connect"
        onClose={close}
        className="phone-outcome-sheet"
      >
        <Outcome
          className="rounded-none border-0 bg-transparent py-0 pb-4 shadow-none"
          hideOverlaps
          map={map}
          appsAlone={page.appsAlone}
          profiles={profiles}
          selected={selected}
          blockAppDns={dns.blockAppDns && features.includes("blockAppDns")}
          features={features}
          check={check}
          hostRouting={page.hostRouting}
          others={props.others}
          allowLan={
            (selected.id === connectedId
              ? session?.localNetworksExcluded
              : undefined) ?? loadAllowLan(selected.id)
          }
          connected={connectedId !== undefined}
          onSelect={props.onSelect}
        />
      </BottomSheet>
    </section>
  );
}
