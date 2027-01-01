import type { HostNetwork } from "../../bindings/models";
import { hostResolvers } from "../../dns-lens";
import { withServers, type DnsSettings } from "../../dns-settings";
import type { AreaExit } from "../../routing-areas";
import {
  newResolver,
  withResolver,
  withoutResolver,
  type MapIssue,
} from "../../routing-plan";
import type { RoutingBoard } from "../../use-routing-board";
import {
  AddedResolverCard,
  NetworkResolverCard,
  ResolverForm,
  VpnResolverCard,
} from "../DnsLens";
import { DirectFacts, ProfileExitFacts, TunnelFacts } from "../ExitFacts";
import { Issues } from "../RoutingIssues";
import { BottomSheet, useLast } from "./BottomSheet";

/** The DNS choices beside the map. */
type DnsProps = {
  dns: DnsSettings;
  /** Absent when the controller does not take replacement servers. */
  onDns?: (dns: DnsSettings) => void;
  host: HostNetwork | null;
};

type FactsProps = {
  exit: AreaExit;
  board: RoutingBoard;
  onFix: (issue: MapIssue) => void;
};

/** Whether anything is known of an exit beyond its name. */
export const hasFacts = ({ session }: RoutingBoard, { kind }: AreaExit) =>
  kind !== "blocked" && (kind !== "network" || session?.dns?.split === true);

/** What an exit leads to, or who a resolver is. */
export function ExitSheet({
  exit,
  board,
  onClose,
  ...dns
}: DnsProps & {
  /** Null while the sheet is closed. */
  exit: AreaExit | null;
  board: RoutingBoard;
  onClose: () => void;
}) {
  const shown = useLast(exit);
  if (!shown) return null;
  const fix = (issue: MapIssue) => {
    // The profile's settings are a dialog of their own.
    if (issue.fix?.kind === "editProfile") onClose();
    board.fix(issue);
  };
  const facts = { exit: shown, board, onFix: fix };
  return (
    <BottomSheet
      open={exit !== null}
      title={shown.name}
      // Its servers are in the card below; how they are reached is not.
      description={
        shown.kind === "server"
          ? shown.path === "direct"
            ? "Direct"
            : "Tunnel"
          : shown.detail
      }
      onClose={onClose}
      className="phone-exit-sheet"
    >
      {board.lens === "traffic" ? (
        <TrafficFacts {...facts} />
      ) : (
        <ResolverFacts {...facts} {...dns} onClose={onClose} />
      )}
    </BottomSheet>
  );
}

function TrafficFacts({ exit, board, onFix }: FactsProps) {
  const profile = board.shownProfiles.find(({ id }) => id === exit.id);
  return (
    <>
      {exit.kind === "direct" ? (
        <DirectFacts />
      ) : profile ? (
        <ProfileExitFacts
          profile={profile}
          use={board.check.uses[profile.id]}
        />
      ) : (
        <TunnelFacts
          single={board.single}
          followers={board.followers}
          statistics={board.session?.statistics}
        />
      )}
      <Issues issues={exit.issues} onFix={onFix} />
    </>
  );
}

function ResolverFacts({
  exit,
  board,
  dns,
  onDns,
  host,
  onFix,
  onClose,
}: FactsProps & DnsProps & { onClose: () => void }) {
  const { session, map, connected } = board;
  if (exit.kind === "network")
    return (
      <NetworkResolverCard
        servers={hostResolvers(host).network}
        live={session?.dns}
      />
    );
  if (exit.kind === "server") {
    const resolver = map.resolvers?.find(({ id }) => id === exit.id);
    return (
      resolver && (
        <AddedResolverCard
          resolver={resolver}
          live={session?.dns?.added?.find(({ id }) => id === exit.id)}
          issues={exit.issues}
          onFix={onFix}
          onSave={
            board.rewires
              ? (next) => board.change(withResolver(map, next))
              : undefined
          }
          onRemove={() => {
            board.change(withoutResolver(map, exit.id));
            onClose();
          }}
        />
      )
    );
  }
  const vpn = board.vpns.find(({ id }) => id === exit.id);
  const profile = vpn?.profile;
  const current = profile !== undefined && profile.id === connected?.id;
  return (
    vpn && (
      <VpnResolverCard
        id={vpn.id}
        name={vpn.name}
        kind={vpn.detail}
        profile={profile}
        live={current ? session?.dns : undefined}
        reconnecting={current && !!session?.reconnecting}
        servers={(onDns && profile && dns.servers[profile.id]) || []}
        onServers={
          onDns && profile
            ? (servers) => onDns(withServers(dns, profile.id, servers))
            : undefined
        }
        issues={exit.issues}
        onFix={onFix}
      />
    )
  );
}

/** Adds DNS servers of the user's own. */
export function NewResolverSheet({
  open,
  board,
  onClose,
}: {
  open: boolean;
  board: RoutingBoard;
  onClose: () => void;
}) {
  const { map } = board;
  return (
    <BottomSheet open={open} title="Add resolver" onClose={onClose}>
      <ResolverForm
        resolver={newResolver(`Resolver ${(map.resolvers?.length ?? 0) + 1}`)}
        onSave={(next) => {
          board.change(withResolver(map, next));
          onClose();
        }}
        onCancel={onClose}
      />
    </BottomSheet>
  );
}
