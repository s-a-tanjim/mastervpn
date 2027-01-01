import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ProfileRecord, Protocol } from "./bindings/models";
import { ALL_FEATURES } from "./connection";
import { DEFAULT_DNS } from "./dns-settings";
import { PhoneContext } from "./platform";
import {
  areaExits,
  areaItems,
  areas,
  namelessItems,
  refusalFor,
  summaryLines,
  type Area,
} from "./routing-areas";
import {
  BLOCKED,
  DIRECT,
  FALLBACK,
  NETWORK_DNS,
  TUNNEL,
  checkMap,
  type MapRule,
  type RoutingMap,
} from "./routing-plan";
import { useRoutingBoard, type RoutingBoard } from "./use-routing-board";
import type { Lens } from "./views/LensBar";
import { APPS_ROW } from "./views/RoutingApps";

const profile = (
  id: string,
  name: string,
  protocol: Protocol = "WireGuard",
): ProfileRecord => ({
  id,
  name,
  revision: 1,
  storage: "session",
  summary: {
    protocol,
    routing: "full",
    peerCount: 1,
    endpoints: ["192.0.2.2:51820"],
    addresses: ["10.8.0.2/32", "fd00::2/128"],
    routes: ["0.0.0.0/0", "::/0"],
    dnsServers: ["10.8.0.1"],
    legacyCrypto: false,
    warnings: [],
  },
});
const office = profile("office", "Office");
const lab = profile("lab", "Home lab");
const rule = (
  id: string,
  networks: string,
  exit: string | null,
  more: Partial<MapRule> = {},
): MapRule => ({ id, name: id, networks, exit, ...more });
const MAPS = [{ id: "org.example.maps", name: "Maps" }];

const EXAMPLE: RoutingMap = {
  fallback: TUNNEL,
  apps: MAPS,
  rules: [
    rule("printer", "192.0.2.0/25", DIRECT),
    rule("intranet", "198.51.100.0/24", TUNNEL),
    rule("lab-net", "203.0.113.0/26", "lab"),
    rule("idle", "203.0.113.128/26", null),
  ],
};

/** The board that a phone's routing page has of `map`. */
function boardOf(
  map: RoutingMap,
  {
    lens = "traffic",
    connected,
    question = "",
    profiles = [office, lab],
  }: {
    lens?: Lens;
    connected?: ProfileRecord;
    question?: string;
    profiles?: ProfileRecord[];
  } = {},
): RoutingBoard {
  const check = checkMap(map, profiles, {}, true);
  let board!: RoutingBoard;
  function Probe() {
    board = useRoutingBoard({
      profiles,
      selected: profiles[0],
      connected,
      session: connected && { reconnecting: false, phase: "connected" },
      dns: { ...DEFAULT_DNS, blockAppDns: false },
      features: ALL_FEATURES,
      map,
      check,
      issues: check.issues,
      hostRouting: null,
      others: [],
      lens,
      question,
      everyProfile: true,
      onChange: () => {},
    });
    return null;
  }
  renderToStaticMarkup(
    <PhoneContext value={true}>
      <Probe />
    </PhoneContext>,
  );
  return board;
}

const draw = (
  board: RoutingBoard,
  {
    base = board.map,
    inUse = false,
    offers,
    profiles = [office, lab],
  }: {
    base?: RoutingMap;
    inUse?: boolean;
    offers?: (exit: string | null) => boolean;
    profiles?: ProfileRecord[];
  } = {},
) =>
  areas(
    areaItems(board, { base, inUse }),
    areaExits(board, { profiles, features: ALL_FEATURES }),
    offers,
  );
const contents = (drawn: Area[]) =>
  drawn.map(({ exit, items }) => [exit?.id ?? null, items.map(({ id }) => id)]);
const itemOf = (drawn: Area[], id: string) =>
  drawn.flatMap(({ items }) => items).find((item) => item.id === id)!;

describe("areas", () => {
  it("groups items by exit, everything else first and the unwired last", () => {
    expect(contents(draw(boardOf(EXAMPLE)))).toEqual([
      [TUNNEL, [FALLBACK, "intranet"]],
      ["lab", ["lab-net"]],
      [DIRECT, [APPS_ROW, "printer"]],
      [null, ["idle"]],
    ]);
    const direct = draw(
      boardOf({ ...EXAMPLE, apps: undefined, fallback: DIRECT }),
    );
    expect(contents(direct)[0]).toEqual([DIRECT, [FALLBACK, "printer"]]);
  });

  it("names one app, and counts several", () => {
    const nameIn = (apps: RoutingMap["apps"]) =>
      itemOf(draw(boardOf({ ...EXAMPLE, apps })), APPS_ROW).name;
    expect(nameIn(MAPS)).toBe("Maps");
    expect(nameIn([...MAPS, { id: "org.example.mail", name: "Mail" }])).toBe(
      "2 apps",
    );
  });

  it("lights the area and the item that a question ends at", () => {
    const drawn = draw(boardOf(EXAMPLE, { question: "198.51.100.5" }));
    expect(
      drawn.filter(({ exit }) => exit?.lit).map(({ exit }) => exit?.id),
    ).toEqual([TUNNEL]);
    expect(itemOf(drawn, "intranet")).toMatchObject({
      look: { lit: true },
      wire: { lit: true },
    });
  });

  it("keeps an exit without items only for its problem, its session or to be edited", () => {
    const unwired: RoutingMap = { fallback: DIRECT, rules: [] };
    const drawn = draw(boardOf(unwired));
    expect(contents(drawn)).toEqual([
      [DIRECT, [FALLBACK]],
      [TUNNEL, []],
    ]);
    expect(drawn[1].exit?.issues[0].message).toContain("Nothing is wired");

    const added: RoutingMap = {
      fallback: TUNNEL,
      rules: [],
      resolvers: [
        { id: "own", name: "Filter", servers: ["192.0.2.53"], exit: "direct" },
      ],
    };
    const resolvers = draw(boardOf(added, { lens: "dns" }));
    expect(contents(resolvers)).toEqual([
      [TUNNEL, [FALLBACK]],
      ["own", []],
    ]);
    expect(resolvers[1].exit?.detail).toBe("192.0.2.53");

    const looked: RoutingMap = {
      fallback: TUNNEL,
      fallbackResolver: NETWORK_DNS,
      rules: [],
    };
    const dns = { lens: "dns" as const, profiles: [office] };
    expect(
      contents(draw(boardOf(looked, { ...dns, connected: office }))),
    ).toEqual([
      [NETWORK_DNS, [FALLBACK]],
      [TUNNEL, []],
    ]);
    expect(contents(draw(boardOf(looked, dns)))).toEqual([
      [NETWORK_DNS, [FALLBACK]],
    ]);
  });

  it("adds where an item can be moved to while one is moved", () => {
    const map: RoutingMap = { fallback: TUNNEL, rules: [] };
    const board = boardOf(map);
    expect(contents(draw(board))).toEqual([[TUNNEL, [FALLBACK]]]);
    expect(contents(draw(board, { offers: () => true }))).toEqual([
      [TUNNEL, [FALLBACK]],
      ["office", []],
      ["lab", []],
      [DIRECT, []],
      [null, []],
    ]);
  });

  it("shows who answers names in the DNS lens", () => {
    const board = boardOf(
      {
        fallback: TUNNEL,
        rules: [
          rule("printer", "192.0.2.0/25", DIRECT),
          rule("wiki", "wiki.example.com", TUNNEL, { resolver: NETWORK_DNS }),
          rule("ads", "ads.example.com", TUNNEL, { resolver: BLOCKED }),
          rule("mail", "mail.example.com", TUNNEL),
        ],
      },
      { lens: "dns" },
    );
    const drawn = draw(board);
    expect(contents(drawn)).toEqual([
      [TUNNEL, [FALLBACK, "mail"]],
      [NETWORK_DNS, ["wiki"]],
      [BLOCKED, ["ads"]],
    ]);
    expect(namelessItems(board)).toBe(1);
    expect(itemOf(drawn, "mail").wire?.follows).toBe(true);
    expect(itemOf(drawn, "wiki").wire?.follows).toBe(false);
  });

  it("says at a profile's exit what Connect refuses", () => {
    const ikev2 = profile("branch", "Branch", "IKEv2");
    const refusals = (map: RoutingMap, profiles: ProfileRecord[]) =>
      draw(boardOf(map, { profiles }), { profiles }).flatMap(({ exit }) =>
        exit && exit.refusals.length > 0 ? [[exit.id, exit.refusals]] : [],
      );
    const apps: RoutingMap = { fallback: TUNNEL, rules: [], apps: MAPS };
    const reason = "App rules unsupported";
    expect(refusals(apps, [ikev2])).toEqual([[TUNNEL, [reason]]]);
    // Several profiles may take Tunnel, so the one refused is named.
    expect(refusals(apps, [office, ikev2])).toEqual([
      [TUNNEL, [`Branch: ${reason}`]],
    ]);
    expect(refusals({ ...apps, fallback: "branch" }, [office, ikev2])).toEqual([
      ["branch", [reason]],
    ]);
    expect(refusals(apps, [office, lab])).toEqual([]);
  });
});

describe("an item's marks", () => {
  it("compares with the saved map", () => {
    const base: RoutingMap = { ...EXAMPLE, rules: EXAMPLE.rules.slice(0, 3) };
    const map: RoutingMap = {
      ...EXAMPLE,
      rules: EXAMPLE.rules.map((item) =>
        item.id === "printer" ? { ...item, exit: TUNNEL } : item,
      ),
    };
    const drawn = draw(boardOf(map), { base });
    expect(itemOf(drawn, "printer")).toMatchObject({
      draft: true,
      was: "Direct",
    });
    expect(itemOf(drawn, "idle")).toMatchObject({ draft: true });
    expect(itemOf(drawn, "idle").was).toBeUndefined();
    expect(itemOf(drawn, "intranet").draft).toBe(false);
    expect(itemOf(drawn, APPS_ROW).draft).toBe(false);
  });

  it("says what a session with wires of its own leaves out", () => {
    const board = boardOf(EXAMPLE, { connected: lab });
    expect(itemOf(draw(board), "lab-net").session).toBeNull();
    const drawn = draw(board, { inUse: true });
    expect(itemOf(drawn, "lab-net").session).toBe("used");
    expect(itemOf(drawn, "printer").session).toBe("used");
    expect(itemOf(drawn, "intranet").session).toBe("unused");
    expect(itemOf(drawn, FALLBACK).session).toEqual({ instead: "direct" });
    // The apps keep their exit for every profile.
    expect(itemOf(drawn, APPS_ROW).session).toBe("used");
    expect(
      drawn.filter(({ exit }) => exit?.phase).map(({ exit }) => exit?.id),
    ).toEqual(["lab"]);
    // Tunnel is taken by nobody, and the unwired have no session to be in.
    expect(
      drawn.filter(({ idle }) => idle).map(({ exit }) => exit?.id),
    ).toEqual([TUNNEL]);
  });

  it("lets only destinations and everything else be wired", () => {
    const drawn = draw(boardOf(EXAMPLE));
    expect(itemOf(drawn, FALLBACK).rewirable).toBe(true);
    expect(itemOf(drawn, "idle").rewirable).toBe(true);
    expect(itemOf(drawn, APPS_ROW).rewirable).toBe(false);
  });
});

describe("the map in short", () => {
  // A map with a row that is not wired cannot be saved.
  const SAVED = { ...EXAMPLE, rules: EXAMPLE.rules.slice(0, 3) };
  const lines = (map: RoutingMap, of: ProfileRecord) =>
    summaryLines(map, of, checkMap(map, [office, lab], {}, true).uses[of.id]);

  it("has a line for each exit that a profile's connection uses", () => {
    expect(lines(SAVED, office)).toEqual([
      {
        exit: TUNNEL,
        name: "Tunnel",
        path: "vpn",
        everythingElse: true,
        apps: [],
        rules: ["intranet"],
      },
      {
        exit: DIRECT,
        name: "Direct",
        path: "direct",
        everythingElse: false,
        apps: MAPS,
        rules: ["printer"],
      },
    ]);
    expect(
      lines(SAVED, lab).map(({ name, everythingElse, rules }) => [
        name,
        everythingElse,
        rules,
      ]),
    ).toEqual([
      ["Direct", true, ["printer"]],
      ["Home lab", false, ["lab-net"]],
    ]);
  });

  it("shows apps alone in the VPN, and nothing for a profile's own routing", () => {
    const alone: RoutingMap = { fallback: DIRECT, rules: [], apps: MAPS };
    expect(
      lines(alone, office).map(({ exit, apps }) => [exit, apps.length]),
    ).toEqual([
      [DIRECT, 0],
      [TUNNEL, 1],
    ]);
    const others: RoutingMap = {
      fallback: DIRECT,
      rules: [rule("lab-net", "203.0.113.0/26", "lab")],
    };
    expect(lines(others, office)).toEqual([]);
  });

  it("says before Connect what a profile refuses", () => {
    const ikev2 = profile("branch", "Branch", "IKEv2");
    const named: RoutingMap = {
      fallback: DIRECT,
      rules: [rule("wiki", "wiki.example.com", TUNNEL)],
    };
    expect(refusalFor(SAVED, ikev2, ALL_FEATURES, true)).toBe("appRules");
    expect(refusalFor(named, ikev2, ALL_FEATURES, true)).toBe("nameRules");
    expect(refusalFor(named, office, ALL_FEATURES, true)).toBeNull();
  });
});
