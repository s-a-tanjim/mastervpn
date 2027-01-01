import { useEffect, useRef, useState, type ReactNode } from "react";
import { AppWindow, X } from "lucide-react";
import { backend, errorMessage } from "../bridge";
import { usePhone } from "../platform";
import type { AppMode, InstalledApp } from "../bindings/models";
import {
  MAX_APPS,
  UNSUPPORTED,
  appMode,
  withApps,
  type ExitId,
  type MapApp,
  type RoutingMap,
} from "../routing-plan";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { FormError, FormField } from "@/components/app/form-field";
import { firstTwo, type RowLook } from "./RoutingNodes";

export const APPS_ROW = "apps";
/** How often running apps are looked at while the page shows. */
const LOOK_MS = 5000;

const REFUSED: Record<NonNullable<InstalledApp["refusal"]>, string> = {
  terminal: "Runs in a terminal",
  notStartable: "Cannot be opened here",
};
const PACKAGED: Record<InstalledApp["kind"], string | null> = {
  native: null,
  flatpak: "Flatpak",
  snap: "Snap",
};

/** Icons do not change while the app runs. */
const icons = new Map<string, Promise<string | null>>();
function iconOf(id: string): Promise<string | null> {
  let icon = icons.get(id);
  if (!icon) {
    icon = backend.appIcon(id).catch(() => null);
    icons.set(id, icon);
  }
  return icon;
}

/** The icons of these apps as far as they are read; null without one. */
export function useAppIcons(ids: string[]): Array<string | null> {
  const [found, setFound] = useState<Record<string, string | null>>({});
  const wanted = JSON.stringify(ids);
  useEffect(() => {
    let left = false;
    for (const id of JSON.parse(wanted) as string[])
      void iconOf(id).then((icon) => {
        if (!left) setFound((current) => ({ ...current, [id]: icon }));
      });
    return () => {
      left = true;
    };
  }, [wanted]);
  return ids.map((id) => found[id] ?? null);
}

/** Read once its row is in view: a list can have hundreds of apps. */
function AppIcon({ id }: { id: string }) {
  const placeholder = useRef<SVGSVGElement>(null);
  const [seen, setSeen] = useState(false);
  const [icon] = useAppIcons(seen ? [id] : []);
  useEffect(() => {
    if (!placeholder.current) return;
    const observer = new IntersectionObserver((entries) => {
      if (!entries.some((entry) => entry.isIntersecting)) return;
      observer.disconnect();
      setSeen(true);
    });
    observer.observe(placeholder.current);
    return () => observer.disconnect();
  }, []);
  return icon ? (
    <img src={icon} alt="" />
  ) : (
    <AppWindow ref={placeholder} aria-hidden="true" />
  );
}

/** Null until they are read. */
function useInstalledApps(): InstalledApp[] | null {
  const [apps, setApps] = useState<InstalledApp[] | null>(null);
  useEffect(() => {
    let left = false;
    backend
      .apps()
      .then((found) => {
        if (!left) setApps(found);
      })
      .catch(() => {
        if (!left) setApps([]);
      });
    return () => {
      left = true;
    };
  }, []);
  return apps;
}

/** The apps of `ids` that already run like any other. */
function useAppsOutside(ids: string[], mode: AppMode): string[] {
  const [outside, setOutside] = useState<string[]>([]);
  const wanted = JSON.stringify(ids);
  useEffect(() => {
    const ids = JSON.parse(wanted) as string[];
    if (ids.length === 0) {
      setOutside([]);
      return;
    }
    let left = false;
    const look = () =>
      void backend
        .appsOutside(ids, mode)
        .catch(() => [])
        .then((found) => {
          if (!left) setOutside(found);
        });
    look();
    const timer = setInterval(look, LOOK_MS);
    return () => {
      left = true;
      clearInterval(timer);
    };
  }, [wanted, mode]);
  return outside;
}

const Tag = ({ children, danger }: { children: string; danger?: boolean }) => (
  <span className="routing-tag" data-tone={danger ? "danger" : undefined}>
    {children}
  </span>
);

/** A name with its tags after it, or below it where the row is narrow. */
const AppText = ({ name, children }: { name: string; children: ReactNode }) => (
  <span className="routing-app-text">
    <span className="routing-app-name" title={name}>
      {name}
    </span>
    {children}
  </span>
);

/** The chosen apps, what is known of them here, and what is typed to add one. */
export function useAppsRow({
  map,
  saved,
  supported,
}: {
  map: RoutingMap;
  /** The map connections use, and so the way an app is opened. */
  saved?: RoutingMap;
  supported: boolean;
}) {
  // A phone's system knows its apps: they need no start from here.
  const starts = !usePhone();
  const installed = useInstalledApps();
  const [question, setQuestion] = useState("");
  const [error, setError] = useState("");
  const [opening, setOpening] = useState<string | null>(null);
  const apps = map.apps ?? [];
  const known = new Map(installed?.map((app) => [app.id, app]));
  const mode = appMode(saved ?? map);
  const ready = new Set(
    starts && supported && saved && appMode(map) === mode
      ? saved.apps?.map(({ id }) => id)
      : [],
  );
  const outside = useAppsOutside([...ready], mode);

  const start = async (app: MapApp) => {
    setError("");
    setOpening(app.id);
    try {
      await backend.openApp(app.id, mode);
    } catch (problem) {
      setError(`${app.name}: ${errorMessage(problem)}`);
    } finally {
      setOpening(null);
    }
  };
  return {
    apps,
    error,
    installed,
    known,
    opening,
    outside,
    question,
    ready,
    setQuestion,
    start,
    starts,
  };
}

/** Everything that can be changed about the apps with a way of their own. */
export function AppsEditor({
  row,
  map,
  supported,
  onMap,
}: {
  row: ReturnType<typeof useAppsRow>;
  map: RoutingMap;
  /** Else it only lists the apps, so that they can be removed. */
  supported: boolean;
  onMap: (map: RoutingMap) => void;
}) {
  const {
    apps,
    error,
    installed,
    known,
    opening,
    outside,
    question,
    ready,
    setQuestion,
    start,
    starts,
  } = row;
  const text = question.trim().toLowerCase();
  const found = (installed ?? []).filter(
    (app) =>
      !apps.some(({ id }) => id === app.id) &&
      app.name.toLowerCase().includes(text),
  );
  const add = ({ id, name }: MapApp) => {
    setQuestion("");
    onMap(withApps(map, [...apps, { id, name }]));
  };
  return (
    <div className="routing-editor grid gap-3 border-t px-4 pt-3 pb-4">
      {apps.length > 0 && (
        <div className="grid" role="group" aria-label="Chosen apps">
          {apps.map((app) => {
            const entry = known.get(app.id);
            const name = entry?.name ?? app.name;
            const packaged = entry && PACKAGED[entry.kind];
            const missing = supported && installed !== null && !entry;
            const refusal = supported ? entry?.refusal : null;
            const restart = outside.includes(app.id);
            return (
              <div key={app.id} className="routing-app">
                <AppIcon id={app.id} />
                <AppText name={name}>
                  {packaged && <Tag>{packaged}</Tag>}
                  {missing && <Tag danger>Not installed</Tag>}
                  {refusal && <Tag danger>{REFUSED[refusal]}</Tag>}
                  {restart && <Tag danger>Restart needed</Tag>}
                </AppText>
                {starts && supported && !refusal && (
                  <Button
                    variant="outline"
                    size="xs"
                    aria-label={`Open ${name}`}
                    title={ready.has(app.id) ? undefined : "Save the map first"}
                    disabled={!entry || !ready.has(app.id) || opening !== null}
                    onClick={() => void start({ ...app, name })}
                  >
                    Open
                  </Button>
                )}
                <Button
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`Remove ${name}`}
                  onClick={() =>
                    onMap(
                      withApps(
                        map,
                        apps.filter(({ id }) => id !== app.id),
                      ),
                    )
                  }
                >
                  <X />
                </Button>
              </div>
            );
          })}
        </div>
      )}
      {error && <FormError>{error}</FormError>}
      {supported && apps.length < MAX_APPS && (
        <FormField label="Add app">
          {(id) => (
            <Input
              id={id}
              type="search"
              autoComplete="off"
              placeholder="Name"
              value={question}
              onChange={(event) => setQuestion(event.target.value)}
              onKeyDown={(event) => {
                if (event.key !== "Enter") return;
                event.preventDefault();
                const first = found.find((app) => app.refusal === null);
                if (text && first) add(first);
              }}
            />
          )}
        </FormField>
      )}
      {/* Under a chosen list the whole catalog would only be in the way. */}
      {supported &&
        apps.length < MAX_APPS &&
        (text || apps.length === 0) &&
        found.length > 0 && (
          <div
            className="max-h-48 overflow-y-auto rounded-md border p-1"
            role="group"
            aria-label="Installed apps"
          >
            {found.map((app) => (
              <button
                key={app.id}
                type="button"
                className="routing-app w-full rounded-sm px-2 outline-none enabled:cursor-pointer enabled:hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:text-muted-foreground"
                disabled={app.refusal !== null}
                onClick={() => add(app)}
              >
                <AppIcon id={app.id} />
                <AppText name={app.name}>
                  {PACKAGED[app.kind] && <Tag>{PACKAGED[app.kind]!}</Tag>}
                  {app.refusal && <Tag>{REFUSED[app.refusal]}</Tag>}
                </AppText>
              </button>
            ))}
          </div>
        )}
      {text && installed && found.length === 0 && (
        <p className="text-xs text-muted-foreground">No such app.</p>
      )}
    </div>
  );
}

/** The apps that leave the other way than everything else. */
export function AppsNode({
  map,
  saved,
  exit,
  look,
  supported,
  detached,
  open,
  onToggle,
  onMap,
}: {
  map: RoutingMap;
  /** The map connections use, and so the way an app is opened. */
  saved?: RoutingMap;
  exit: ExitId;
  look: RowLook;
  /** Else the row only lists the apps, so that they can be removed. */
  supported: boolean;
  /** A session runs whose apps the controller cannot tell apart just now. */
  detached: boolean;
  open: boolean;
  onToggle: () => void;
  onMap: (map: RoutingMap) => void;
}) {
  const row = useAppsRow({ map, saved, supported });
  const { starts, known, outside, apps } = row;
  const native = apps.some(({ id }) => known.get(id)?.kind === "native");
  const names = apps.map(({ id, name }) => known.get(id)?.name ?? name);
  const tags = [
    ...(starts && supported && native ? ["Open from Pyxis"] : []),
    ...(starts && supported && open ? ["DNS follows the map"] : []),
  ];
  const restart = outside.length > 0 && !open;

  return (
    <li
      className="routing-node routing-rule"
      data-exit={exit}
      data-path={look.path}
      data-lit={look.lit ? "" : undefined}
      data-open={open ? "" : undefined}
    >
      <span
        className="routing-port routing-port-in"
        data-port={`in:${APPS_ROW}`}
      />
      <button
        className="routing-node-face"
        aria-expanded={open}
        onClick={onToggle}
      >
        <span className="routing-node-text">
          <strong>Apps</strong>
          <small>{firstTwo(names) || "None added"}</small>
        </span>
        <span className="routing-via">{look.via}</span>
        {(tags.length > 0 || restart || detached || !supported) && (
          <span className="routing-row-tags">
            {!supported && <Tag danger>{UNSUPPORTED.appRules}</Tag>}
            {detached && <Tag danger>Not applied</Tag>}
            {restart && <Tag danger>Restart needed</Tag>}
            {tags.map((tag) => (
              <Tag key={tag}>{tag}</Tag>
            ))}
          </span>
        )}
      </button>
      {open && (
        <AppsEditor row={row} map={map} supported={supported} onMap={onMap} />
      )}
      <span
        className="routing-port routing-port-out"
        data-port={`out:${APPS_ROW}`}
        data-fixed=""
        aria-hidden="true"
      />
    </li>
  );
}
