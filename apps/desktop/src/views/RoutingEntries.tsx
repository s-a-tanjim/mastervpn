import { useEffect, useId, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { ChevronDown, Layers, X } from "lucide-react";
import { Popover } from "radix-ui";
import {
  MAX_NETWORKS_TEXT,
  MAX_RULE_GROUPS,
  builtinGroups,
  groupLabel,
  groupSize,
  networkList,
  readEntry,
  withRuleGroups,
  type MapRule,
  type RoutingMap,
} from "../routing-plan";

type Suggestion = { group: string; label: string; detail: string };

type Section = { title: string; options: Suggestion[] };

/** Two typed entries are the same when they read as the same network or name. */
function entryKey(text: string): string {
  const entry = readEntry(text);
  return entry.kind === "invalid"
    ? `raw:${text.toLowerCase()}`
    : `${entry.kind}:${entry.value}`;
}

/** The entry of a group that covers a hostname, if one does. */
function covering(entries: readonly string[], host: string): string | null {
  return (
    entries.find((entry) => {
      const bare = entry.startsWith("*.") ? entry.slice(2) : entry;
      return host === bare || host.endsWith(`.${bare}`);
    }) ?? null
  );
}

/** Every group a destination could attach, custom ones first. */
function candidates(map: RoutingMap): Array<{
  id: string;
  name: string;
  section: string;
  names: () => readonly string[];
}> {
  return [
    ...(map.groups ?? []).map((group) => ({
      id: group.id,
      name: group.name.trim() || "Unnamed group",
      section: "Your groups",
      names: () =>
        networkList(group.entries).flatMap((token) => {
          const entry = readEntry(token);
          return entry.kind === "name" ? [entry.value] : [];
        }),
    })),
    ...builtinGroups().map((group) => ({
      id: group.id,
      name: group.name,
      section: group.category,
      names: () => group.entries,
    })),
  ];
}

/**
 * The unattached groups named like the typed text or holding the name it
 * reads as, by section. With nothing typed, every unattached group.
 */
function suggest(map: RoutingMap, attached: string[], draft: string) {
  const sections: Section[] = [];
  if (attached.length >= MAX_RULE_GROUPS) return sections;
  const text = draft.trim();
  const entry = text ? readEntry(text) : null;
  const query = text.toLowerCase();
  const host = entry?.kind === "name" ? entry.value.replace(/^\*\./, "") : null;
  for (const group of candidates(map)) {
    if (attached.includes(group.id)) continue;
    const named = group.name.toLowerCase().includes(query);
    const holds = named || !host ? null : covering(group.names(), host);
    if (!named && !holds) continue;
    const option: Suggestion = {
      group: group.id,
      label: group.name,
      detail: holds ?? String(groupSize(map, group.id) ?? 0),
    };
    const section = sections.find((item) => item.title === group.section);
    if (section) section.options.push(option);
    else sections.push({ title: group.section, options: [option] });
  }
  return sections;
}

/**
 * A destination's networks, names and groups in one field. Each becomes a
 * chip; typing suggests groups by name or by a site they hold. Typed text is
 * never dropped: Enter, a comma or leaving the field adds it, and a problem
 * with it is reported like any other entry's. Enter takes the first
 * suggestion only when the text is not itself a network or a name.
 */
export function RuleEntries({
  id,
  map,
  rule,
  invalid,
  describedBy,
  onChange,
}: {
  id: string;
  map: RoutingMap;
  rule: MapRule;
  invalid?: boolean;
  describedBy?: string;
  onChange: (map: RoutingMap) => void;
}) {
  const listId = useId();
  const input = useRef<HTMLInputElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const [draft, setDraft] = useState("");
  const [listed, setListed] = useState(false);
  const [picked, setPicked] = useState<number | null>(null);

  const tokens = networkList(rule.networks);
  const attached = rule.groups ?? [];
  const full = attached.length >= MAX_RULE_GROUPS;
  const sections = listed ? suggest(map, attached, draft) : [];
  const options = sections.flatMap((section) => section.options);
  const showing = options.length > 0;
  const literal =
    draft.trim() !== "" && readEntry(draft.trim()).kind !== "invalid";
  const current = Math.min(picked ?? (literal ? -1 : 0), options.length - 1);
  const optionId = (index: number) => `${listId}-${index}`;

  useEffect(() => {
    if (showing && current >= 0)
      document
        .getElementById(`${listId}-${current}`)
        ?.scrollIntoView({ block: "nearest" });
  }, [showing, current, listId]);

  const save = (networks: string[], groups: string[]) =>
    onChange(
      withRuleGroups(
        {
          ...map,
          rules: map.rules.map((item) =>
            item.id === rule.id
              ? { ...item, networks: networks.join(", ") }
              : item,
          ),
        },
        rule.id,
        groups,
      ),
    );

  /**
   * Adds typed texts to `base`: a group's exact name attaches the group,
   * anything else is an entry. Returns the first text that did not fit.
   */
  const place = (texts: string[], base: string[] = tokens): string | null => {
    const networks = [...base];
    const groups = [...attached];
    const seen = new Set(networks.map(entryKey));
    let left: string | null = null;
    for (const text of texts) {
      // A single word names a group before a brand top-level domain:
      // "youtube" attaches YouTube, "*.youtube" or "youtube." is a name.
      if (readEntry(text).kind === "invalid" || !text.includes(".")) {
        const group = candidates(map).find(
          (item) => item.name.toLowerCase() === text.toLowerCase(),
        );
        if (group) {
          if (groups.includes(group.id)) continue;
          if (groups.length < MAX_RULE_GROUPS) {
            groups.push(group.id);
            continue;
          }
        }
      }
      const key = entryKey(text);
      if (seen.has(key)) continue;
      if ([...networks, text].join(", ").length > MAX_NETWORKS_TEXT) {
        left ??= text;
        continue;
      }
      seen.add(key);
      networks.push(text);
    }
    if (
      networks.join(", ") !== tokens.join(", ") ||
      groups.length !== attached.length
    )
      save(networks, groups);
    return left;
  };

  const commit = () => {
    const text = draft.trim();
    setDraft(text ? (place([text]) ?? "") : "");
  };

  const type = (value: string, all = false) => {
    setPicked(null);
    const parts = value.split(/[,\n]/);
    if (parts.length === 1 && !all) {
      setDraft(value);
      setListed(value.trim() !== "");
      return;
    }
    const rest = all ? "" : parts.pop()!.trimStart();
    const left = place(parts.map((part) => part.trim()).filter(Boolean));
    setDraft(left ?? rest);
    setListed(rest !== "");
  };

  const choose = (option: Suggestion) => {
    save(tokens, [...attached, option.group]);
    setDraft("");
    setListed(false);
    setPicked(null);
  };

  /** Puts a chip's text back in the input; what was being typed is added first. */
  const edit = (index: number) => {
    const pending = draft.trim();
    place(
      pending ? [pending] : [],
      tokens.filter((_, at) => at !== index),
    );
    setDraft(tokens[index]);
    setListed(false);
    input.current?.focus();
  };

  const onKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (event.nativeEvent.isComposing) return;
    switch (event.key) {
      case "ArrowDown":
      case "ArrowUp": {
        event.preventDefault();
        if (!showing) {
          setListed(true);
          setPicked(0);
        } else if (event.key === "ArrowDown") {
          setPicked((current + 1) % options.length);
        } else {
          setPicked(current <= 0 ? options.length - 1 : current - 1);
        }
        break;
      }
      case "Enter":
        event.preventDefault();
        if (showing && current >= 0) choose(options[current]);
        else {
          commit();
          setListed(false);
        }
        break;
      case "Escape":
        if (showing) {
          // Escape closes the suggestions first; the card closes on the next.
          setListed(false);
          event.stopPropagation();
        } else if (draft.trim()) {
          // Rendered before the card's own Escape handler runs, so a new
          // destination holding only this text is not taken for untouched.
          flushSync(commit);
        }
        break;
      case "Backspace":
        if (draft !== "") break;
        if (tokens.length > 0) {
          event.preventDefault();
          edit(tokens.length - 1);
        } else if (attached.length > 0) {
          save(tokens, attached.slice(0, -1));
        }
        break;
    }
  };

  return (
    <Popover.Root
      open={showing}
      onOpenChange={(next) => {
        if (!next) setListed(false);
      }}
    >
      <Popover.Anchor asChild>
        <div
          ref={box}
          className="routing-entries"
          data-invalid={invalid ? "" : undefined}
          onMouseDown={(event) => {
            // Chips and the gaps between them keep the input focused.
            if (event.target === input.current) return;
            event.preventDefault();
            input.current?.focus();
          }}
        >
          <div className="routing-entries-body">
            <ul className="contents">
              {attached.map((group) => {
                const label = groupLabel(map, group);
                const size = groupSize(map, group);
                return (
                  <li
                    key={group}
                    className="routing-group-chip"
                    data-group={group}
                    data-missing={label === null ? "" : undefined}
                  >
                    <Layers size={12} aria-hidden="true" />
                    <span>{label ?? "Missing group"}</span>
                    {size !== null && <small>{size}</small>}
                    <button
                      aria-label={`Remove ${label ?? "missing group"}`}
                      onClick={() =>
                        save(
                          tokens,
                          attached.filter((item) => item !== group),
                        )
                      }
                    >
                      <X size={12} />
                    </button>
                  </li>
                );
              })}
              {tokens.map((text, at) => {
                const entry = readEntry(text);
                return (
                  <li
                    key={`${text}:${at}`}
                    className="routing-entry-chip"
                    data-kind={entry.kind}
                  >
                    <button
                      className={
                        entry.kind === "name" ? undefined : "network-value"
                      }
                      aria-label={`Edit ${entry.value}`}
                      title="Edit"
                      onClick={() => edit(at)}
                    >
                      {entry.value}
                    </button>
                    <button
                      aria-label={`Remove ${entry.value}`}
                      onClick={() =>
                        save(
                          tokens.filter((_, other) => other !== at),
                          attached,
                        )
                      }
                    >
                      <X size={12} />
                    </button>
                  </li>
                );
              })}
            </ul>
            <input
              ref={input}
              id={id}
              role="combobox"
              aria-expanded={showing}
              aria-controls={showing ? listId : undefined}
              aria-activedescendant={
                showing && current >= 0 ? optionId(current) : undefined
              }
              aria-autocomplete="list"
              aria-invalid={invalid || undefined}
              aria-describedby={describedBy}
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
              autoFocus={tokens.length === 0 && attached.length === 0}
              maxLength={MAX_NETWORKS_TEXT}
              placeholder={
                tokens.length + attached.length === 0
                  ? "10.20.0.0/16, example.com, Netflix"
                  : undefined
              }
              value={draft}
              onChange={(event) => type(event.target.value)}
              onPaste={(event) => {
                const text = event.clipboardData.getData("text");
                if (!/[,\n]/.test(text)) return;
                event.preventDefault();
                const field = event.currentTarget;
                type(
                  draft.slice(0, field.selectionStart ?? draft.length) +
                    text +
                    draft.slice(field.selectionEnd ?? draft.length),
                  true,
                );
              }}
              onKeyDown={onKeyDown}
              onBlur={() => {
                commit();
                setListed(false);
              }}
            />
          </div>
          <button
            className="routing-entries-toggle"
            tabIndex={-1}
            aria-label="Show groups"
            disabled={full}
            onClick={() => {
              setPicked(null);
              setListed(!showing);
            }}
          >
            <ChevronDown size={15} />
          </button>
        </div>
      </Popover.Anchor>
      <Popover.Portal>
        <Popover.Content
          id={listId}
          role="listbox"
          aria-label="Suggestions"
          className="routing-options"
          data-routing-options=""
          align="start"
          sideOffset={4}
          collisionPadding={8}
          onOpenAutoFocus={(event) => event.preventDefault()}
          onCloseAutoFocus={(event) => event.preventDefault()}
          // The input's own key handler closes the list on Escape.
          onEscapeKeyDown={(event) => event.preventDefault()}
          onInteractOutside={(event) => {
            if (box.current?.contains(event.target as Node))
              event.preventDefault();
          }}
          // Picking with the mouse leaves the input focused.
          onMouseDown={(event) => event.preventDefault()}
        >
          {sections.map((section) => (
            <div key={section.title} role="group" aria-label={section.title}>
              <p className="routing-options-title" aria-hidden="true">
                {section.title}
              </p>
              {section.options.map((option) => {
                const at = options.indexOf(option);
                return (
                  <div
                    key={option.group}
                    id={optionId(at)}
                    role="option"
                    aria-selected={at === current}
                    className="routing-option"
                    onMouseMove={() => setPicked(at)}
                    onClick={() => choose(option)}
                  >
                    <Layers size={13} aria-hidden="true" />
                    <span>{option.label}</span>
                    <small>{option.detail}</small>
                  </div>
                );
              })}
            </div>
          ))}
        </Popover.Content>
      </Popover.Portal>
      {full && (
        <p className="text-xs text-muted-foreground">
          A destination takes up to {MAX_RULE_GROUPS} groups.
        </p>
      )}
    </Popover.Root>
  );
}
