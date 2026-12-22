import { expect, it } from "vitest";
import type { HostNetwork } from "./bindings/models";
import { watchHostNetwork } from "./host-network";

const network = (incomplete: boolean): HostNetwork => ({
  routes: [],
  rules: [],
  resolvers: [],
  vpns: [],
  incomplete,
});
const settled = () => new Promise((resolve) => setTimeout(resolve));

it("reads again on a change, once at a time, and reports only news", async () => {
  let change = () => {};
  let listening = true;
  const pending: Array<(host: HostNetwork | null) => void> = [];
  const seen: Array<HostNetwork | null> = [];
  const stop = watchHostNetwork(
    () => new Promise((resolve) => pending.push(resolve)),
    (listener) => {
      change = listener;
      return () => void (listening = false);
    },
    (host) => seen.push(host),
  );
  // Changes during a read lead to one more, not one each.
  change();
  change();
  expect(pending).toHaveLength(1);
  pending[0](network(false));
  await settled();
  expect(pending).toHaveLength(2);
  pending[1](network(false));
  await settled();
  expect(seen).toEqual([network(false)]);

  change();
  pending[2](network(true));
  await settled();
  change();
  pending[3](null);
  await settled();
  expect(seen).toEqual([network(false), network(true), null]);

  change();
  stop();
  pending[4](network(false));
  await settled();
  expect(listening).toBe(false);
  expect(seen).toHaveLength(3);
});

it("reports an unreadable network as none", async () => {
  const seen: Array<HostNetwork | null> = [];
  watchHostNetwork(
    () => Promise.reject(new Error("no")),
    () => () => {},
    (host) => seen.push(host),
  );
  await settled();
  expect(seen).toEqual([null]);
});
