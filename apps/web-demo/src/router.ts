/** Hash routing: works under any repository subpath and from a plain static folder. */
import { useSyncExternalStore } from "react";

export type Route =
  | { name: "home" }
  | { name: "wallet" }
  | { name: "account"; accountId: string }
  | { name: "inspect"; txHash: string }
  | { name: "migration" }
  | { name: "lab" }
  | { name: "benchmarks" }
  | { name: "inventory" }
  | { name: "not-found"; path: string };

const HEX32 = /^(?:0x)?([0-9a-fA-F]{64})$/;

export function parseRoute(hash: string): Route {
  const path = hash.replace(/^#/, "").split("?")[0]!.replace(/\/+$/, "") || "/";
  const [, head, arg, ...rest] = path.split("/");
  if (path === "/") return { name: "home" };
  if (rest.length === 0) {
    if (arg === undefined) {
      switch (head) {
        case "wallet":
        case "migration":
        case "lab":
        case "benchmarks":
        case "inventory":
          return { name: head };
        case "account":
          return { name: "account", accountId: "" };
        case "inspect":
          return { name: "inspect", txHash: "" };
      }
    } else {
      const m = HEX32.exec(arg);
      // Identifiers are public values. Anything else in this position is refused, so a
      // secret can never be carried (or logged by a host) through a route.
      if (m && head === "account") return { name: "account", accountId: m[1]!.toLowerCase() };
      if (m && head === "inspect") return { name: "inspect", txHash: `0x${m[1]!.toLowerCase()}` };
    }
  }
  return { name: "not-found", path };
}

export function href(route: Route): string {
  switch (route.name) {
    case "home":
      return "#/";
    case "account":
      return route.accountId ? `#/account/${route.accountId}` : "#/account";
    case "inspect":
      return route.txHash ? `#/inspect/${route.txHash}` : "#/inspect";
    case "not-found":
      return `#${route.path}`;
    default:
      return `#/${route.name}`;
  }
}

export function navigate(route: Route): void {
  window.location.hash = href(route);
}

const subscribe = (fn: () => void) => {
  window.addEventListener("hashchange", fn);
  return () => window.removeEventListener("hashchange", fn);
};

export function useRoute(): Route {
  const hash = useSyncExternalStore(subscribe, () => window.location.hash);
  return parseRoute(hash);
}
