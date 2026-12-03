import { describe, expect, it } from "vitest";
import { href, parseRoute } from "./router";

const id = "ab".repeat(32);

describe("hash router", () => {
  it("parses every route", () => {
    expect(parseRoute("")).toEqual({ name: "home" });
    expect(parseRoute("#/")).toEqual({ name: "home" });
    for (const name of ["wallet", "migration", "lab", "benchmarks", "inventory"] as const) {
      expect(parseRoute(`#/${name}`)).toEqual({ name });
      expect(parseRoute(`#/${name}/`)).toEqual({ name });
    }
    expect(parseRoute(`#/account/${id}`)).toEqual({ name: "account", accountId: id });
    expect(parseRoute(`#/account/0x${id.toUpperCase()}`)).toEqual({ name: "account", accountId: id });
    expect(parseRoute(`#/inspect/0x${id}`)).toEqual({ name: "inspect", txHash: `0x${id}` });
    expect(parseRoute(`#/inspect/${id}`)).toEqual({ name: "inspect", txHash: `0x${id}` });
    expect(parseRoute("#/account")).toEqual({ name: "account", accountId: "" });
    expect(parseRoute("#/inspect")).toEqual({ name: "inspect", txHash: "" });
  });

  it("refuses anything that is not a public 32-byte identifier", () => {
    expect(parseRoute("#/account/not-hex").name).toBe("not-found");
    expect(parseRoute(`#/account/${id}ff`).name).toBe("not-found");
    expect(parseRoute(`#/account/${id}/extra`).name).toBe("not-found");
    expect(parseRoute(`#/wallet/${id}`).name).toBe("not-found");
    expect(parseRoute("#/nope").name).toBe("not-found");
  });

  it("ignores query strings and round-trips through href", () => {
    expect(parseRoute(`#/account/${id}?x=1`)).toEqual({ name: "account", accountId: id });
    for (const r of [
      { name: "home" }, { name: "wallet" }, { name: "account", accountId: id },
      { name: "inspect", txHash: `0x${id}` }, { name: "lab" },
    ] as const) {
      expect(parseRoute(href(r))).toEqual(r);
    }
  });
});
