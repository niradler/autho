import { expect, test } from "bun:test";

import { requireSupportedBun } from "../../packages/core/src/runtime.ts";

test("all Autho entry points require a Bun runtime with working HTTPS upgrades", () => {
  for (const version of ["1.3.10", "1.3.12", "1.4.3"]) {
    expect(() => requireSupportedBun(version)).toThrow("Autho requires Bun >=1.4.4");
  }
  expect(() => requireSupportedBun("1.4.4")).not.toThrow();
  expect(() => requireSupportedBun("1.5.0")).not.toThrow();
});
