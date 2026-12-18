import { engines } from "../../../package.json";

export function requireSupportedBun(version = Bun.version): void {
  if (!Bun.semver.satisfies(version, engines.bun)) {
    throw new Error("Autho requires Bun " + engines.bun + " (running " + version + "). Upgrade Bun or use the standalone binary.");
  }
}
