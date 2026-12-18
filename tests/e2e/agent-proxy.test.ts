import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { expect, test } from "bun:test";

import { VaultService } from "../../packages/core/src/index.ts";
import { loadProxyConfig, planRequest } from "../../packages/core/src/proxy-routes.ts";

const directory = mkdtempSync(join(tmpdir(), "autho-routing-"));
const config = join(directory, "proxy.json");
const state = join(directory, "daemon.json");
const vault = join(directory, "vault.db");
const password = crypto.randomUUID();
const env = {
  ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(AUTHO_|(?:https?|all|no)_proxy$)/i.test(name))),
  AUTHO_HOME: directory, AUTHO_DISABLE_OS_SECRETS: "1",
};
const base = ["bun", "--no-env-file", "run", "apps/cli/src/index.ts", "--vault", vault, "--state-file", state];
function owner(...args: string[]) {
  const result = Bun.spawnSync([...base, ...args], {
    env: { ...env, AUTHO_MASTER_PASSWORD: password }, stderr: "pipe", stdout: "pipe", timeout: 12000,
  });
  if (result.exitCode !== 0) throw new Error("Owner CLI failed: " + result.stderr.toString());
  return JSON.parse(result.stdout.toString());
}

test("persistent proxy routes multiple grants, headers, query controls and binary requests", async () => {
  VaultService.initialize(vault, password);
  const session = VaultService.unlock(vault, password);
  const first = crypto.randomUUID();
  const second = crypto.randomUUID();
  session.addSecret({ name: "one", value: first, type: "password" });
  session.addSecret({ name: "two", value: second, type: "password" });
  session.close();
  const free = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response() });
  const port = free.port!;
  free.stop(true);
  owner("proxy", "init", "--config", config, "--host", "127.0.0.1", "--host", "localhost", "--port", String(port));
  const cert = config + ".pem";
  const seen: unknown[] = [];
  const upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0, tls: { cert: Bun.file(cert), key: Bun.file(config + ".key") },
    websocket: {
      open(ws) { ws.send("socket-ok"); ws.close(); },
      message() {},
    },
    async fetch(req, server) {
      const url = new URL(req.url);
      if (url.pathname === "/v1/socket" && req.headers.get("authorization") === "Bearer " + first && server.upgrade(req)) return;
      if (url.pathname === "/v1/events") {
        return new Response(new ReadableStream({
          async start(controller) {
            controller.enqueue(new TextEncoder().encode("data: one\n\n"));
            await Bun.sleep(60);
            controller.enqueue(new TextEncoder().encode("data: two\n\n"));
            controller.close();
          },
        }), { headers: { "content-type": "text/event-stream" } });
      }
      const data = new Uint8Array(await req.arrayBuffer());
      seen.push({
        method: req.method, path: url.pathname, length: data.length,
        auth: req.headers.get("authorization") === "Bearer " + first,
        extra: req.headers.get("x-api-key") === second, query: url.searchParams.get("token") === second,
        leaked: req.headers.has("proxy-authorization") || req.headers.has("autho-secrets") || url.searchParams.has("autho-secrets"),
      });
      if (url.pathname === "/v1/echo") return new Response(first);
      return new Response(data.length ? data : "ok", { headers: { "content-type": "application/octet-stream" } });
    },
  });
  const rule = {
    name: "api", websocket: true, host: "127.0.0.1", port: upstream.port, caFile: cert, path: "/v1/*",
    bindings: [
      { secret: "one", header: "Authorization", template: "Bearer {{value}}" },
      { secret: "two", header: "X-API-Key", automatic: false },
      { secret: "two", query: "token", automatic: false },
    ],
  };
  const clientCert = join(directory, "client.pem");
  const clientKey = join(directory, "client.key");
  const generated = Bun.spawnSync(["openssl", "req", "-config", "-", "-x509", "-newkey", "rsa:2048",
    "-nodes", "-days", "1", "-subj", "/CN=proxy-client", "-keyout", clientKey, "-out", clientCert],
    { stdin: Buffer.from("[req]\ndistinguished_name=dn\n[dn]\n"), timeout: 10000, stderr: "pipe" });
  expect(generated.exitCode).toBe(0);
  const mutual = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    tls: { cert: Bun.file(cert), key: Bun.file(config + ".key"), ca: Bun.file(clientCert), requestCert: true, rejectUnauthorized: true },
    fetch(req) {
      return new Response(req.headers.get("authorization") === "Bearer " + first ? "verified" : "denied");
    },
  });
  const settings = JSON.parse(readFileSync(config, "utf8"));
  settings.routes = [
    rule, { ...rule, protocol: "http", name: "plain" },
    { ...rule, name: "mutual", port: mutual.port, path: "/authenticated", certFile: clientCert, keyFile: clientKey },
    { ...rule, name: "no-client", port: mutual.port, path: "/missing" },
  ];
  writeFileSync(config, JSON.stringify(settings));
  expect(owner("proxy", "check", "--config", config).routes).toEqual(["api", "plain", "mutual", "no-client"]);
  const daemon = Bun.spawn([...base, "proxy", "serve", "--config", config], { env, stdout: "pipe", stderr: "pipe" });
  try {
    const until = Date.now() + 5000;
    while (!existsSync(state + ".endpoint.json") && Date.now() < until) await Bun.sleep(25);
    expect(existsSync(state + ".endpoint.json")).toBe(true);
    const lease = owner("lease", "create", "--proxy-only", "--secret", "one", "--secret", "two", "--ttl", "90");
    const other = owner("lease", "create", "--proxy-only", "--secret", "one", "--route", "api", "--ttl", "90");
    async function call(key: string, path: string, args: string[] = [], body?: Uint8Array, dest = upstream.port) {
      const proxy = "http://autho:" + key + "@127.0.0.1:" + port;
      const child = Bun.spawn(["curl", "-sS", "--max-time", "8", "--cacert", cert, "--write-out", "%{http_code}",
        ...args, (path.startsWith("http:") ? "http" : "https") + "://127.0.0.1:" + dest + path.replace(/^http:/, "")], {
        env: { ...env, http_proxy: proxy, https_proxy: proxy, HTTP_PROXY: proxy, HTTPS_PROXY: proxy, NO_PROXY: "", no_proxy: "" },
        stdin: body ? new Blob([Uint8Array.from(body)]) : "ignore", stdout: "pipe", stderr: "pipe", timeout: 10000,
      });
      const output = Buffer.from(await new Response(child.stdout).arrayBuffer());
      const code = await child.exited;
      if (code) throw new Error("curl failed " + code + " status " + output.subarray(-3).toString());
      return output;
    }
    const key = lease.leaseKey;
    expect(key.startsWith("autho_proxy_")).toBe(true);
    expect((await call(key, "/v1/get")).toString()).toBe("ok200");
    expect((await call(key, "/v1/delete", ["-X", "DELETE", "-H", "Autho-Secrets: one,two", "-H",
      "Autho-Headers: Authorization,X-API-Key", "-H", "Autho-Prefixes: Bearer,"])).toString()).toBe("ok200");
    expect((await call(key, "/v1/query?autho-secrets=two&autho-query=token")).toString()).toBe("ok200");
    const payload = Buffer.alloc(256 * 1024, 0xab);
    const binary = await call(key, "http:/v1/upload", ["-X", "PATCH", "--data-binary", "@-"], payload);
    expect(binary.subarray(-3).toString()).toBe("200");
    expect(binary.subarray(0, -3).equals(payload)).toBe(true);
    expect(seen).toEqual([
      { method: "GET", path: "/v1/get", auth: true, extra: false, query: false, leaked: false, length: 0 },
      { method: "DELETE", path: "/v1/delete", auth: true, extra: true, query: false, leaked: false, length: 0 },
      { method: "GET", path: "/v1/query", auth: false, extra: false, query: true, leaked: false, length: 0 },
      { method: "PATCH", path: "/v1/upload", auth: true, extra: false, query: false, leaked: false, length: payload.length },
    ]);
    for (const path of ["/other", "/v1/get?autho-secrets=two&autho-query=token", "/v1/get?autho-secrets=one&autho-headers=host", "http:/v1/get"]) {
      expect((await call(other.leaseKey, path)).toString()).toBe("403");
    }
    expect(seen.length).toBe(4);
    expect((await call(key, "/authenticated", [], undefined, mutual.port)).toString()).toBe("verified200");
    expect((await call(key, "/missing", [], undefined, mutual.port)).toString()).toBe("502");
    const concurrent = await Promise.all(Array.from({ length: 12 }, async (_, i) => {
      const allowed = i % 2 === 0;
      const result = await call(allowed ? key : other.leaseKey, "/v1/parallel?autho-secrets=two&autho-query=token");
      return result.toString() === (allowed ? "ok200" : "403");
    }));
    expect(concurrent.every(Boolean)).toBe(true);
    expect(seen.length).toBe(10);
    for (const hit of seen.slice(4)) expect(hit).toMatchObject({ path: "/v1/parallel", auth: false, query: true, leaked: false });
    expect((await call(key, "/v1/echo")).toString()).toBe("502");
    expect((await call(key, "/v1/events")).toString()).toBe("data: one\n\ndata: two\n\n200");
    const upgraded = await call(key, "/v1/socket", ["--http1.1", "-H", "Connection: Upgrade", "-H", "Upgrade: websocket",
      "-H", "Sec-WebSocket-Version: 13", "-H", "Sec-WebSocket-Key: " + Buffer.from(crypto.randomUUID().slice(0, 16)).toString("base64")]);
    expect(upgraded.includes("socket-ok")).toBe(true);
    for (const method of ["PUT", "OPTIONS", "PROPFIND"]) {
      expect((await call(key, "/v1/method", ["-X", method])).toString()).toBe("ok200");
      expect(seen.at(-1)).toMatchObject({ method, auth: true });
    }
    const launched = Bun.spawn(["bun", "--no-env-file", "run", "apps/cli/src/index.ts", "proxy", "exec",
      "--state-file", state, "--", "bun", "--no-env-file", "-e", `
      const r = Bun.spawnSync(["curl", "-sS", "--max-time", "6", "--cacert", process.env.CURL_CA_BUNDLE, process.argv[1]],
        { stdout: "pipe", stderr: "pipe", timeout: 8000 });
      if (r.exitCode || r.stdout.toString() !== "ok" || process.env.AUTHO_LEASE_KEY) process.exit(1);`,
      "https://127.0.0.1:" + upstream.port + "/v1/exec"], {
      env: { ...env, AUTHO_LEASE_KEY: key }, stdout: "pipe", stderr: "pipe", timeout: 10000,
    });
    expect(await launched.exited).toBe(0);
    expect(seen.at(-1)).toMatchObject({ path: "/v1/exec", auth: true });
    const admin = JSON.parse(readFileSync(state, "utf8"));
    const raw = await fetch("http://127.0.0.1:" + admin.port + "/lease/env", {
      method: "POST", headers: { authorization: "Bearer " + key, "content-type": "application/json" }, body: "{}",
    });
    expect(raw.status).toBe(403);
    owner("lease", "revoke", "--lease", lease.id);
    expect((await call(key, "http:/v1/upload")).toString()).toBe("407");
    expect((await call(other.leaseKey, "/v1/get")).toString()).toBe("ok200");
    const auditOwner = VaultService.unlock(vault, password);
    const audit = auditOwner.listAudit({ leaseRef: lease.id });
    auditOwner.close();
    expect(audit.some(event => event.eventType === "proxy.requested")).toBe(true);
    for (const value of [key, first, second]) expect(JSON.stringify(audit).includes(value)).toBe(false);

    const pass = owner("lease", "create", "--proxy-only", "--secret", "one", "--fallback", "passthrough", "--ttl", "30");
    const unrelated = Bun.serve({
      hostname: "127.0.0.1", port: 0, tls: { cert: Bun.file(cert), key: Bun.file(config + ".key") },
      fetch: req => new Response(req.headers.has("authorization") || req.headers.has("proxy-authorization") ? "unexpected" : "clean"),
    });
    try {
      expect((await call(pass.leaseKey, "/unrelated", [], undefined, unrelated.port)).toString()).toBe("clean200");
      expect((await call(other.leaseKey, "/unrelated", [], undefined, unrelated.port)).toString()).toBe("403");
    } finally { unrelated.stop(true); }
    const expiring = owner("lease", "create", "--proxy-only", "--secret", "one", "--ttl", "1");
    await Bun.sleep(1100);
    expect((await call(expiring.leaseKey, "http:/v1/expired")).toString()).toBe("407");
    const rules = loadProxyConfig(config);
    const input = { url: new URL("https://example.org"), method: "GET", headers: new Headers() };
    expect(planRequest(rules, { fallback: "passthrough" }, input).bindings.length).toBe(0);
    expect(() => planRequest(rules, {}, input)).toThrow();

    settings.controlPrefix = "vault-";
    settings.routes.push({
      ...rule, priority: 9, name: "special", methods: ["PUT"], host: "*.example.org", path: "regex:/files/[0-9]+",
      headers: { "X-Tenant": "test" }, query: { region: "eu" }, removeHeaders: ["X-Remove"], removeQuery: ["debug"],
    });
    writeFileSync(config, JSON.stringify(settings));
    const custom = loadProxyConfig(config);
    const special = {
      url: new URL("https://api.example.org:" + upstream.port + "/files/123?region=eu&debug=yes"),
      headers: new Headers({ "x-tenant": "test", "x-remove": "yes", "Vault-Secrets": "two", "vault-headers": "X-API-Key" }),
      method: "PUT",
    };
    const plan = planRequest(custom, { routes: ["special"] }, special);
    expect(plan.bindings[0].secret).toBe("two");
    expect(special.headers.has("x-remove") || special.headers.has("vault-headers") || special.url.searchParams.has("debug")).toBe(false);
    expect(() => planRequest(custom, {}, { ...special, method: "DELETE" })).toThrow();
    expect(() => planRequest(custom, { routes: ["plain"] }, special)).toThrow();
    for (const invalid of [
      { ...rule, methods: ["UNREGISTERED"] },
      { ...rule, bindings: [{ secret: "one", header: "Host" }] },
      { ...rule, bindings: [{ secret: "two", query: "token", header: "x-api-key" }] },
      { ...rule, bindings: [{ secret: "one", header: "x-key", template: "bad" }] },
      { ...rule, unknown: true },
    ]) {
      writeFileSync(config, JSON.stringify({ ...settings, routes: [invalid] }));
      expect(() => loadProxyConfig(config)).toThrow();
    }
  } finally {
    daemon.kill();
    await daemon.exited;
    mutual.stop(true);
    upstream.stop(true);
  }
}, 45000);
