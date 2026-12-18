import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import { METHODS, createServer, type IncomingMessage, type ServerResponse, type Server } from "node:http";
import { createServer as createSecureServer } from "node:https";
import { connect, isIP, type Socket } from "node:net";
import { Readable } from "node:stream";

import { AuthoDatabase } from "../../storage/src/index.ts";
import { VaultSession } from "./index.ts";
import type { LeaseKeyGrant, LeaseKeyRegistry } from "./lease-keys.ts";
import { closeSessionAndRecordSeal, loadSealRecord } from "./os-secrets.ts";
import { bridgeWebSocket } from "./proxy-websocket.ts";
import { hop, planRequest, type ProxyConfig } from "./proxy-routes.ts";

type Tunnel = { target: URL; grant: LeaseKeyGrant; socket: Socket };

function listen(server: Server, port: number): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => {
      const address = server.address();
      if (address && typeof address === "object") resolve(address.port);
      else reject(new Error("Unable to bind proxy"));
    });
  });
}

function authenticate(req: IncomingMessage, registry: LeaseKeyRegistry) {
  const auth = req.headers["proxy-authorization"] ?? "";
  const decoded = /^Basic /i.test(auth) ? Buffer.from(auth.slice(6), "base64").toString() : "";
  const grant = registry.get(decoded.startsWith("autho:") ? decoded.slice(6) : null);
  return grant?.access ? grant : null;
}

function cleanHeaders(req: IncomingMessage) {
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (value !== undefined && !hop.has(name)) headers.set(name, Array.isArray(value) ? value.join(", ") : value);
  }
  for (const token of req.headers.connection?.split(",") ?? []) headers.delete(token.trim());
  headers.set("accept-encoding", "identity");
  return headers;
}

async function credentials(grant: LeaseKeyGrant, ids: string[], requestId: string, route: string) {
  const sealRecord = await loadSealRecord(grant.vaultPath);
  const key = Buffer.from(grant.rootKey);
  const db = new AuthoDatabase(grant.vaultPath);
  let session: VaultSession | undefined;
  try {
    session = new VaultSession(db, key, { sealBound: grant.sealBound, sealRecord, source: "daemon" });
    return session.proxyValues(grant, ids, requestId, route);
  } finally {
    key.fill(0);
    if (session) await closeSessionAndRecordSeal(grant.vaultPath, session);
    else db.close();
  }
}

// Hold only a possible prefix at a chunk boundary, so an SSE event can flush immediately.
async function relay(response: Response, res: ServerResponse, secrets: string[], active: () => boolean) {
  const needles = secrets.map(value => Buffer.from(value));
  const headers: Record<string, string> = Object.create(null);
  response.headers.forEach((value, name) => {
    if (hop.has(name) || ["set-cookie", "content-encoding", "alt-svc"].includes(name)) return;
    if (secrets.some(secret => name.includes(secret.toLowerCase()) || value.includes(secret))) throw new Error();
    headers[name] = value;
  });
  headers["cache-control"] = "no-store";
  const write = async (chunk: Buffer) => {
    if (!active() || res.destroyed) throw new Error();
    if (!res.headersSent) res.writeHead(response.status, headers);
    if (!res.write(chunk)) {
      const controller = new AbortController();
      const stop = () => controller.abort();
      res.once("close", stop);
      try { await once(res, "drain", { signal: controller.signal }); }
      finally { res.off("close", stop); }
    }
  };
  let tail = Buffer.alloc(0);
  if (response.body) {
    const reader = response.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const bytes = Buffer.concat([tail, value]);
      let hold = 0;
      for (const needle of needles) {
        if (bytes.includes(needle)) throw new Error();
        for (let n = Math.min(needle.length - 1, bytes.length); n > hold; n--) {
          if (bytes[bytes.length - n] === needle[0] && bytes.subarray(-n).equals(needle.subarray(0, n))) {
            hold = n;
            break;
          }
        }
      }
      if (bytes.length > hold) await write(bytes.subarray(0, bytes.length - hold));
      tail = Buffer.from(bytes.subarray(bytes.length - hold));
    }
  }
  if (!active()) throw new Error();
  if (!res.headersSent) res.writeHead(response.status, headers);
  res.end(tail);
}

export async function startProxyListener(config: ProxyConfig, registry: LeaseKeyRegistry, ready: () => boolean) {
  if (!config.tls.cert || !config.tls.key || process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") throw new Error("Proxy TLS required");
  const certificate = new X509Certificate(config.tls.cert);
  const tunnels = new Map<number, Tunnel>();
  const connections = new Set<Socket>();
  let pending = 0;
  const valid = (grant: LeaseKeyGrant) => ready() && !registry.expired(grant);

  async function prepare(req: IncomingMessage, grant: LeaseKeyGrant, tunnel?: Tunnel) {
    if (!grant.access) throw new Error();
    const secure = !!tunnel;
    if (!req.method || !METHODS.includes(req.method) || req.method === "CONNECT" || !req.url || req.url.length > 8192 || /[\\#\s]/.test(req.url)) throw new Error();
    if (secure ? !req.url.startsWith("/") || req.url.startsWith("//") : !req.url.startsWith("http://")) throw new Error();
    const url = new URL(req.url, tunnel?.target);
    if (url.username || url.password || (tunnel && url.origin !== tunnel.target.origin) ||
        req.headers.host?.toLowerCase() !== url.host || /%(?:2f|5c|00|25)/i.test(url.pathname)) throw new Error();
    if (req.headers.connection?.split(",").some(name => name.trim().toLowerCase().startsWith(config.control))) throw new Error();
    const headers = cleanHeaders(req);
    const { rule, bindings } = planRequest(config, grant.access, { url, headers, method: req.method });
    if (req.headers.upgrade && !rule?.websocket) throw new Error();
    const targets = new Set(bindings.map(item => item.header ? "h:" + item.header : "q:" + item.query));
    if (targets.size !== bindings.length) throw new Error();
    const ids = bindings.map(item => {
      const id = grant.access!.secrets.get(item.secret);
      if (!id) throw new Error();
      return id;
    });
    const requestId = crypto.randomUUID();
    const values = await credentials(grant, ids, requestId, rule?.name ?? "passthrough");
    if (!valid(grant)) throw new Error();
    if (rule && !secure) {
      const port = url.port;
      url.protocol = "https:";
      url.port = port;
    }
    bindings.forEach((item, index) => {
      const value = values[index];
      if (!value || !/^[!-~]{1,4096}$/.test(value)) throw new Error();
      if (item.header) headers.set(item.header, item.prefix + value + item.suffix);
      else url.searchParams.set(item.query!, item.prefix + value + item.suffix);
    });
    headers.set("x-request-id", requestId);
    return { headers, url, rule, values };
  }

  async function handle(req: IncomingMessage, res: ServerResponse, secure: boolean) {
    res.setHeader("connection", "close");
    const tunnel = secure ? tunnels.get(req.socket.remotePort ?? 0) : undefined;
    const grant = secure ? tunnel?.grant : authenticate(req, registry);
    if (!grant?.access || !valid(grant)) {
      res.writeHead(407, { "proxy-authenticate": 'Basic realm="Autho"' }).end();
      return;
    }
    if (pending >= 64) { res.writeHead(503).end(); return; }
    pending++;
    const controller = new AbortController();
    const deadline = setTimeout(() => controller.abort(), Math.min(60000, grant.deadline - performance.now()));
    const watch = setInterval(() => {
      if (!valid(grant)) controller.abort();
    }, 500);
    res.once("close", () => controller.abort());
    let status = 403;
    try {
      const { headers, url, rule, values } = await prepare(req, grant, tunnel);
      status = 502;
      const hasBody = req.headers["transfer-encoding"] || Number(req.headers["content-length"]) > 0;
      const response = await fetch(url, {
        method: req.method, headers, body: hasBody ? Readable.toWeb(req) as unknown as ReadableStream<Uint8Array> : undefined,
        signal: controller.signal, redirect: "manual", keepalive: false, proxy: false,
        tls: { ...rule?.tls, rejectUnauthorized: true },
      });
      clearTimeout(deadline);
      const echoes = [...new Set(values.flatMap(value => [value, encodeURIComponent(value), new URLSearchParams({ k: value }).toString().slice(2)]))];
      await relay(response, res, echoes, () => valid(grant));
    } catch {
      if (res.headersSent) res.destroy();
      else res.writeHead(status).end();
    } finally {
      clearTimeout(deadline);
      clearInterval(watch);
      controller.abort();
      pending--;
    }
  }

  const inner = createSecureServer({ ...config.tls, minVersion: "TLSv1.2" }, (req, res) => void handle(req, res, true));
  const outer = createServer((req, res) => void handle(req, res, false));
  inner.on("upgrade", (req, client, head) => {
    client.on("error", () => client.destroy());
    const tunnel = tunnels.get(req.socket.remotePort ?? 0);
    if (!tunnel || !valid(tunnel.grant) || req.method !== "GET" || req.headers.upgrade?.toLowerCase() !== "websocket" ||
        head.length || req.headers["transfer-encoding"] || req.headers["content-length"]) {
      client.destroy();
      return;
    }
    void prepare(req, tunnel.grant, tunnel).then(({ headers, url, values, rule }) => {
      if (!rule?.websocket || client.destroyed) throw new Error();
      bridgeWebSocket(client, { headers, url, values, tls: rule.tls }, () => valid(tunnel.grant));
    }).catch(() => client.destroy());
  });
  const port = await listen(inner, 0);
  outer.on("connect", (req, client, head) => {
    client.on("error", () => client.destroy());
    const grant = authenticate(req, registry);
    if (!grant || !valid(grant)) {
      client.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="Autho"\r\nConnection: close\r\n\r\n');
      return;
    }
    let target: URL;
    let passthrough: boolean;
    try {
      target = new URL("https://" + req.url);
      if (req.url !== target.hostname + ":" + (target.port || "443") || head.length || connections.size >= 128 || target.port === "0") throw new Error();
      const name = target.hostname.replace(/^\[|\]$/g, "");
      passthrough = !config.routes.some(route => route.matchesHost(target)) &&
        (grant.access?.fallback ?? config.fallback) === "passthrough";
      if (!passthrough && !(isIP(name) ? certificate.checkIP(name) : certificate.checkHost(name))) throw new Error();
    } catch {
      client.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      return;
    }
    // Unmatched passthrough leaves TLS end-to-end. No injection material enters this socket.
    const open = () => {
      if (client.destroyed || !valid(grant) || connections.size >= 128) { client.destroy(); return; }
      const host = passthrough ? target.hostname.replace(/^\[|\]$/g, "") : "127.0.0.1";
      const socket = connect(passthrough ? Number(target.port || 443) : port, host, () => {
        if (!valid(grant)) { socket.destroy(); return; }
        if (!passthrough) {
          const local = socket.localPort!;
          tunnels.set(local, { target, grant, socket });
          socket.once("close", () => tunnels.delete(local));
        }
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        client.pipe(socket);
        socket.pipe(client);
      });
      connections.add(socket);
      const watch = setInterval(() => { if (!valid(grant)) socket.destroy(); }, 500);
      socket.on("error", () => socket.destroy());
      client.on("close", () => socket.destroy());
      socket.on("close", () => {
        connections.delete(socket);
        clearInterval(watch);
        if (!client.destroyed) client.end();
      });
      socket.setTimeout(90000, () => socket.destroy());
    };
    if (passthrough) {
      void credentials(grant, [], crypto.randomUUID(), "passthrough").then(open).catch(() => client.destroy());
    } else open();
  });
  const close = () => {
    for (const socket of connections) socket.destroy();
    outer.closeAllConnections();
    inner.closeAllConnections();
    outer.close();
    inner.close();
  };
  try { await listen(outer, config.port); }
  catch (error) { close(); throw error; }
  return { close };
}
