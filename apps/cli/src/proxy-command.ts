import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createSecureServer } from "node:https";
import { connect, isIP, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

import { leaseKeyRequest } from "../../../packages/core/src/daemon.ts";

function subjectName(host: string) {
  const name = host.replace(/^\[|\]$/g, "");
  if (!isIP(name) && !/^[a-z0-9.-]+$/i.test(name)) throw new Error("Unsupported proxy hostname");
  return (isIP(name) ? "IP:" : "DNS:") + name;
}

function localCertificate(hosts: string[], days = 1) {
  const result = Bun.spawnSync([
    "openssl", "req", "-config", "-", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", String(days),
    "-subj", "/CN=Autho", "-addext", "subjectAltName=" + hosts.map(subjectName).join(","),
    "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
    "-keyout", "-", "-out", "-",
  ], { stdin: Buffer.from("[req]\ndistinguished_name=dn\n[dn]\n"), stdout: "pipe", stderr: "pipe", timeout: 10000 });
  const [key, certificate] = result.stdout.toString().split("-----BEGIN CERTIFICATE-----");
  if (result.exitCode || !certificate || certificate.includes("PRIVATE KEY") || !key.includes("PRIVATE KEY")) throw new Error("Proxy exec requires OpenSSL 1.1.1 or later");
  return { key, cert: "-----BEGIN CERTIFICATE-----" + certificate };
}

export function initProxy(path: string, hosts: string[], port: number) {
  if (!hosts.length || new Set(hosts).size !== hosts.length || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Specify unique --host values and a valid port");
  }
  if (["", ".pem", ".key"].some(suffix => existsSync(path + suffix))) throw new Error("Proxy files already exist");
  const cert = localCertificate(hosts, 30);
  const write = (suffix: string, data: string) => writeFileSync(path + suffix, data, { flag: "wx", mode: 0o600 });
  write(".key", cert.key);
  write(".pem", cert.cert);
  write("", JSON.stringify({
    port, fallback: "deny", keyFile: basename(path) + ".key", certFile: basename(path) + ".pem",
    routes: hosts.map((host, i) => ({
      name: "api-" + (i + 1), host, bindings: [{ secret: "replace-me", header: "Authorization", prefix: "Bearer " }],
    })),
  }, null, 2) + "\n");
}

function listen(server: Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address && typeof address === "object") resolve(address.port);
      else reject(new Error("Cannot bind local proxy"));
    });
  });
}

async function readData(req: IncomingMessage) {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 120 * 1024) throw new Error("Body too large");
    chunks.push(chunk);
  }
  return size ? JSON.parse(Buffer.concat(chunks).toString()) : undefined;
}

export async function runProxyCommand(statePath: string, leaseKey: string, command: string[]): Promise<number> {
  const credentials = { statePath, leaseKey };
  const policy = await leaseKeyRequest<{ url: string; method: string } | { port: number; cert: string }>({ ...credentials, path: "/lease/proxy-info" });
  if ("port" in policy) {
    const dir = mkdtempSync(join(tmpdir(), "autho-trust-"));
    const trust = join(dir, "public.pem");
    writeFileSync(trust, policy.cert, { flag: "wx", mode: 0o600 });
    try {
      return await launch(command, "http://autho:" + leaseKey + "@127.0.0.1:" + policy.port, trust);
    } finally {
      unlinkSync(trust);
      rmdirSync(dir);
    }
  }
  const target = new URL(policy.url);
  const tls = localCertificate([target.hostname]);
  const password = randomBytes(32).toString("hex");
  const expected = Buffer.from("Basic " + Buffer.from("autho:" + password).toString("base64"));
  const authorized = (req: IncomingMessage) => {
    const received = Buffer.from(req.headers["proxy-authorization"] ?? "");
    return received.length === expected.length && timingSafeEqual(received, expected);
  };
  const path = target.pathname + target.search;
  const plain = new URL(target);
  plain.protocol = "http:";
  const tunnels = new Map<number, Socket>();
  const serve = async (req: IncomingMessage, res: ServerResponse, secure: boolean) => {
    res.setHeader("connection", "close");
    if (!secure && !authorized(req)) {
      res.writeHead(407, { "proxy-authenticate": 'Basic realm="Autho"' }).end();
      return;
    }
    if ((secure && !tunnels.has(req.socket.remotePort ?? 0)) ||
        req.url !== (secure ? path : plain.href) || req.method !== policy.method ||
        req.headers.host !== (secure ? target.host : plain.host)) {
      res.writeHead(403).end();
      return;
    }
    try {
      const data = await readData(req);
      const result = await leaseKeyRequest<{ status: number; data: unknown }>({ ...credentials, path: "/lease/proxy", data });
      res.writeHead(result.status, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(result.status === 204 ? undefined : JSON.stringify(result.data));
    } catch {
      res.writeHead(502).end();
    }
  };
  const inner = createSecureServer({ ...tls, minVersion: "TLSv1.2" }, (req, res) => void serve(req, res, true));
  const outer = createServer((req, res) => void serve(req, res, false));
  const dir = mkdtempSync(join(tmpdir(), "autho-proxy-"));
  const trust = join(dir, "public.pem");
  try {
    writeFileSync(trust, tls.cert, { mode: 0o600, flag: "wx" });
    const port = await listen(inner);
    outer.on("connect", (req, client, head) => {
      if (!authorized(req)) {
        client.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="Autho"\r\nConnection: close\r\n\r\n');
        return;
      }
      if (req.url !== target.hostname + ":" + (target.port || "443") || head.length) {
        client.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        return;
      }
      // Bun terminates TLS on a listener. Only authenticated CONNECT sockets can enter it.
      const tunnel = connect(port, "127.0.0.1", () => {
        const local = tunnel.localPort!;
        tunnels.set(local, tunnel);
        tunnel.once("close", () => tunnels.delete(local));
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        tunnel.pipe(client);
        client.pipe(tunnel);
      });
      tunnel.on("error", () => client.destroy());
      client.on("error", () => tunnel.destroy());
      client.on("close", () => tunnel.destroy());
      tunnel.on("close", () => client.destroy());
      tunnel.setTimeout(15000, () => tunnel.destroy());
    });
    const proxy = "http://autho:" + password + "@127.0.0.1:" + await listen(outer);
    return await launch(command, proxy, trust);
  } finally {
    for (const tunnel of tunnels.values()) tunnel.destroy();
    outer.closeAllConnections();
    inner.closeAllConnections();
    outer.close();
    inner.close();
    unlinkSync(trust);
    rmdirSync(dir);
  }
}

async function launch(command: string[], proxy: string, trust: string): Promise<number> {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) =>
    !/^(AUTHO_|(?:https?|all|no)_proxy$|NODE_TLS_REJECT_UNAUTHORIZED$)/i.test(name)));
  const child = Bun.spawn(command, {
    stdin: "inherit", stdout: "inherit", stderr: "inherit",
    env: {
      ...env, HTTP_PROXY: proxy, HTTPS_PROXY: proxy, http_proxy: proxy, https_proxy: proxy,
      NO_PROXY: "", no_proxy: "", NODE_EXTRA_CA_CERTS: trust, SSL_CERT_FILE: trust,
      REQUESTS_CA_BUNDLE: trust, CURL_CA_BUNDLE: trust,
    },
  });
  return await child.exited;
}
