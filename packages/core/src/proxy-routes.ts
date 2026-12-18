import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { METHODS } from "node:http";
import { dirname, resolve } from "node:path";

import { parseProxyPolicy } from "./agent-proxy.ts";
import { leaseObject } from "./lease-validation.ts";

export type ProxyAccess = { routes?: string[]; fallback?: "deny" | "passthrough" };
export type Binding = { secret: string; header?: string; query?: string; prefix: string; suffix: string; automatic: boolean };
export type MatchInput = { url: URL; method: string; headers: Headers };

function check(ok: unknown): asserts ok {
  if (!ok) throw new Error("Invalid proxy configuration or mapping");
}

function label(value: unknown): string {
  check(typeof value === "string" && /^[a-zA-Z0-9_.-]{1,128}$/.test(value));
  return value;
}

export function proxyAccess(value: unknown): ProxyAccess {
  const { routes, fallback } = leaseObject(value, ["routes", "fallback"]);
  check(fallback === undefined || fallback === "deny" || fallback === "passthrough");
  check(routes === undefined || (Array.isArray(routes) && routes.length > 0));
  return { fallback, routes: routes?.map(label) };
}

export const hop = new Set(["connection", "proxy-authorization", "proxy-authenticate", "proxy-connection",
  "keep-alive", "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length", "expect"]);

function headerName(value: unknown, control: string): string {
  const name = label(value).toLowerCase();
  check(!name.startsWith("sec-websocket-") && !["x-request-id", "accept-encoding"].includes(name));
  check(!hop.has(name) && !name.startsWith(control) && !name.startsWith("proxy-") && !name.includes("_"));
  return name;
}

function binding(value: unknown, control: string): Binding {
  const raw = leaseObject(value, ["secret", "header", "query", "prefix", "template", "automatic"]);
  const { secret, header, query, automatic = true, template } = raw;
  check(template === undefined || (raw.prefix === undefined && typeof template === "string" &&
    /^[\x20-\x7e]{1,256}$/.test(template) && template.split("{{value}}").length === 2));
  const [prefix, suffix] = template === undefined ? [raw.prefix ?? "", ""] : template.split("{{value}}");
  check((header === undefined) !== (query === undefined));
  check(typeof secret === "string" && secret.trim() === secret && /^[^,\r\n]{1,256}$/.test(secret));
  check(typeof prefix === "string" && /^[\x20-\x7e]{0,128}$/.test(prefix) && typeof automatic === "boolean");
  const target = header === undefined ? { query: label(query) } : { header: headerName(header, control) };
  check(!target.query?.toLowerCase().startsWith(control));
  return { secret, ...target, prefix, suffix, automatic };
}

function conditions(value: unknown): [string, string][] {
  if (value === undefined) return [];
  check(value && typeof value === "object" && !Array.isArray(value));
  return Object.entries(value).map(([key, expected]) => {
    check(typeof expected === "string");
    return [label(key), expected];
  });
}

// Owner expressions are anchored and intentionally exclude grouping, alternation and backreferences.
function matcher(pattern: unknown, host: boolean) {
  check(typeof pattern === "string" && pattern.length > 0 && pattern.length <= 512);
  if (pattern.startsWith("regex:")) {
    const source = pattern.slice(6);
    check(source && !/[()|{}]|\\[1-9]/.test(source) && (source.match(/[+*?]/g)?.length ?? 0) <= 2);
    const re = new RegExp("^(?:" + source + ")$", host ? "i" : "");
    return (input: string) => re.test(input);
  }
  if (host) {
    const name = pattern.toLowerCase();
    check(/^(?:\*\.)?[a-z0-9.-]+$/.test(name) || /^\[[0-9a-f:]+\]$/.test(name));
    return (input: string) => name.startsWith("*.") ? input.endsWith(name.slice(1)) : input === name;
  }
  check(pattern.startsWith("/"));
  return (input: string) => pattern.endsWith("*") ? input.startsWith(pattern.slice(0, -1)) : input === pattern;
}

function port(value: unknown) {
  check(typeof value === "number" && Number.isInteger(value) && value > 0 && value <= 65535);
  return value;
}

export function loadProxyConfig(path: string) {
  const raw = JSON.parse(readFileSync(path, "utf8"));
  const config = leaseObject(raw, ["port", "certFile", "keyFile", "controlPrefix", "fallback", "routes"]);
  const control = label(config.controlPrefix ?? "autho-").toLowerCase();
  check(/^[a-z][a-z0-9-]*-$/.test(control));
  const file = (name: unknown) => {
    check(typeof name === "string" && name);
    return readFileSync(resolve(dirname(path), name), "utf8");
  };
  const tls = (entry: Record<string, unknown>) => {
    const { ca, cert, key } = parseProxyPolicy({
      url: "https://localhost", method: "GET", auth: "bearer",
      ca: entry.caFile === undefined ? undefined : file(entry.caFile),
      cert: entry.certFile === undefined ? undefined : file(entry.certFile),
      key: entry.keyFile === undefined ? undefined : file(entry.keyFile),
    });
    return { ca, cert, key };
  };
  const fallback = proxyAccess({ fallback: config.fallback }).fallback ?? "deny";
  const names = new Set<string>();
  check(Array.isArray(config.routes) && config.routes.length > 0 && config.routes.length <= 256);
  const routes = config.routes.map((value: unknown) => {
    const rule = leaseObject(value, ["name", "host", "path", "port", "methods", "headers", "query", "priority",
      "websocket", "bindings", "removeHeaders", "removeQuery", "caFile", "certFile", "keyFile", "protocol"]);
    const name = label(rule.name);
    check(!names.has(name));
    names.add(name);
    const { websocket = false } = rule;
    check(typeof websocket === "boolean");
    const { methods, priority = 0, protocol = "https", removeHeaders = [], removeQuery = [] } = rule;
    check(protocol === "https" || protocol === "http");
    check(Array.isArray(removeHeaders) && Array.isArray(removeQuery));
    check(typeof priority === "number" && Number.isSafeInteger(priority));
    check(methods === undefined || (Array.isArray(methods) && methods.length && methods.every(m => typeof m === "string" && METHODS.includes(m) && m !== "CONNECT")));
    const host = matcher(rule.host, true);
    const matchPath = matcher(rule.path ?? "/*", false);
    const headers = conditions(rule.headers);
    const query = conditions(rule.query);
    const targetPort = port(rule.port ?? (protocol === "https" ? 443 : 80));
    check(Array.isArray(rule.bindings) && rule.bindings.length > 0 && rule.bindings.length <= 128);
    const bindings = rule.bindings.map(item => binding(item, control));
    const auto = bindings.filter(item => item.automatic);
    check(new Set(auto.map(item => item.header ? "h:" + item.header : "q:" + item.query)).size === auto.length);
    const matchesHost = (url: URL) => url.protocol === protocol + ":" && host(url.hostname) &&
      Number(url.port || (protocol === "https" ? 443 : 80)) === targetPort;
    return {
      name, priority, websocket, bindings, tls: tls(rule), matchesHost,
      removeHeaders: removeHeaders.map(item => headerName(item, control)), removeQuery: removeQuery.map(label),
      matches: (input: MatchInput) => matchesHost(input.url) && matchPath(input.url.pathname) &&
        (!methods || methods.includes(input.method)) &&
        headers.every(([k, v]) => input.headers.get(k) === v) &&
        query.every(([k, v]) => input.url.searchParams.getAll(k).length === 1 && input.url.searchParams.get(k) === v),
    };
  }).sort((a, b) => b.priority - a.priority);
  const local = tls(config);
  check(local.cert && local.key);
  const cert = new X509Certificate(local.cert);
  check(!cert.ca && Date.parse(cert.validTo) > Date.now() && Date.parse(cert.validFrom) <= Date.now());
  return { control, routes, fallback, port: port(config.port), tls: { cert: cert.toString(), key: local.key } };
}

export type ProxyConfig = ReturnType<typeof loadProxyConfig>;

export function planRequest(config: ProxyConfig, access: ProxyAccess, input: MatchInput) {
  const { url, headers } = input;
  const controls = new Map<string, string>();
  const collect = (name: string, value: string) => {
    const field = name.toLowerCase().slice(config.control.length);
    check(["secrets", "headers", "query", "prefixes"].includes(field) && !controls.has(field));
    controls.set(field, value);
  };
  const reserved: string[] = [];
  headers.forEach((value, name) => {
    if (name.startsWith(config.control)) {
      collect(name, value);
      reserved.push(name);
    }
  });
  for (const name of reserved) headers.delete(name);
  for (const [name, value] of [...url.searchParams]) {
    if (!name.toLowerCase().startsWith(config.control)) continue;
    collect(name, value);
    url.searchParams.delete(name);
  }
  const rule = config.routes.find(route => route.matches(input));
  if (!rule) {
    check(!controls.size && (access.fallback ?? config.fallback) === "passthrough");
    return { bindings: [], rule: undefined };
  }
  check(!access.routes || access.routes.includes(rule.name));
  for (const name of rule.removeHeaders) headers.delete(name);
  for (const name of rule.removeQuery) url.searchParams.delete(name);
  for (const item of rule.bindings) {
    if (item.header) headers.delete(item.header);
    if (item.query) url.searchParams.delete(item.query);
  }
  if (!controls.size) {
    const bindings = rule.bindings.filter(item => item.automatic);
    check(bindings.length);
    return { bindings, rule };
  }
  const list = (field: string) => controls.get(field)?.split(",").map(item => item.trim());
  const secrets = list("secrets");
  const targets = list("headers");
  const queries = list("query");
  const prefixes = list("prefixes");
  check(secrets && secrets.length <= 128 && [targets, queries, prefixes].every(arr => !arr || arr.length === secrets.length));
  const bindings = secrets.map((secret, index) => {
    const header = targets?.[index]?.toLowerCase();
    const query = queries?.[index];
    check(!(header && query));
    const choices = rule.bindings.filter(item => item.secret === secret &&
      (!header || header === item.header) && (!query || query === item.query) &&
      (!prefixes || prefixes[index] === item.prefix.trim()));
    check(choices.length === 1);
    return choices[0];
  });
  return { bindings, rule };
}
