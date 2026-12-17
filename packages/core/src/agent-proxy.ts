import { createPrivateKey, X509Certificate } from "node:crypto";

import { METHODS } from "node:http";

import { LeaseInputError, leaseObject } from "./lease-validation.ts";

export type ProxyPolicy = {
  ca?: string;
  cert?: string;
  key?: string;
  url: string;
  method: string;
  auth: "bearer" | "x-api-key" | "api-key" | "x-goog-api-key";
};

export function parseProxyPolicy(value: unknown): ProxyPolicy {
  const { url, method, auth, ca, cert, key } = leaseObject(value, ["url", "method", "auth", "ca", "cert", "key"]);
  const tls: Pick<ProxyPolicy, "ca" | "cert" | "key"> = {};
  try {
    if (ca !== undefined) {
      if (typeof ca !== "string") throw new Error();
      new X509Certificate(ca);
      tls.ca = ca;
    }
    if (cert !== undefined || key !== undefined) {
      if (typeof cert !== "string" || typeof key !== "string" ||
          !new X509Certificate(cert).checkPrivateKey(createPrivateKey(key))) throw new Error();
      tls.cert = cert;
      tls.key = key;
    }
  } catch {
    throw new LeaseInputError("Expected a PEM CA or matching client certificate and private key");
  }
  if (typeof url !== "string" || url.length > 4096 || !/^https:\/\/[^/\\?#@]+(?:[/?]|$)/.test(url) ||
      /[\s\\#]/.test(url) || !URL.canParse(url)) {
    throw new LeaseInputError("Expected an absolute HTTPS URL without credentials or fragment");
  }
  const target = new URL(url);
  if (target.username || target.password || target.protocol !== "https:") throw new LeaseInputError("Invalid proxy destination");
  if (typeof method !== "string" || !METHODS.includes(method) || method === "CONNECT") throw new LeaseInputError("Unsupported HTTP method");
  if (auth !== "bearer" && auth !== "x-api-key" && auth !== "api-key" && auth !== "x-goog-api-key") {
    throw new LeaseInputError("Unsupported proxy authentication header");
  }
  return { ...tls, url: target.href, method, auth };
}

export function proxyBody(policy: ProxyPolicy, input: unknown): string | undefined {
  const noBody = ["GET", "HEAD", "TRACE"].includes(policy.method);
  const { data } = leaseObject(input, noBody ? [] : ["data"]);
  if (data === undefined) return undefined;
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new LeaseInputError("Expected a JSON object in data");
  return JSON.stringify(data);
}

async function readResult(response: Response, token: string): Promise<unknown> {
  if (!response.ok || response.status === 204) return null;
  const type = response.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
  if (!response.body || !type?.endsWith("json")) throw new Error("Expected JSON");
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = response.body.getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 1024 * 1024) throw new Error("Response too large");
    chunks.push(value);
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  // Check decoded JSON strings and property names too (including Unicode escapes).
  if (raw.includes(token)) throw new Error("Unsafe response");
  return JSON.parse(raw, (key, value: unknown) => {
    if (key.includes(token) || (typeof value === "string" && value.includes(token))) throw new Error("Unsafe response");
    return value;
  });
}

export async function forwardProxy(policy: ProxyPolicy, token: string, body: string | undefined, requestId: string) {
  if (!/^[!-~]{1,8192}$/.test(token) || process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") throw new Error("Invalid proxy configuration");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch(policy.url, {
      method: policy.method, body, redirect: "error", signal: controller.signal,
      // Never reuse a connection authenticated with a different grant's client certificate.
      keepalive: false, proxy: false,
      tls: { rejectUnauthorized: true, ca: policy.ca, cert: policy.cert, key: policy.key },
      headers: {
        accept: "application/json", "x-request-id": requestId,
        ...(body ? { "content-type": "application/json" } : {}),
        ...(policy.auth === "bearer" ? { authorization: "Bearer " + token } : { [policy.auth]: token }),
      },
    });
    return { status: response.status, data: policy.method === "HEAD" ? null : await readResult(response, token), requestId };
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}
