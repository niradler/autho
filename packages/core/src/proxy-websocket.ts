import { createHash } from "node:crypto";
import { isIP } from "node:net";
import type { Duplex } from "node:stream";
import { checkServerIdentity, connect } from "node:tls";

type Upstream = { url: URL; headers: Headers; values: string[]; tls: { cert?: string; key?: string; ca?: string } };

// Only a validated WebSocket handshake can switch to a bidirectional stream.
export function bridgeWebSocket(client: Duplex, upstream: Upstream, active: () => boolean) {
  const { url, headers, values, tls } = upstream;
  const key = headers.get("sec-websocket-key");
  if (!key || !/^[A-Za-z0-9+/]{22}==$/.test(key) || headers.get("sec-websocket-version") !== "13") throw new Error();
  const accept = createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const socket = connect({
    host, servername: isIP(host) ? undefined : host, port: Number(url.port || 443), rejectUnauthorized: true,
    minVersion: "TLSv1.2", ...tls,
  });
  const watch = setInterval(() => { if (!active()) socket.destroy(); }, 500);
  socket.once("close", () => {
    clearInterval(watch);
    if (!client.destroyed) client.end();
  });
  socket.on("error", () => { client.destroy(); socket.destroy(); });
  client.on("close", () => socket.destroy());
  socket.setTimeout(15000, () => socket.destroy());
  socket.once("secureConnect", () => {
    if (!active() || !socket.authorized || checkServerIdentity(host, socket.getPeerCertificate())) {
      socket.destroy();
      return;
    }
    const request = ["GET " + url.pathname + url.search + " HTTP/1.1", "Host: " + url.host, "Connection: Upgrade", "Upgrade: websocket"];
    headers.delete("sec-websocket-extensions");
    headers.forEach((value, name) => request.push(name + ": " + value));
    socket.write(request.join("\r\n") + "\r\n\r\n");
  });
  let buffer = Buffer.alloc(0);
  function handshake(chunk: Buffer) {
    buffer = Buffer.concat([buffer, chunk]);
    const end = buffer.indexOf("\r\n\r\n");
    if (end === -1 && buffer.length < 16384) return;
    socket.off("data", handshake);
    const lines = buffer.subarray(0, end).toString("latin1").split("\r\n");
    const get = (name: string) => lines.find(line => line.toLowerCase().startsWith(name + ":"))?.slice(name.length + 1).trim();
    const protocol = get("sec-websocket-protocol");
    if (!active() || end < 0 || end > 16384 || !/^HTTP\/1\.1 101 /.test(lines[0]) ||
        get("upgrade")?.toLowerCase() !== "websocket" || get("sec-websocket-accept") !== accept ||
        get("sec-websocket-extensions") || (protocol && !headers.get("sec-websocket-protocol")?.split(",").map(p => p.trim()).includes(protocol)) ||
        values.some(value => buffer.includes(value))) {
      socket.destroy();
      return;
    }
    const response = ["HTTP/1.1 101 Switching Protocols", "Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Accept: " + accept];
    if (protocol) response.push("Sec-WebSocket-Protocol: " + protocol);
    client.write(response.join("\r\n") + "\r\n\r\n");
    if (buffer.length > end + 4) client.write(buffer.subarray(end + 4));
    buffer = Buffer.alloc(0);
    socket.setTimeout(0);
    // Stop literal credential echoes in uncompressed frames, including split TCP reads.
    const carry = Math.max(...values.map(value => value.length), 1) - 1;
    socket.on("data", (bytes: Buffer) => {
      buffer = Buffer.concat([buffer, bytes]);
      if (!active() || values.some(value => buffer.includes(value))) {
        socket.destroy();
        client.destroy();
        return;
      }
      buffer = Buffer.from(buffer.subarray(Math.max(0, buffer.length - carry)));
      if (!client.write(bytes)) {
        socket.pause();
        client.once("drain", () => socket.resume());
      }
    });
    client.pipe(socket);
  }
  socket.on("data", handshake);
}
