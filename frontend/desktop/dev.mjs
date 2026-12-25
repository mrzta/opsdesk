import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { fileURLToPath } from "node:url";

const [demoUrl, portText] = process.argv.slice(2);
if (!demoUrl || !portText) {
  console.error("Usage: node dev.mjs <demo URL> <port>");
  process.exit(2);
}

const demo = new URL(demoUrl);
const port = Number(portText);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error("Port must be a number between 1 and 65535.");
  process.exit(2);
}

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.resolve(here, "../../desktop/internal/desk/page/dist");
const csp = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'none'";

const types = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

function safeFile(urlPath) {
  let decoded;
  try {
    decoded = decodeURIComponent(urlPath);
  } catch {
    return null;
  }
  decoded = decoded.replace(/^\/desktop\/?/, "");
  if (!decoded || /^app(\/|$)/.test(decoded)) decoded = "index.html";
  const file = path.resolve(dist, decoded);
  if (file !== dist && !file.startsWith(dist + path.sep)) return null;
  return file;
}

function proxy(req, res) {
  const headers = { ...req.headers, host: demo.host };
  const transport = demo.protocol === "https:" ? https : http;
  const out = transport.request({
    protocol: demo.protocol,
    hostname: demo.hostname,
    port: demo.port || undefined,
    method: req.method,
    path: req.url,
    headers,
  }, (inbound) => {
    res.writeHead(inbound.statusCode || 502, inbound.headers);
    inbound.pipe(res);
  });
  out.on("error", (error) => {
    if (!res.headersSent) res.writeHead(502, { "content-type": "text/plain; charset=utf-8" });
    res.end(`Demo unavailable: ${error.message}`);
  });
  req.pipe(out);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1");
  if (url.pathname === "/desktop") {
    res.writeHead(302, { location: "/desktop/" });
    res.end();
    return;
  }
  if (url.pathname.startsWith("/desktop/")) {
    const file = safeFile(url.pathname);
    if (!file) {
      res.writeHead(404, { "content-type": "text/plain; charset=utf-8", "content-security-policy": csp });
      res.end("Not found");
      return;
    }
    fs.stat(file, (error, stat) => {
      if (error || !stat.isFile()) {
        res.writeHead(404, { "content-type": "text/plain; charset=utf-8", "content-security-policy": csp });
        res.end("Not found");
        return;
      }
      const type = types[path.extname(file).toLowerCase()] || "application/octet-stream";
      res.writeHead(200, {
        "content-type": type,
        "content-length": stat.size,
        "content-security-policy": csp,
        "cache-control": "no-store",
      });
      if (req.method === "HEAD") res.end();
      else fs.createReadStream(file).pipe(res);
    });
    return;
  }
  proxy(req, res);
});

server.on("upgrade", (req, socket, head) => {
  const transport = demo.protocol === "https:" ? https : http;
  const out = transport.request({
    protocol: demo.protocol,
    hostname: demo.hostname,
    port: demo.port || undefined,
    method: req.method,
    path: req.url,
    headers: { ...req.headers, host: demo.host },
  }, (inbound) => socket.destroy());
  out.on("upgrade", (inbound, inboundSocket, inboundHead) => {
    socket.write(`HTTP/1.1 ${inbound.statusCode} ${inbound.statusMessage}\r\n`);
    for (let i = 0; i < inbound.rawHeaders.length; i += 2) socket.write(`${inbound.rawHeaders[i]}: ${inbound.rawHeaders[i + 1]}\r\n`);
    socket.write("\r\n");
    if (inboundHead.length) socket.write(inboundHead);
    inboundSocket.pipe(socket);
    socket.pipe(inboundSocket);
  });
  out.on("error", () => socket.destroy());
  out.end();
  if (head.length) out.write(head);
});

server.listen(port, "127.0.0.1", () => {
  console.log(`Desktop app at http://127.0.0.1:${port}/desktop/`);
  console.log(`Proxying to ${demo.origin}`);
});
