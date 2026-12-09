import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";
import { Pool } from "pg";

const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";
const MAX_REQUEST_BODY_BYTES = 20 * 1024 * 1024;
const ASSET_ROOT = resolve(process.env.ASSET_ROOT || process.cwd());

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".ico": "image/x-icon",
  ".avif": "image/avif",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".mp4": "video/mp4",
  ".webm": "video/webm"
};

function valueToBuffer(value) {
  if (typeof value === "string") return Buffer.from(value, "utf8");
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof ArrayBuffer) return Buffer.from(value);
  if (ArrayBuffer.isView(value)) {
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new TypeError("KV value must be a string, Buffer, ArrayBuffer, or typed array.");
}

function toArrayBuffer(buffer) {
  return buffer.buffer.slice(
    buffer.byteOffset,
    buffer.byteOffset + buffer.byteLength
  );
}

/*
 * Small Cloudflare-KV-compatible adapter backed by PostgreSQL.
 * Text values remain UTF-8 strings; binary values are returned as ArrayBuffer
 * when the Worker asks for "arrayBuffer".
 */
class PostgresKV {
  constructor(pool) {
    this.pool = pool;
  }

  async get(key, type = "text") {
    const result = await this.pool.query(
      "SELECT value FROM mosaferan_kv WHERE key = $1 AND (expires_at IS NULL OR expires_at > NOW())",
      [String(key)]
    );
    if (!result.rows.length) return null;

    const buffer = result.rows[0].value;
    if (type === "arrayBuffer") return toArrayBuffer(buffer);
    if (type === "json") {
      try {
        return JSON.parse(buffer.toString("utf8"));
      } catch {
        return null;
      }
    }
    if (type === "text" || type === undefined || type === null) {
      return buffer.toString("utf8");
    }
    throw new TypeError("Unsupported KV get type: " + String(type));
  }

  async put(key, value, options = {}) {
    const name = String(key);
    const bytes = valueToBuffer(value);
    let expiresAt = null;

    const ttl = Number(options.expirationTtl);
    const expiration = Number(options.expiration);
    if (Number.isFinite(ttl) && ttl > 0) {
      expiresAt = new Date(Date.now() + ttl * 1000);
    } else if (Number.isFinite(expiration) && expiration > 0) {
      expiresAt = new Date(expiration * 1000);
    }

    await this.pool.query(
      "INSERT INTO mosaferan_kv (key, value, expires_at, updated_at) " +
      "VALUES ($1, $2, $3, NOW()) " +
      "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, " +
      "expires_at = EXCLUDED.expires_at, updated_at = NOW()",
      [name, bytes, expiresAt]
    );
  }

  async delete(key) {
    await this.pool.query("DELETE FROM mosaferan_kv WHERE key = $1", [String(key)]);
  }

  async list(options = {}) {
    const prefix = String(options.prefix || "");
    const limit = Math.max(1, Math.min(1000, Number(options.limit) || 1000));
    let afterKey = null;

    if (options.cursor) {
      try {
        afterKey = Buffer.from(String(options.cursor), "base64url").toString("utf8");
      } catch {
        throw new Error("Invalid KV pagination cursor.");
      }
    }

    const conditions = ["(expires_at IS NULL OR expires_at > NOW())"];
    const values = [];

    if (prefix) {
      values.push(prefix);
      conditions.push("left(key, length($" + values.length + ")) = $" + values.length);
    }
    if (afterKey !== null) {
      values.push(afterKey);
      conditions.push("key > $" + values.length);
    }

    values.push(limit + 1);
    const result = await this.pool.query(
      "SELECT key FROM mosaferan_kv WHERE " + conditions.join(" AND ") +
      " ORDER BY key ASC LIMIT $" + values.length,
      values
    );

    const hasMore = result.rows.length > limit;
    const rows = hasMore ? result.rows.slice(0, limit) : result.rows;
    const lastKey = rows.length ? rows[rows.length - 1].key : null;

    return {
      keys: rows.map(row => ({ name: row.key })),
      list_complete: !hasMore,
      cursor: hasMore && lastKey
        ? Buffer.from(lastKey, "utf8").toString("base64url")
        : null
    };
  }
}

async function makeStaticResponse(request) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: { "Allow": "GET, HEAD", "Content-Type": "text/plain; charset=utf-8" }
    });
  }

  let pathname;
  try {
    pathname = decodeURIComponent(new URL(request.url).pathname);
  } catch {
    return new Response("Bad Request", { status: 400 });
  }

  const relativePath = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  let filePath = resolve(ASSET_ROOT, relativePath);

  if (filePath !== ASSET_ROOT && !filePath.startsWith(ASSET_ROOT + sep)) {
    return new Response("Forbidden", { status: 403 });
  }

  try {
    let details = await stat(filePath);
    if (details.isDirectory()) {
      filePath = resolve(filePath, "index.html");
      details = await stat(filePath);
    }
    if (!details.isFile()) {
      return new Response("Not Found", { status: 404 });
    }

    const body = await readFile(filePath);
    const extension = extname(filePath).toLowerCase();
    const cacheControl = extension === ".html"
      ? "no-cache"
      : "public, max-age=3600";

    const headers = {
      "Content-Type": MIME_TYPES[extension] || "application/octet-stream",
      "Content-Length": String(body.byteLength),
      "Cache-Control": cacheControl,
      "X-Content-Type-Options": "nosniff"
    };

    return new Response(request.method === "HEAD" ? null : body, {
      status: 200,
      headers
    });
  } catch (error) {
    if (error?.code === "ENOENT" || error?.code === "ENOTDIR") {
      return new Response("Not Found", {
        status: 404,
        headers: { "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    console.error("Static asset read failed:", String(error?.code || error?.name || "Error"));
    return new Response("Static asset unavailable", { status: 500 });
  }
}

async function readRequestBody(request) {
  const declaredLength = Number(request.headers["content-length"] || 0);
  if (declaredLength > MAX_REQUEST_BODY_BYTES) {
    const error = new Error("Request body too large");
    error.statusCode = 413;
    throw error;
  }

  const chunks = [];
  let total = 0;
  for await (const chunk of request) {
    total += chunk.byteLength;
    if (total > MAX_REQUEST_BODY_BYTES) {
      const error = new Error("Request body too large");
      error.statusCode = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  return chunks.length ? Buffer.concat(chunks, total) : null;
}

function requestHeadersToWeb(headers) {
  const result = new Headers();
  const hopByHop = new Set([
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host"
  ]);

  for (const [name, rawValue] of Object.entries(headers)) {
    if (rawValue === undefined || hopByHop.has(name.toLowerCase())) continue;
    const value = Array.isArray(rawValue) ? rawValue.join(", ") : String(rawValue);
    result.append(name, value);
  }
  return result;
}

async function sendWebResponse(nodeResponse, webResponse, method) {
  nodeResponse.statusCode = webResponse.status;

  webResponse.headers.forEach((value, name) => {
    if (name.toLowerCase() !== "set-cookie") {
      nodeResponse.setHeader(name, value);
    }
  });

  if (typeof webResponse.headers.getSetCookie === "function") {
    const cookies = webResponse.headers.getSetCookie();
    if (cookies.length) nodeResponse.setHeader("set-cookie", cookies);
  } else {
    const cookie = webResponse.headers.get("set-cookie");
    if (cookie) nodeResponse.setHeader("set-cookie", cookie);
  }

  if (method === "HEAD" || !webResponse.body) {
    nodeResponse.end();
    return;
  }

  const body = Buffer.from(await webResponse.arrayBuffer());
  nodeResponse.end(body);
}

async function main() {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    throw new Error("DATABASE_URL is missing. Create a PostgreSQL database and link it to this app in SakooCloud.");
  }

  const pool = new Pool({
    connectionString: databaseUrl,
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
  });

  try {
    await pool.query("SELECT 1");
    await pool.query(
      "CREATE TABLE IF NOT EXISTS mosaferan_kv (" +
      "key TEXT PRIMARY KEY, " +
      "value BYTEA NOT NULL, " +
      "expires_at TIMESTAMPTZ NULL, " +
      "updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()" +
      ")"
    );
  } catch (error) {
    await pool.end();
    throw error;
  }

  const kv = new PostgresKV(pool);
  const workerModule = await import("./src/index.js");
  const worker = workerModule.default;

  const workerEnv = {
    KV_BINDING: kv,
    ASSETS: { fetch: makeStaticResponse }
  };

  const workerEnvironmentKeys = [
    "ADMIN_PHONE",
    "KAVENEGAR_API_KEY",
    "KAVENEGAR_TEMPLATE",
    "KAVENEGAR_WELCOME_TEMPLATE",
    "OTP_HMAC_SECRET",
    "RESEND_API_KEY",
    "SAKOO_S3_ACCESS_KEY",
    "SAKOO_S3_SECRET_KEY"
  ];

  for (const key of workerEnvironmentKeys) {
    if (process.env[key] !== undefined) workerEnv[key] = process.env[key];
  }

  const server = createServer(async (request, response) => {
    const pathname = String(request.url || "/").split("?")[0];

    if (pathname === "/healthz") {
      try {
        await pool.query("SELECT 1");
        response.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store"
        });
        response.end(JSON.stringify({ ok: true, service: "mosaferan-node", database: "ok" }));
      } catch {
        response.writeHead(503, { "Content-Type": "application/json; charset=utf-8" });
        response.end(JSON.stringify({ ok: false, service: "mosaferan-node", database: "unavailable" }));
      }
      return;
    }

    try {
      const body = ["GET", "HEAD"].includes(String(request.method || "GET").toUpperCase())
        ? null
        : await readRequestBody(request);

      const protocolHeader = request.headers["x-forwarded-proto"];
      const protocol = (Array.isArray(protocolHeader) ? protocolHeader[0] : protocolHeader || "http")
        .split(",")[0].trim();
      const hostHeader = request.headers["x-forwarded-host"] || request.headers.host || "localhost";
      const host = (Array.isArray(hostHeader) ? hostHeader[0] : hostHeader).split(",")[0].trim();
      const requestUrl = protocol + "://" + host + (request.url || "/");

      const webRequest = new Request(requestUrl, {
        method: request.method,
        headers: requestHeadersToWeb(request.headers),
        ...(body ? { body } : {})
      });

      const webResponse = await worker.fetch(webRequest, workerEnv);
      await sendWebResponse(response, webResponse, request.method);
    } catch (error) {
      const status = Number(error?.statusCode) || 500;
      console.error("Request failed:", String(error?.name || "Error"));
      if (!response.headersSent) {
        response.writeHead(status, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "Connection": status === 413 ? "close" : "keep-alive"
        });
      }
      response.end(JSON.stringify({
        ok: false,
        message: status === 413
          ? "حجم درخواست بیش از حد مجاز است."
          : "خطای داخلی سرور رخ داد. لطفاً دوباره تلاش کنید."
      }));
    }
  });

  server.requestTimeout = 120000;
  server.headersTimeout = 30000;
  server.keepAliveTimeout = 5000;

  server.listen(PORT, HOST, () => {
    console.log("Mosaferan Node.js server listening on " + HOST + ":" + PORT);
  });

  const shutdown = async () => {
    server.close(async () => {
      await pool.end();
      process.exit(0);
    });
  };

  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

main().catch(error => {
  console.error("Mosaferan startup failed:", String(error?.message || error?.name || "Error"));
  process.exit(1);
});
