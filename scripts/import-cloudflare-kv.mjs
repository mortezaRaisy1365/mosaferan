import { Pool } from "pg";

const API_BASE = "https://api.cloudflare.com/client/v4";
const DEFAULT_NAMESPACE_ID = "f92e6a4d21164009b7622b8da9cdcf65";
const PAGE_SIZE = 1000;
const CONCURRENCY = 5;

const token = process.env.CLOUDFLARE_API_TOKEN;
const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
const namespaceId = process.env.CLOUDFLARE_KV_NAMESPACE_ID || DEFAULT_NAMESPACE_ID;
const databaseUrl = process.env.DATABASE_URL;

if (!token || !accountId || !databaseUrl) {
  console.error(
    "Required variables: CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, DATABASE_URL."
  );
  process.exit(1);
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function cloudflareFetch(url) {
  let lastError = null;

  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      const response = await fetch(url, {
        method: "GET",
        headers: {
          "Authorization": "Bearer " + token,
          "Accept": "application/json"
        }
      });

      if (response.status === 404) return response;

      if (response.status === 429 || response.status >= 500) {
        lastError = new Error("Cloudflare API temporarily unavailable (" + response.status + ").");
        await sleep(1000 * (attempt + 1));
        continue;
      }

      if (!response.ok) {
        throw new Error("Cloudflare API rejected the migration request (" + response.status + ").");
      }
      return response;
    } catch (error) {
      lastError = error;
      if (attempt < 4) await sleep(1000 * (attempt + 1));
    }
  }

  throw lastError || new Error("Cloudflare API request failed.");
}

async function runWithConcurrency(items, concurrency, task) {
  let nextIndex = 0;
  const results = new Array(items.length);

  const workers = Array.from(
    { length: Math.min(concurrency, items.length) },
    async () => {
      while (true) {
        const index = nextIndex++;
        if (index >= items.length) return;
        results[index] = await task(items[index]);
      }
    }
  );

  await Promise.all(workers);
  return results;
}

async function main() {
  const pool = new Pool({
    connectionString: databaseUrl,
    max: CONCURRENCY + 2,
    connectionTimeoutMillis: 10000
  });

  let imported = 0;
  let skipped = 0;
  let pages = 0;
  let cursor = null;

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

    do {
      const listUrl = new URL(
        API_BASE + "/accounts/" + encodeURIComponent(accountId) +
        "/storage/kv/namespaces/" + encodeURIComponent(namespaceId) + "/keys"
      );
      listUrl.searchParams.set("limit", String(PAGE_SIZE));
      if (cursor) listUrl.searchParams.set("cursor", cursor);

      const listResponse = await cloudflareFetch(listUrl.toString());
      const listData = await listResponse.json();

      if (!listData.success || !Array.isArray(listData.result)) {
        throw new Error("Cloudflare did not return a valid KV key page.");
      }

      pages++;
      const keys = listData.result;

      const pageResults = await runWithConcurrency(keys, CONCURRENCY, async keyInfo => {
        const keyName = String(keyInfo?.name || "");
        if (!keyName) return "skipped";

        const valueUrl = API_BASE + "/accounts/" + encodeURIComponent(accountId) +
          "/storage/kv/namespaces/" + encodeURIComponent(namespaceId) +
          "/values/" + encodeURIComponent(keyName);

        const valueResponse = await cloudflareFetch(valueUrl);
        if (valueResponse.status === 404) return "skipped";

        const bytes = Buffer.from(await valueResponse.arrayBuffer());
        const expirySeconds = Number(
          keyInfo.expiration || valueResponse.headers.get("expiration") || 0
        );
        const expiresAt = expirySeconds > 0
          ? new Date(expirySeconds * 1000)
          : null;

        if (expiresAt && expiresAt.getTime() <= Date.now()) return "skipped";

        await pool.query(
          "INSERT INTO mosaferan_kv (key, value, expires_at, updated_at) " +
          "VALUES ($1, $2, $3, NOW()) " +
          "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, " +
          "expires_at = EXCLUDED.expires_at, updated_at = NOW()",
          [keyName, bytes, expiresAt]
        );

        return "imported";
      });

      imported += pageResults.filter(result => result === "imported").length;
      skipped += pageResults.filter(result => result === "skipped").length;

      console.log(
        "KV migration page " + pages +
        ": imported " + imported +
        ", skipped " + skipped +
        ", current page " + keys.length + " keys."
      );

      cursor = listData.result_info?.cursor || null;
    } while (cursor);

    console.log(
      "KV migration finished. Imported: " + imported +
      ". Skipped (expired or removed during migration): " + skipped +
      ". Pages: " + pages + "."
    );
  } finally {
    await pool.end();
  }
}

main().catch(error => {
  console.error("KV migration failed:", String(error?.message || error?.name || "Error"));
  process.exit(1);
});
