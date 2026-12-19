// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
// Under --jitless the built-in HTTP fetch parser requires unavailable
// WebAssembly. Support exactly the one local inference POST using node:http.
// No redirects, ambient auth, caller headers, URL overrides or retries.
import { request } from "node:http";

const launch = process.env.CI_CHECK_ID;
if (!/^[0-9a-f]{32}$/.test(launch ?? "")) throw new Error("Missing launch binding");
const path = "/oneshot/" + launch + "/v1/chat/completions";
const endpoint = "http://10.10.10.10:8080" + path;
let spent = false;

async function reportFetch(resource, init) {
  const req = new Request(resource, init);
  if (spent || req.url !== endpoint || req.method !== "POST" || req.signal.aborted)
    throw new Error("Request outside the report contract");
  spent = true;
  const payload = Buffer.from(await req.arrayBuffer());
  if (!payload.length || payload.length > 32768) throw new Error("Invalid report size");
  return new Promise((resolve, reject) => {
    const call = request(
      {
        host: "10.10.10.10",
        port: 8080,
        family: 4,
        path,
        method: "POST",
        signal: req.signal,
        agent: false,
        headers: { "Content-Type": "application/json", "Content-Length": payload.length },
      },
      (res) => {
        let size = 0;
        const chunks = [];
        res.on("error", reject);
        res.on("data", (chunk) => {
          size += chunk.length;
          if (size > 4096) res.destroy(new Error("Oversized report"));
          else chunks.push(chunk);
        });
        res.on("end", () => {
          if (res.statusCode !== 200 || res.headers["content-type"] !== "text/event-stream" || !res.complete)
            return reject(new Error("Report unavailable"));
          resolve(new Response(Buffer.concat(chunks), { headers: { "Content-Type": "text/event-stream" } }));
        });
      },
    );
    call.on("error", reject);
    call.setTimeout(45000, () => call.destroy(new Error("Report timed out")));
    call.end(payload);
  });
}

// Pi sets a bundled WebAssembly-based fetch at startup. Keep this isolated
// process on the bounded transport for its entire lifetime.
Object.defineProperty(globalThis, "fetch", {
  configurable: false,
  get: () => reportFetch,
  set() {},
});
