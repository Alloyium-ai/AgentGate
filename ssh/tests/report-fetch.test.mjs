// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import assert from "node:assert/strict";
import test from "node:test";
import { EventEmitter } from "node:events";
import http from "node:http";
import { syncBuiltinESMExports } from "node:module";

test("the jitless transport sends a single POST with no client headers", async () => {
  const saved = { request: http.request, launch: process.env.CI_CHECK_ID };
  const launch = "a".repeat(32);
  const path = "/oneshot/" + launch + "/v1/chat/completions";
  const url = "http://10.10.10.10:8080" + path;
  let calls = 0;
  try {
    http.request = (options, callback) => {
      calls++;
      assert.equal(options.host, "10.10.10.10");
      assert.equal(options.port, 8080);
      assert.equal(options.path, path);
      assert.deepEqual(options.headers, { "Content-Length": 2, "Content-Type": "application/json" });
      const outgoing = new EventEmitter();
      outgoing.setTimeout = () => {};
      outgoing.end = (body) => {
        assert.equal(body.toString(), "{}");
        const res = Object.assign(new EventEmitter(), {
          statusCode: 200, complete: true, headers: { "content-type": "text/event-stream" },
        });
        callback(res);
        res.emit("data", Buffer.from("data: [DONE]\n\n"));
        res.emit("end");
      };
      return outgoing;
    };
    syncBuiltinESMExports();
    process.env.CI_CHECK_ID = launch;
    await import("../report-fetch.mjs");
    const transport = globalThis.fetch;
    globalThis.fetch = () => { throw new Error("unexpected transport change"); };
    assert.equal(globalThis.fetch, transport);
    const init = { method: "POST", body: "{}", headers: { Authorization: "discard-me" } };
    await assert.rejects(fetch(url + "?x=1", init));
    await assert.rejects(fetch(url));
    const first = fetch(url, init);
    await assert.rejects(fetch(url, init));
    assert.equal(await (await first).text(), "data: [DONE]\n\n");
    assert.equal(calls, 1);
  } finally {
    http.request = saved.request;
    syncBuiltinESMExports();
    if (saved.launch === undefined) delete process.env.CI_CHECK_ID;
    else process.env.CI_CHECK_ID = saved.launch;
  }
});
