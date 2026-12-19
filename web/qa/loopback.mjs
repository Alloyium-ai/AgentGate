// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
// Local development and QA only. Both listeners are IPv4 loopback and all
// account, signing key and database state belongs to this invocation.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const host = "127.0.0.1";
const listen = async (server, port = 0) => {
  server.listen(port, host);
  await once(server, "listening");
  return server.address().port;
};

export async function localCommunity({ binary, web, httpsPort = 0, name = "Alex Morgan", modelPort }) {
  const base = await mkdtemp(join(tmpdir(), "agentgate-ui-"));
  const env = {
    HOME: base,
    TMPDIR: base,
    AGENTGATE_STATE_DIR: join(base, "state"),
    AGENTGATE_TRUST_DIR: join(base, "trust"),
    AGENTGATE_WEB_DIR: web,
  };
  if (Number.isInteger(modelPort) && modelPort > 0 && modelPort < 65536) {
    env.AGENTGATE_AI_BASE_URL = "http://" + host + ":" + modelPort + "/v1";
    env.AGENTGATE_AI_MODEL = "browser-test";
  }
  const password = randomBytes(24).toString("base64url");
  const reserve = net.createServer();
  let front, child;
  const stop = async () => {
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const ended = once(child, "exit");
      child.kill();
      await ended;
    }
  };
  const close = async () => {
    if (reserve.listening) reserve.close();
    if (front?.listening) {
      front.close();
      front.closeAllConnections();
    }
    await stop();
    await rm(base, { recursive: true, force: true });
  };
  try {
    const key = join(base, "key"),
      cert = join(base, "cert");
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        key,
        "-out",
        cert,
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=IP:" + host,
        "-days",
        "1",
      ],
      { stdio: "ignore" },
    );
    const certificate = await readFile(cert);
    const port = await listen(reserve);
    front = https.createServer({ key: await readFile(key), cert: certificate }, (req, res) => {
      if (req.headers.host !== req.socket.localAddress + ":" + req.socket.localPort ||
          !req.url.startsWith("/") || !child?.pid || child.exitCode !== null || child.signalCode !== null) {
        res.writeHead(400).end();
        return;
      }
      const upstream = http.request({ host, port, method: req.method, path: req.url, headers: req.headers }, (r) => {
        res.writeHead(r.statusCode, r.headers);
        r.pipe(res);
      });
      upstream.on("error", () => {
        if (!res.headersSent) res.writeHead(502);
        res.end();
      });
      res.on("close", () => upstream.destroy());
      req.pipe(upstream);
    });
    const origin = "https://" + host + ":" + (await listen(front, httpsPort));
    const settings = join(base, "settings.json");
    await writeFile(
      settings,
      JSON.stringify({
        schema: "agentgate.community.settings.v1",
        public_url: origin,
        listen: host + ":" + port,
        session_seconds: 1800,
        auth_mode: "local",
        group_roles: {},
      }),
    );
    const initial = JSON.parse(execFileSync(binary, ["init", settings], { env }));
    execFileSync(binary, ["first-admin"], {
      env,
      input: JSON.stringify({ username: "operator", name, password }),
    });
    await new Promise((resolve) => reserve.close(resolve));
    const start = async () => {
      child = spawn(binary, ["serve"], { env, stdio: ["ignore", "ignore", "inherit"] });
      for (let n = 0; n < 100; n++) {
        if (child.exitCode !== null || child.signalCode !== null) throw Error("Community exited during startup");
        if (
          await fetch("http://" + host + ":" + port + "/healthz").then(
            (r) => r.ok,
            () => false,
          )
        )
          return;
        await sleep(100);
      }
      throw Error("Community did not become healthy");
    };
    await start();
    return {
      base, env, origin, settings, initial, cert, certificate, password, start, stop, close,
      exited: once(child, "exit"),
    };
  } catch (error) {
    await close();
    throw error;
  }
}
