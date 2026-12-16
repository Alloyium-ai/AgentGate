// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
// Exercise the built UI against a fresh Community process and signed SQLite
// state. The TLS front and test OIDC issuer both use loopback. No mock API or VM.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { createInterface } from "node:readline";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { chromium } from "playwright";

const root = fileURLToPath(new URL("../../", import.meta.url));
const binary = resolve(process.env.QA_COMMUNITY || join(root, "build/community"));
const issuerBinary = resolve(process.env.QA_ISSUER || join(root, "build/browser-issuer"));
const output = process.env.QA_OUTPUT;
assert(output, "Set QA_OUTPUT to an owned artifact directory.");
await mkdir(output, { recursive: true });
const base = await mkdtemp(join(tmpdir(), "agentgate-ui-"));
const env = {
  ...process.env,
  AGENTGATE_STATE_DIR: join(base, "state"),
  AGENTGATE_TRUST_DIR: join(base, "trust"),
  AGENTGATE_WEB_DIR: resolve(process.env.QA_WEB_DIR || join(root, "web/dist")),
};
const host = "127.0.0.1";
const listen = async (server) => {
  server.listen(0, host);
  await once(server, "listening");
  return server.address().port;
};
let front, child, browser, page, issuer;
const stop = async () => {
  if (child?.pid && child.exitCode === null && child.signalCode === null) {
    const ended = once(child, "exit");
    child.kill();
    await ended;
  }
};
const pinKey = (cert) =>
  createHash("sha256")
    .update(new X509Certificate(cert).publicKey.export({ format: "der", type: "spki" }))
    .digest("base64");
const password = randomBytes(24).toString("base64url");
const errors = [];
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
  const pin = pinKey(certificate);
  const reserve = net.createServer();
  const port = await listen(reserve);
  front = https.createServer({ key: await readFile(key), cert: certificate }, (req, res) => {
    const upstream = http.request({ host, port, method: req.method, path: req.url, headers: req.headers }, (r) => {
      res.writeHead(r.statusCode, r.headers);
      r.pipe(res);
    });
    upstream.on("error", () => {
      res.writeHead(502);
      res.end();
    });
    res.on("close", () => upstream.destroy());
    req.pipe(upstream);
  });
  const origin = "https://" + host + ":" + (await listen(front));
  issuer = spawn(issuerBinary, [new URL(origin).port], { stdio: ["pipe", "pipe", "inherit"] });
  const lines = createInterface({ input: issuer.stdout });
  const [line] = await Promise.race([
    once(lines, "line"),
    once(issuer, "exit").then(() => {
      throw Error("Issuer failed to start");
    }),
  ]);
  const provider = JSON.parse(line);
  lines.close();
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
    input: JSON.stringify({ username: "operator", name: "Alex Morgan", password }),
  });
  reserve.close();
  const start = async () => {
    child = spawn(binary, ["serve"], { env, stdio: ["ignore", "ignore", "inherit"] });
    for (let n = 0; n < 100; n++) {
      if (child.exitCode !== null) throw Error("Community exited during startup");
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
  browser = await chromium.launch({
    executablePath: process.env.QA_CHROMIUM || undefined,
    args: ["--ignore-certificate-errors-spki-list=" + pin + "," + pinKey(provider.cert)],
  });
  page = await browser.newPage({ viewport: { width: 1440, height: 960 } });
  page.setDefaultTimeout(12000);
  page.on("pageerror", (err) => errors.push(err.message));
  page.on("console", (msg) => {
    if (msg.type() === "error" && !/Failed to load resource/.test(msg.text())) errors.push(msg.text());
  });
  const button = (name) => page.getByRole("button", { name, exact: true });
  const field = (name) => page.getByLabel(name, { exact: true });
  const shot = async (name) => {
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: join(output, name + ".png") });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "Overflow on " + name);
  };
  const go = async (path) => page.goto(origin + "/#/" + path);
  const dialog = page.getByRole("dialog");
  await go("overview");
  await field("Username").waitFor();
  await shot("sign-in");
  await field("Username").fill("operator");
  await field("Password").fill(password);
  await button("Sign in with a local account").click();
  await page.getByText("Set up your first launch").waitFor();
  await shot("overview");
  await go("profiles");
  await page.getByRole("heading", { name: "locked-down" }).waitFor();
  await shot("presets");
  await button("Import JSON").click();
  await field("Profile name").fill("build-agent");
  await field("Reason").fill("Isolate build jobs from the corporate network");
  await field("SSH policy JSON").fill('{"version":"agentgate.poc.v2","web":{},"web":{}}');
  await button("Create version 1").click();
  await page.getByText("Duplicate policy field web").waitFor();
  const fixture = join(root, "poc/ssh-diagnostic/policy.full.example.json");
  await field("Policy file").setInputFiles(fixture);
  await button("Create version 1").click();
  await button("Export v1 JSON").waitFor();
  await button("Test access").click();
  await button("Evaluate").click();
  await dialog.getByText("Allowed", { exact: true }).waitFor();
  await dialog.getByText("public-tcp-80", { exact: true }).waitFor();
  await button("Private IP").click();
  assert.equal(await dialog.locator(".access-decision").count(), 0);
  await button("Evaluate").click();
  await dialog.getByText("pilot-lan-boundary", { exact: true }).waitFor();
  await field("IP address").fill("example.com");
  await button("Evaluate").click();
  await dialog.getByText(/literal IPv4 or IPv6/).waitFor();
  await dialog.getByRole("button", { name: "Files", exact: true }).click();
  await dialog.getByRole("button", { name: "Protected file", exact: true }).click();
  await button("Evaluate").click();
  await dialog.getByText("Denied", { exact: true }).waitFor();
  await dialog.getByText(/deny-\d+ · \/etc\/shadow/).waitFor();
  await button("Workspace").click();
  await button("Evaluate").click();
  await dialog.getByText("Allowed", { exact: true }).waitFor();
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "hidden" });
  const download = page.waitForEvent("download");
  await button("Export v1 JSON").click();
  assert.deepEqual(
    JSON.parse(await readFile(await (await download).path(), "utf8")),
    JSON.parse(await readFile(fixture, "utf8")),
  );
  await field("Private IPv4 address").fill("8.8.8.8");
  assert(await button("Stage task board").isDisabled());
  await field("Private IPv4 address").fill("172.17.0.1");
  await field("TCP port").fill("18080");
  await field("Task ID").fill("2");
  await button("Stage task board").click();
  await field("Reason").fill("Match the target bridge");
  await button("Preview (dry run)").click();
  await page.locator(".preview").getByText("172.17.0.1:18080 · task 2").waitFor();
  await button("Test staged changes").click();
  await field("IP address").fill("172.17.0.1");
  await field("Port").fill("18080");
  await button("Compare results").click();
  await dialog.getByText("taskboard-exact", { exact: true }).waitFor();
  assert.deepEqual(await dialog.locator(".access-decision .badge").allTextContents(), ["Denied", "Allowed"]);
  await button("Close dialog").click();
  await button("Unstage change 1").click();
  assert.equal(await field("Private IPv4 address").inputValue(), "10.10.10.10");
  await button("Stage deny http").click();
  await page.getByRole("textbox", { name: "Reason", exact: true }).fill("Require encrypted web access");
  await button("Preview (dry run)").click();
  await page.locator(".preview").waitFor();
  await button("Test staged changes").click();
  await button("Compare results").click();
  await dialog.getByText("default-deny", { exact: true }).waitFor();
  assert.deepEqual(await dialog.locator(".access-decision .badge").allTextContents(), ["Allowed", "Denied"]);
  await shot("evaluate");
  await page.setViewportSize({ width: 390, height: 844 });
  await shot("evaluate-mobile");
  assert(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth), "Evaluation overflows the dialog");
  await page.setViewportSize({ width: 1440, height: 960 });
  await button("Close dialog").click();
  await button("Unstage change 1").click();
  assert(await button("Apply as version 2").isDisabled());
  assert.equal(await page.locator(".preview").count(), 0);
  await button("Stage deny http").click();
  await button("Preview (dry run)").click();
  await button("Apply as version 2").click();
  await button("Export v2 JSON").waitFor();
  await page.reload();
  await button("Launch with v2").waitFor();
  await button("Test access").click();
  await button("Evaluate").click();
  await dialog.getByText("Denied", { exact: true }).waitFor();
  await dialog.getByText("Saved v2", { exact: true }).waitFor();
  await button("Close dialog").click();
  await shot("profile");
  await button("Launch with v2").click();
  await page.getByText("build-agent v2", { exact: true }).waitFor();
  await page.getByRole("option", { name: /build-agent/ }).first().waitFor({ state: "attached" });
  await page.getByRole("option", { name: /^v2 ·/ }).waitFor({ state: "attached" });
  assert.equal(await page.getByRole("combobox", { name: "Profile", exact: true }).inputValue(), "build-agent");
  assert.equal(await page.getByRole("combobox", { name: "Version", exact: true }).inputValue(), "2");
  await go("profiles");
  await page.getByRole("button", { name: "build-agent", exact: true }).waitFor();
  await shot("profiles");
  // The appliance's default network-only policy can be edited and exported.
  // It cannot be handed off to a v2 launch.
  await button("Import JSON").click();
  await field("Profile name").fill("ssh-only");
  await field("Reason").fill("Keep the standalone network guard");
  const network = join(root, "poc/ssh-diagnostic/policy.example.json");
  await field("Policy file").setInputFiles(network);
  await button("Create version 1").click();
  await page.getByText("Network only · upgrade required for launch").waitFor();
  assert.equal(await button("Launch with v1").count(), 0);
  const exported = page.waitForEvent("download");
  await button("Export v1 JSON").click();
  assert.deepEqual(
    JSON.parse(await readFile(await (await exported).path(), "utf8")),
    JSON.parse(await readFile(network, "utf8")),
  );
  await go("policy-builder");
  await field("Policy name").fill("Build worker");
  await field("Description").fill("Read build inputs in a fixed workspace");
  await field("Draft reason").fill("Review access before qualification");
  await button("Set the required baseline version").click();
  await page.waitForFunction(() => document.activeElement?.id === "policy.lifecycle.baseline_version");
  await field("policy.lifecycle.baseline_version").fill("build-baseline");
  await page.locator('[data-section="lifecycle"] > summary').click();
  const files = page.locator('[data-section="files"]');
  await files.getByRole("button", { name: "Add rule" }).click();
  await field("policy.files.rules.0.id").fill("input-read");
  await field("policy.files.rules.0.selector.path").fill("/work/input");
  await field("policy.files.rules.0.operations: read").check();
  await field("policy.files.rules.0.effect").selectOption("allow");
  await shot("builder");
  await button("Save full contract draft").click();
  await button("Submit for approval").click();
  await field("Decision reason").fill("Review the exact version");
  await field("I reviewed the exact version and rights.").check();
  await button("Confirm decision").click();
  await dialog.waitFor({ state: "hidden" });
  await button("Approve this version").waitFor();
  assert(await button("Approve this version").isDisabled());
  await go("users");
  await button("New user").click();
  await field("Username").fill("reviewer");
  await field("Display name").fill("Sam Rivera");
  await dialog.getByRole("checkbox", { name: /launcher/ }).check();
  await dialog.getByRole("checkbox", { name: /viewer/ }).uncheck();
  await dialog.getByLabel("Password").fill(randomBytes(24).toString("base64url"));
  await field("Reason").fill("Plan builds on assigned hosts");
  await button("Save user").click();
  await page.getByRole("cell", { name: "launcher", exact: true }).waitFor();
  await go("identities");
  await button("Plan single sign-on").click();
  await field("OIDC issuer").fill(provider.url);
  await field("Public client ID").fill(provider.client);
  await field("Provider group").fill("viewers");
  await field("Test group membership").fill("viewers");
  await page.getByText("Matched roles · viewer").waitFor();
  const fragment = JSON.parse(await dialog.locator("pre").innerText());
  assert.deepEqual(fragment, {
    auth_mode: "both",
    oidc_issuer: provider.url,
    oidc_client_id: provider.client,
    group_roles: { viewers: ["viewer"] },
  });
  await button("Close draft").click();
  await button("Link accounts").click();
  await field("Account subjects").fill("local:reviewer\noidc:reviewer");
  await field("Reason").fill("Same person in both directories");
  await button("Link identities").click();
  await button("Unlink oidc:reviewer").waitFor();
  await shot("identity");
  await button("Unlink oidc:reviewer").click();
  await dialog.getByLabel(/Type .* to confirm/).fill("oidc:reviewer");
  await field("Reason").fill("Remove retired directory subject");
  await button("Unlink account").click();
  await page.getByText("Account unlinked.").waitFor();
  await page.getByText("No linked identities").waitFor();
  await button("Go to page").click();
  await field("Find a page").fill("audit");
  await field("Find a page").press("Enter");
  await page.getByPlaceholder("Filter by action").fill("identity.unlinked");
  await button("Apply filters").click();
  await page.getByText("identity · unlinked", { exact: true }).first().waitFor();
  await shot("audit");
  await page.setViewportSize({ width: 390, height: 844 });
  for (const route of [
    "overview",
    "profiles",
    "profiles/build-agent",
    "policy-builder",
    "identities",
    "users",
    "audit",
    "launch",
    "targets",
    "launches",
    "policies",
  ]) {
    await go(route);
    await page.locator("#main-content h1").first().waitFor();
    await page.locator(".loading").first().waitFor({ state: "hidden" });
    await shot("mobile-" + route.replace("/", "-"));
  }
  await button("Open navigation").click();
  await button("Close menu").waitFor();
  await page.keyboard.press("Escape");
  await button("Open navigation").waitFor();
  assert(await button("Open navigation").evaluate((el) => el === document.activeElement));
  await button("Sign out").click();
  await field("Username").waitFor();
  // A deployment administrator applies the actual browser-generated fragment
  // to signed configuration. The client secret never enters a browser form.
  await stop();
  const existing = JSON.parse(await readFile(settings, "utf8"));
  await writeFile(settings, JSON.stringify({ ...existing, ...fragment }));
  env.OIDC_CLIENT_SECRET_FILE = join(base, "oidc.secret");
  env.SSL_CERT_FILE = join(base, "issuer.pem");
  await writeFile(env.OIDC_CLIENT_SECRET_FILE, provider.secret, { mode: 0o600 });
  await writeFile(env.SSL_CERT_FILE, provider.cert);
  execFileSync(binary, ["config", settings, String(initial.revision), "Enable the local OIDC test issuer"], {
    env,
  });
  await start();
  await page.setViewportSize({ width: 1440, height: 960 });
  await page.reload(); // Read sign-in options from the new process.
  const login = page.getByRole("link", { name: "Continue with single sign-on" });
  await login.waitFor();
  await shot("sign-in-sso");
  await login.click();
  await button("Sign in with an unknown group").click();
  await page.getByText(/provider groups do not grant access/).waitFor();
  await login.click();
  await button("Sign in as Synthetic Viewer").click();
  await page.getByText("Synthetic viewer", { exact: true }).waitFor();
  await page.getByRole("heading", { name: "Overview" }).waitFor();
  assert.equal(await page.getByRole("link", { name: "Identity & SSO" }).count(), 0);
  assert.equal(await page.getByRole("link", { name: "Launch agent" }).count(), 0);
  await go("profiles");
  assert(await button("New profile").isDisabled());
  await button("Sign out").click();
  await login.waitFor();
  assert.deepEqual(errors, []);
  console.log(
    "PASS Community over HTTPS: signed state, session, SSH import/export, simulation, dry-run comparison, persistence, launch handoff, draft submission, roles, identity links, audit, mobile, signed OIDC rollout, group denial, viewer sign-in, sign out",
  );
} catch (error) {
  if (page && !page.isClosed()) {
    console.error(await page.getByRole("alert").allTextContents(), errors);
    await page.screenshot({ path: join(output, "community-failure.png") }).catch(() => {});
  }
  throw error;
} finally {
  await browser?.close();
  await stop();
  issuer?.stdin.end();
  front?.close();
  await rm(base, { recursive: true, force: true });
}
