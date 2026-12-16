// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import assert from "node:assert/strict";
import http from "node:http";
import { readFile } from "node:fs/promises";
import { once } from "node:events";

// Stub only the language model. The browser uses the production UI and
// the real HTTP service, policy engine, audit log, and session checks.
export async function assistantFixture() {
  const gateway = http.createServer(async (req, res) => {
    if (req.url !== "/v1/chat/completions" || req.method !== "POST") {
      res.writeHead(404).end();
      return;
    }
    let text = "";
    for await (const chunk of req) text += chunk;
    const chat = JSON.parse(text);
    const { message } = JSON.parse(chat.messages[1].content);
    const profile = "build-agent";
    const intent = message.includes("Added CSV export")
      ? {
          tool: "answer",
          text: "- Export filtered reports as CSV.\n- Open empty projects without a crash.\n- Load dashboards twice as fast.",
        }
      : message.includes("Block HTTP")
        ? {
            tool: "edit_profile",
            profile,
            edits: [{ action: "deny-web", values: ["http"] }],
            attempt: { operation: "connect", target: "1.1.1.1", protocol: "tcp", port: 80 },
          }
        : message.includes("copy")
          ? {
              tool: "create_profile",
              name: "copy-build",
              profile,
              edits: [{ action: "deny-web", values: ["http"] }],
            }
          : message.includes("token")
            ? { tool: "issue_token", name: "build-reviewer", values: ["viewer"] }
            : message.includes("contract")
              ? {
                  tool: "build_policy",
                  name: "Builder review",
                  text: "baseline-1",
                  edits: [{ action: "read", values: ["/work/input"] }],
                }
              : message.includes("deploy")
                ? { tool: "launch", workload: "xyz", profile }
                : { tool: "evaluate", profile, attempt: { operation: "read", target: "/etc/shadow" } };
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(intent) }, finish_reason: "stop" }] }));
  });
  gateway.listen(0, "127.0.0.1");
  await once(gateway, "listening");
  return gateway;
}
export async function testAssistant(page, shot) {
  const field = (name) => page.getByLabel(name, { exact: true });
  const button = (name) => page.getByRole("button", { name, exact: true });
  const enter = async (msg) => {
    await field("Message AgentGate").fill(msg);
    await field("Message AgentGate").press("Enter");
  };
  const last = page.locator(".ai-turn").last();
  const here = page.url();
  await field("Reason").fill("Keep this unsaved draft");
  await page.keyboard.press("Control+.");
  await field("Message AgentGate").waitFor();
  await enter("Can build-agent read /etc/shadow?");
  await last.getByText("Denied", { exact: true }).waitFor();
  await page.keyboard.press("Escape");
  assert.equal(await field("Reason").inputValue(), "Keep this unsaved draft");
  await page.getByRole("link", { name: "Assistant", exact: true }).click();
  await last.getByText("Denied", { exact: true }).waitFor();
  await button("New chat").click();
  await page.locator(".ai-mode").filter({ hasText: "AI connected" }).waitFor();
  await shot("assistant");
  await enter("i want to launch agent");
  await last.getByRole("button", { name: "Run demo" }).waitFor();
  await last.getByText(/Host deployments need an active target/).waitFor();
  await shot("launch-options");
  await enter("build-agent");
  await last.getByText("build-agent v1 selected").waitFor();
  await enter("just pick something, its a demo");
  await last.getByText("Release notes ready").waitFor();
  await last.locator(".demo-output").filter({ hasText: "Export filtered reports as CSV" }).waitFor();
  await last.getByText(/AI-generated/).waitFor();
  assert.deepEqual(await last.locator(".demo-check summary strong").allTextContents(), [
    "Allowed",
    "Allowed",
    "Denied",
    "Allowed",
  ]);
  assert.equal(await last.getByRole("button", { name: "Submit launch" }).count(), 0);
  await shot("release-notes-demo");
  const download = page.waitForEvent("download");
  await last.getByRole("button", { name: "Download", exact: true }).click();
  const file = await download;
  assert.equal(file.suggestedFilename(), "release-notes.txt");
  assert.match(await readFile(await file.path(), "utf8"), /Load dashboards twice as fast/);
  await page.setViewportSize({ width: 390, height: 844 });
  await shot("release-notes-demo-mobile");
  assert(
    await page.locator(".ai-scroll").evaluate((el) => el.scrollWidth <= el.clientWidth),
    "Demo overflow on mobile",
  );
  await page.setViewportSize({ width: 1440, height: 960 });
  await button("New chat").click();
  await page.getByRole("button", { name: /Run a demo agent/ }).click();
  await last.getByText("Release notes ready").waitFor();
  await button("New chat").click();
  await enter("password=example-only");
  await page.getByText(/removed without sending/).waitFor();
  assert.equal(await page.locator(".ai-turn").count(), 0);
  await enter("Block HTTP for build-agent and compare access to 1.1.1.1 on TCP port 80");
  await button("Apply change").waitFor();
  assert.deepEqual(await last.locator(".access-decision .badge").allTextContents(), ["Allowed", "Denied"]);
  await shot("assistant-preview");
  await page.setViewportSize({ width: 390, height: 844 });
  await shot("assistant-preview-mobile");
  assert(
    await page.locator(".ai-scroll").evaluate((el) => el.scrollWidth <= el.clientWidth),
    "Chat overflow on mobile",
  );
  await enter("cancel");
  await last.getByText(/Discarded/).waitFor();
  await button("New chat").click();
  await shot("assistant-mobile");
  await page.setViewportSize({ width: 1440, height: 960 });
  await enter("Make a copy called copy-build that blocks HTTP");
  await button("Apply change").waitFor();
  await enter("apply");
  await last.locator(".ai-status.applied").waitFor();
  await enter("/test copy-build tcp 1.1.1.1 80");
  await last.getByText("Denied", { exact: true }).waitFor();
  await enter("deploy xyz with build-agent");
  await last.getByText(/I need a registered workload/).waitFor();
  await enter("Create a viewer token named build-reviewer");
  await button("Open form").click();
  assert.equal(await page.getByRole("dialog").locator('input[value="build-reviewer"]').count(), 1);
  await page.keyboard.press("Escape");
  await enter("Create a full contract called Builder review for /work/input");
  await last.getByText("Draft a full policy").waitFor();
  await enter("open");
  await page.getByRole("dialog").getByRole("cell", { name: "files.rules.draft-files-1", exact: true }).waitFor();
  assert.equal(await field("Policy name").inputValue(), "Builder review");
  await page.keyboard.press("Escape");
  await button("New chat").click();
  await page.goto(here);
  await button("Export v1 JSON").waitFor();
}
