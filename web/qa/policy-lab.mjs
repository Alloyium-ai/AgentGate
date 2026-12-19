// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
// One disposable local Community instance for interactive policy evaluation.
import { spawn } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { localCommunity } from "./loopback.mjs";

if (!process.stdout.isTTY) {
  console.error("Run make policy-lab in a private terminal to see the temporary password.");
  process.exit(1);
}
process.umask(0o077);
const build = fileURLToPath(new URL("../../build/lab/", import.meta.url));
const interrupted = Promise.race(["SIGINT", "SIGTERM", "SIGHUP"].map(signal => once(process, signal)));
let lab;
try {
  lab = await localCommunity({
    binary: join(build, "community"),
    web: join(build, "web"),
    httpsPort: 19443,
    name: "Policy Lab",
  });
  const cli = async (args, input) => {
    const child = spawn(join(build, "agentgate"), ["-q", ...args], {
      // Never inherit real API tokens, service URLs or saved contexts.
      env: { HOME: lab.base, AGENTGATE_CONFIG_DIR: join(lab.base, "cli") },
      stdio: ["pipe", "ignore", "inherit"],
    });
    const ended = once(child, "close");
    child.stdin.end(input);
    const [code] = await ended;
    if (code !== 0) throw new Error("The example profile could not be prepared.");
  };
  const credentials = ["--username", "operator", "--password-stdin"];
  await cli(["login", lab.origin, "--ca-file", lab.cert, ...credentials], lab.password + "\n");
  await cli(["profile", "new", "build-agent", "--reason", "Evaluate a sample SSH and Docker access profile"]);
  await cli(["logout", "--revoke", ...credentials], lab.password + "\n");
  console.log(`
AgentGate policy lab
${lab.origin}/#/profiles/build-agent

Compare the browser's certificate SHA-256 fingerprint before signing in.
${new X509Certificate(lab.certificate).fingerprint256}

Username   operator
Password   ${lab.password}

Select Test access or stage a change and compare the two versions.
This lab is temporary. Export your policy JSON before pressing Ctrl+C.
`);
  await Promise.race([interrupted, lab.exited.then(() => { throw new Error("Community stopped."); })]);
} catch (error) {
  console.error(error.code === "EADDRINUSE" ? "The local policy lab port is already in use." : error.message);
  process.exitCode = 1;
} finally {
  await lab?.close();
}
