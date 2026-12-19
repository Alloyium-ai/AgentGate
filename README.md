# AgentGate

[![Verify](https://github.com/Alloyium-ai/AgentGate/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/Alloyium-ai/AgentGate/actions/workflows/verify.yml)
[Quickstart](#try-a-policy-locally) · [UI](docs/UI.md) · [CLI](docs/CLI.md) · [API](docs/PROVISIONING.md) · [Architecture](docs/ARCHITECTURE.md) · [Contributing](CONTRIBUTING.md)

**AgentGate Community** is a self-hosted control plane for coding agents. Define what an agent can reach, compare a proposed policy with the current version, and trace an approved launch back to its reviewer, target and evidence.

> **Experimental source preview.** You can explore the policy editor locally without running a workload. Guarded execution requires a dedicated, disposable Linux guest. Read the [qualification limits](#status-and-verification) before enrolling a host.

![Test access compares the saved and proposed decisions for a network request](docs/images/test-access.png)

## Try a policy locally

Use a private terminal on Linux x86-64 with Git, Make, Go 1.26.x, Node.js 24, npm and OpenSSL. The first build downloads dependencies. The lab runs as your normal user and needs no Docker daemon, fleet account, model key or execution host.

```sh
git clone https://github.com/Alloyium-ai/AgentGate.git
cd AgentGate
make policy-lab
```

1. Keep the terminal open. On the same machine, open [the build-agent profile](https://127.0.0.1:19443/#/profiles/build-agent).
2. Compare the browser certificate's SHA-256 fingerprint with the terminal. Continue only if they match. Sign in as `operator` with the temporary password printed there.
3. Choose **Test access → Network → HTTP** and select **Evaluate**. The saved policy allows TCP port 80. The evaluator checks the rules locally without connecting to the destination.
4. Close the test. Choose **Change access → Network → Stage deny http**. Enter a reason and select **Preview (dry run)**.
5. Choose **Test staged changes → HTTP → Compare results**. The proposed policy denies port 80. Try **HTTPS** to see that port 443 remains allowed.

The lab binds to loopback and keeps its signed SQLite state in a temporary directory. To keep a change, apply it and select **Export vN JSON** before pressing Ctrl+C. The next run starts fresh. If port `19443` is busy, stop your previous lab first. See [lab setup](docs/DEVELOPMENT.md#local-policy-lab) for dependency and browser checks.

## Choose a workflow

| Goal | Starting point |
| --- | --- |
| Reuse a policy | In [Access profiles](docs/UI.md), import SSH JSON or start from a preset. Preview the diff and save a new immutable version. The v1 policy schema covers networking. The v2 schema adds filesystem, executable and process controls. |
| Review a launch | In **Overview → Needs attention**, check the exact profile version, host key, target, mounts, secrets and lifetime. Follow the launch through its [evidence receipt](docs/PROVISIONING.md#evidence-receipt). |
| Automate the same review | Use the [CLI](docs/CLI.md) or [REST API](docs/PROVISIONING.md). The service enforces roles and approval rules for both. |
| Manage identities | Start with local users. Optionally [configure OIDC](docs/ENTERPRISE.md#set-up-single-sign-on-in-community), preview group mappings and audit account links. |
| Use the assistant | Press **Ctrl .** and try `/demo` for a simulation. **Launch a demo agent** can submit a real job immediately on an enabled target. Review [the shortcuts and model data flows](docs/ASSISTANT.md) first. |
| Draft a broader policy | The [policy builder](docs/UI.md) accepts guided rules and JSON/YAML. Draft submission is available. Full-policy approval, publication and workload admission remain blocked pending qualification. |

![AgentGate overview with launches and items awaiting review](docs/images/overview.png)

## From policy to execution

The React UI and CLI talk to the Go Community service. SQLite stores policy versions, identities, decisions and audit records. A separate trust store pins configuration and authority. Each enrolled target runs `agentgate-hostd`. A [per-launch broker](docs/BROKER.md) can mediate access to selected upstream services. See the [trust boundaries](docs/ARCHITECTURE.md).

- **Persistent control plane.** The [provisioning walkthrough](poc/ssh-diagnostic/README.md#quickstart-provision-grant-launch-control-plane) covers enrollment, independent host key approval, profile selection, launch review and teardown. Verify the key on the guest console. Use reviewed image digests and synthetic data in an isolated lab.
- **Standalone SSH experiment.** The [appliance guide](poc/ssh-diagnostic/README.md) describes a non-interactive command in a fresh Docker target with a 25-second cutoff. The [SSH ingress and read-only bridge](ssh/README.md) limit the taskboard request to one task and keep its upstream token outside the target. Installing an [exported policy](docs/UI.md#move-a-policy-between-ssh-and-the-browser) is an explicit operator step.
- **One-Shot reports.** An operator can enable a fixed [CI report](docs/ASSISTANT.md#run-a-one-shot-ci-report). Integration with a shared [One-Shot dispatcher](docs/ONESHOT-QUEUE.md) is a proposal.

## Status and verification

| Evidence | What it establishes |
| --- | --- |
| [Continuous integration](.github/workflows/verify.yml) | Source and license consistency, builds, race tests, offline fixtures, and real Community browser flows with disposable HTTPS, SQLite and a local OIDC issuer. The image build compiles BPF objects without loading them. |
| [Disposable guest results](docs/QUALIFICATION.md#disposable-guest-results) | Earlier checks covered selected Linux 6.8 BPF LSM decisions, SSH and reviewed Docker launches on the documented revision. Those results apply only to the tested build and configuration. |
| [Independent VM checks](docs/HOST-ATTESTATION.md) | The verifier checks boot inputs. The host reports runtime decisions separately and retains `kernel_verified: false`. Missing evidence needs investigation. |
| Outstanding | The release control image, credential broker and real upstream still need an end-to-end run together on a supported guest. General agent and model-turn qualification remains open. |

The SSH experiment has no syscall filter. The older inspection path checks writes to existing files and new IPv4 TCP connections only. It lacks full filesystem, execution, IPv6 and UDP coverage and immediate revocation for existing descriptors and connections.

Kernel experiments require a fresh, owned, disposable x86-64 guest with BPF LSM, BTF, cgroup v2 and the documented disposable marker. Follow the [guest verification guide](poc/ssh-diagnostic/README.md#verify-the-guest-kernel). Keep production systems and credentials out of the lab.

## Build and contribute

From a Git checkout with Node 24, Make and Go 1.26.x, verify the inventory and build local binaries.

```sh
make verify
make agentgate
(cd build && sha256sum --check SHA256SUMS)
```

`build/agentgate` is the CLI. `build/community` is the service. The set also includes the host daemon, broker and broker service unit. This preview provides source and build recipes. It does not publish an image or authorize a deployment.

See [development and Docker tests](docs/DEVELOPMENT.md), [contribution terms](CONTRIBUTING.md), [agent instructions](AGENTS.md) and [private reporting guidance](SECURITY.md).

## Licensing and provenance

[Apache-2.0](LICENSE) covers first-party user-space code, GPL-2.0-only covers BPF programs and [CC BY 4.0](LICENSE-DOCS) covers documentation. See the [component map](COMPONENT-LICENSES.json), [license guide](docs/LICENSING.md) and [notices](docs/NOTICE.md).

The [source manifest](SOURCE-MANIFEST.json) records content hashes. The [CycloneDX inventory](SBOM.cdx.json) covers Go build and test dependencies and the npm lock. Suppliers retain their own [terms](DEPENDENCY-LICENSES.json) and [notices](DEPENDENCY-NOTICES/).
