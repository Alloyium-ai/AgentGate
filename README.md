# AgentGate

AgentGate lets a team define what a coding agent may reach, review a launch and trace the decision back to a policy version. The SSH and Docker guard is experimental. See [what passed on the disposable Linux guest](docs/QUALIFICATION.md#disposable-guest-results) and the limits of those checks.

## Start in the browser

To try the policy editor on Linux with Go 1.26, Node 24, npm, Make and OpenSSL, run this in a private terminal at the repository root.

```sh
make policy-lab
```

Open [**https://127.0.0.1:19443**](https://127.0.0.1:19443/#/profiles/build-agent) on the same machine.
Compare the temporary certificate fingerprint with the terminal, then sign in as `operator` with the printed password.
The sample **build-agent** profile is ready to [test and edit](docs/UI.md#test-a-rule-before-saving).
Export your JSON before pressing Ctrl+C. The [local lab](docs/DEVELOPMENT.md#local-policy-lab) discards its state on shutdown.

For persistent state and real targets, use the [control plane setup](poc/ssh-diagnostic/README.md#quickstart-provision-grant-launch-control-plane) and sign in at the configured HTTPS origin.

| Goal | Where to start |
| --- | --- |
| Work in natural language | [**Assistant**](docs/ASSISTANT.md) or **Ctrl .** → ask to test a rule, preview a change or deploy a workload. Type `apply` to confirm. Model access is optional. |
| Restrict an SSH or Docker workload | **Access profiles** → choose a preset or import a policy. Stage changes, review the dry run and save an immutable version. Export the base JSON or choose **Launch with vN** for a v2 profile. |
| Check a specific IP, port or file path | **Access profiles** → select a version → **Test access**. After a dry run, use [**Test staged changes**](docs/UI.md#test-a-rule-before-saving) to compare both decisions. |
| Review a launch | **Overview** → **Needs attention**. Review the exact version, target, mounts, secrets and lifetime. |
| Draft a full policy | **Policy builder** → guided rules or JSON/YAML. Drafts can be submitted for review. Approval, publication and admission remain blocked pending kernel qualification. |
| Manage access | **Local users** and **Identity & SSO**. Preview provider group mappings, link accounts and review identity events in the audit log. |

![Full policy builder with a default-deny policy and one requested read permission](docs/images/policy-builder.png)

[UI walkthrough](docs/UI.md) · [SSO setup and enterprise proposal](docs/ENTERPRISE.md) · [Provisioning API](docs/PROVISIONING.md) · [CLI](docs/CLI.md)

## Guarded SSH appliance

Start with the [guarded SSH POC](poc/ssh-diagnostic/README.md) and its [editable JSON policy](poc/ssh-diagnostic/policy.example.json).
On a supported Linux Docker/KVM host, one command provisions the guarded VM and coding container:

```sh
python3 poc/ssh-diagnostic/appliance.py start --policy ./policy.json --token-file ./taskboard.token
```

The guide explains the two protected input files, ready-to-copy SSH command, persistent state, and workload base override.

It runs authenticated coding commands in a fresh Docker target with a real BPF network guard.
The default policy allows IPv4 DNS through configured resolvers, public HTTP and HTTPS, and explicit UDP443 for QUIC.
It denies other endpoints and IPv6. An independent kernel boundary blocks LAN access except the exact taskboard TCP endpoint.
The one-task bridge keeps its upstream token outside the target.

Edit the installed `policy.json` through the management connection. The next SSH command validates and applies the edit.
The audit records the effective policy digest. The browser can import and export the base SSH JSON. Installing an export on a standalone appliance is an explicit [operator step](docs/UI.md#move-a-policy-between-ssh-and-the-browser).
The guide includes the owned VM prerequisites, Docker builds, setup, command examples, and audit instructions.

This is experimental software. The SSH POC supports a focused network flow with a 25-second command cutoff.
The opt-in v2 policy adds filesystem, executable and process controls. Selected allow and deny cases passed on Linux 6.8 with BPF LSM. There is no syscall filter.
Normal full-policy product admission remains closed. This does not prevent the explicitly isolated SSH POC.

A provisioning control plane launches agents into the same guarded targets: a Go service with a REST API, a browser UI and the `agentgate` CLI, a host agent (`agentgate-hostd`) on each target, and a per-launch credential broker.
It covers targets and host key approval, versioned access profiles, launches with a second person's approval, sealed secrets and audit.
Read [provisioning](docs/PROVISIONING.md), the [CLI](docs/CLI.md) and the [quickstart](poc/ssh-diagnostic/README.md#quickstart-provision-grant-launch-control-plane).

The source includes a local policy API and browser UI, versioned policies, approval requests, basic roles, audit export and verification.
The `ssh/` directory includes a standalone forced-command ingress and a read-only taskboard bridge. The [guarded SSH POC](poc/ssh-diagnostic/README.md) includes portable Docker targets and per-command setup. Full product qualification remains open.
The local control service uses signed SQLite configuration. Its local authentication path needs no fleet service or vendor account.
External OIDC is optional. First-party user-space code uses Apache-2.0, BPF uses GPL-2.0-only, and documentation uses CC-BY-4.0.
Third-party dependencies retain their supplier terms. The component map records the exact license scope.

## Status and verification

**Built.** The guarded SSH POC and its BPF programs (network guard, filesystem, process); the control plane service,
REST API, UI and CLI; the host agent; the launch runtime on the guarded-target path; the credential broker with its
sealed secret relay; packaging (`make agentgate`, `deploy/install.sh`, compose files); and a kernel verification kit
(`poc/ssh-diagnostic/verify-kernel.sh`).

**Verified in isolation.** The Go race suite runs in a container. Python tests use controlled stand-ins for the appliance, runtime and kernel probes. Browser tests cover fixture-based launches, approvals and secret handling. A separate Chromium test uses the real Community service, signed configuration, SQLite, HTTPS and a local test OIDC provider. It checks policy import and export, simulation, version persistence, review, role boundaries and identity changes.

**Verified on a disposable guest.** All 29 BPF programs loaded. A guarded Docker launch passed 33 checks with complete evidence and no event loss. A pinned-key SSH session ran Python and fetched a synthetic task over the bridge. A second test enrolled a host daemon, required another account to approve a launch, ran Python in Docker and returned logs and a receipt. The kernel probes used a private listener for the broker endpoint. The [guest results](docs/QUALIFICATION.md#disposable-guest-results) identify the tested revision and scope.

**Still unverified.** This branch needs an end-to-end run with the release control image, credential broker and real upstream on a supported BPF-LSM kernel. The [independent verifier](docs/HOST-ATTESTATION.md) checks VM boot inputs at dispatch. The host reports runtime decisions separately. A successful UI test cannot qualify host enforcement.

**Reviews.** Two independent adversarial review rounds examined this code. The findings they confirmed were fixed in
follow-up commits with regression tests (the pull request lists them); a review does not show that no defect remains.

**First steps on a disposable BPF-LSM VM.** Use only a fresh, disposable x86-64 QEMU VM that you own, never a machine
with data you need:

1. Boot kernel 6.8.0-142-generic with BPF LSM enabled (`bpf` in `lsm=`), BTF and cgroup v2, with rootful Docker,
   Python 3 and util-linux installed. Check `grep -w bpf /sys/kernel/security/lsm`, `test -r /sys/kernel/btf/vmlinux`
   and `mountpoint /sys/fs/bpf`.
2. Mark the VM disposable: `echo kernel-poc-$(hostname) | sudo tee /etc/alloyium-disposable-vm`. The kit and the
   guard's preflight refuse to run without this marker.
3. Build the artifacts and target images and configure the instance `demo` as in the POC guide
   ([Build the portable artifacts](poc/ssh-diagnostic/README.md#build-the-portable-artifacts),
   [Configure the VM](poc/ssh-diagnostic/README.md#configure-the-vm)).
4. [Allow the dedicated fixture folder](poc/ssh-diagnostic/README.md#verify-the-guest-kernel) on the disposable
   Docker host. Run `sudo /var/lib/agentgate-poc-demo/verify-kernel.sh --instance demo --self-check`, then
   `sudo /var/lib/agentgate-poc-demo/verify-kernel.sh --instance demo --report ./verify-report.json`.
5. Read the report in **Targets → Inspect local report** or open the JSON file. Each program's verifier result and
   each probe's expected and observed outcomes are recorded. The kit never sets `kernel_verified`. Check the kernel
   assumptions in [qualification status](docs/QUALIFICATION.md) before relying on any result.

## Build and test

Use a Linux Docker environment with BuildKit. A cloud development workspace can build and test the source without kernel privileges.
The build downloads dependencies from the pinned lock files and container digests.

```sh
docker build --target web-tests -t agentgate-preview-web-tests .
docker build --target go -t agentgate-preview-go-tests .
docker build --target bpf -t agentgate-preview-bpf .
docker build -t agentgate-source-preview .
```

The web-tests target runs the unit tests and the policy and provisioning browser suites.
The Go target runs the race suite and builds the local service and the limited node entrypoint.
The BPF target compiles the inspection, network, filesystem and process programs. Compilation does not load a kernel program or qualify its behavior.
Read [development instructions](docs/DEVELOPMENT.md) for source verification, dependency records and test prerequisites.

This preview supplies source and build recipes. It supplies no public registry artifact or production deployment.
After independent review, protected release CI builds the Community product, standalone SSH ingress, coding target and taskboard bridge images and publishes them to the private registry. Deployments must use their immutable manifest digests. An image build alone does not qualify a policy or authorize workload admission.

## Architecture

The React UI calls the local Go policy service. The service stores immutable policy versions, decisions and audit records in SQLite.
Separate trust storage pins its configuration and authority. Workload signing, kernel enforcement and evidence verification have distinct responsibilities.
Read the [architecture and trust boundaries](docs/ARCHITECTURE.md) before testing these components.

## Wider product and legacy inspection limits

The older inspection path contains a limited existing-file write and new IPv4 TCP check. It is separate from the SSH network POC.
That older path does not provide read, executable, complete filesystem mutation, IPv6 or UDP confinement.
Existing descriptors and established connections lack immediate revocation in that path.
The full-policy components do not yet satisfy every required behavior contract for general agent workloads.
This preview makes no real-agent or model-turn qualification claim.

Kernel experiments require a fresh disposable x86-64 Linux VM with BPF LSM, BTF, cgroup v2 and an explicit disposable marker.
A container or cloud editor alone does not supply those host kernel features.
The source preview build does not require privileged Docker access, a live model endpoint or provider credentials.

Historical engineering checks covered selected local UI and narrow kernel behavior on Linux6.8.
They do not qualify this source snapshot. [Qualification status](docs/QUALIFICATION.md) records that distinction.

## Source, licenses and contributions

`SOURCE-MANIFEST.json` records the public source identifier, selected file sizes and SHA256 hashes.
It contains no private repository URL, private source path or private commit history.
The detailed committed-source mapping stays in private release custody.
A generated `SBOM.cdx.json` records the locked npm and Go build/test dependency set; the build also retains dependency notices.

Read [notices](docs/NOTICE.md), [component licensing](docs/LICENSING.md), `LICENSE`, `LICENSE-DOCS` and `licenses/`.
`COMPONENT-LICENSES.json` maps every selected source file. `DEPENDENCY-LICENSES.json` binds the inspected supplier terms and notice hashes.
Report defects through this repository. Read [contribution terms](CONTRIBUTING.md) before submitting changes.
