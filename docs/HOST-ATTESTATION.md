# Independent VM boot checks

The **Targets** page shows a current check. A **Launch** records the check made just before AgentGate released that particular job. Open **Signed measurements** to compare the host key, verifier key, measurement hashes and job binding. A target check expires after 30 seconds. An old launch keeps its original evidence and never inherits a later check.

| Question | Evidence | Scope |
| --- | --- | --- |
| What did I request? | Approved profile and effective policy digest | Permissions the control plane asked the host to enforce |
| Which actions did the guard report? | Enrolled host's signed progress and receipt | Selected allow and deny events, counters, loss and cleanup. The guest controls this evidence |
| Was the VM booted with the expected inputs? | Independent verifier on the Linux hypervisor | Running QEMU process, KVM descriptor, command line, sealed kernel and initrd for the enrolled target |
| Has every decision been independently witnessed? | No | A boot check cannot certify the guest's runtime integrity or the effect of every syscall |

## Trust and failure behavior

This is software attestation. Trust the operator, hypervisor account, its kernel and container isolation, the reviewed appliance supervisor, and the independently built references. The signer and private seed must stay outside both the guest appliance and control containers. The operator who controls all those processes can subvert this check. The writable guest filesystem, loadable modules, guest processes, network responses, guest key custody and BPF programs after boot remain outside its scope. There is no TPM quote, secure boot claim or independent per-syscall observer. Protocol v1 still rejects a host that sets `kernel_verified` to true.

The service pins one target and authority per deployment. An active target with a configured pin requires a successful check for **every launch delivery**, including retries. The check covers the launch job. Stop and cleanup jobs remain available if verification is down. A missing, stale, unsigned or different report withholds the job. A failed first delivery cancels it with an audited reason. If a previous delivery might have run, AgentGate withholds redelivery and retains the existing stop and expiry path. Existing deployments without a pin keep their original launch behavior. The CI and One-Shot report shortcuts require a pin.

1. Control creates a fresh 256-bit random challenge bound to the enrolled target and host key. At dispatch it also includes the job ID, launch ID, spec digest and policy digest.
2. The verifier checks its own target binding and independently inspects the appliance's host PID, process start times, PID namespace, cgroup, exact QEMU arguments, executable, open KVM descriptor and sealed files. The PID 1 supervisor makes the boot files immutable before starting QEMU. The verifier reads those same sealed file descriptors. It rejects a changed process or mismatched input. The instance identifier covers the hypervisor boot ID and process identities.
3. The verifier signs an `agentgate.attestation.v1` envelope with Ed25519. Control verifies the key, signature, nonce, subject, job fields, time window and digest of all four inputs. The verifier key must differ from all registered host and service signing keys. The job digests bind a check to a dispatch. They do not imply that the verifier inspected the policy in guest memory.
4. The immutable launch event retains the envelope and acceptance timestamp. Launch detail revalidates it under the current pin at that timestamp. Rotating the authority or changing the baseline can make historical evidence untrusted. Archive the public pins with audit exports. The service returns `attestation` on target reads and on launch detail when evidence exists. Its `status` is separate from the receipt.

## Installation on the dedicated QEMU appliance

Use the [appliance boot script](../poc/ssh-diagnostic/appliance/boot.py) and build the Linux verifier with `CGO_ENABLED=0 go build -trimpath ./cmd/agentgate-verifier`. Start from an enrolled, idle appliance. Record the target ID and independently approved host key. Back up its configuration and disk. Verify the QEMU executable from a trusted image. Obtain a kernel from signature-checked packages for the matching guest ABI and build the matching initrd in a clean environment. Verify the hashes before provisioning. Never derive a new reference from a suspect running guest.

- Mount a directory with `vmlinuz`, `initrd` and a single-line `cmdline` read-only at `/opt/agentgate/boot` inside the appliance. Include the guest root device, `ro`, the full LSM list including `bpf`, `console=ttyS0` and `sysctl.kernel.kexec_load_disabled=1`. Set `AGENTGATE_BOOT_TARGET` to the target ID. Run the Python supervisor as PID 1. On each restart write the supervisor's **host PID** from the container manager to an operator-controlled PID file.
- After restart confirm the expected kernel and module tree, BPF LSM, KVM, active host heartbeat and `kernel.kexec_load_disabled=1`. Plan matching kernel, initrd and module upgrades together.
- Keep the verifier config and signing seed in a directory with mode 0700 on the hypervisor. Only the authority's **public** pin file and a separate socket directory go to control. Use a private directory limited to the two service accounts. The socket allows the mapped container UID to connect and the verifier checks Linux peer credentials and cgroup on each stream. Use a service-specific prefix including a trailing slash. Never share the socket directory with a guest.
- Supply a JSON config to the verifier. The fields below are all required.

| Fields | Values |
| --- | --- |
| `target_id`, `host_key_id` | 32 lowercase hex characters and the approved `ed25519:` fingerprint |
| `qemu_sha256`, `kernel_sha256`, `initrd_sha256` | Trusted lowercase SHA-256 hex digests |
| `cmdline` | Reviewed full boot string, exactly as passed to QEMU |
| `supervisor_pid_file` | Absolute path on the hypervisor |
| `socket`, `client_socket` | Same private Unix socket as seen by verifier and control respectively |
| `client_uid` | Numeric Linux UID of the control process as seen by the verifier |
| `vm_cgroup_prefix`, `client_cgroup_prefix` | Absolute cgroup v2 prefixes as seen by the verifier, omitting `0::` |

For hosts where the verifier must initiate the connection, run the following in its private directory. Mount a dedicated writable socket directory into control. The host account must be able to traverse it. Keep the parent private. The verifier uses three single-use streams for challenges.

```sh
agentgate-verifier -config config.json -check
agentgate-verifier -config config.json -key verifier.seed -connect -init > control-pin.json
agentgate-verifier -config config.json -key verifier.seed -connect
```

Use `-pin` in place of `-init` to export an existing public pin. With the default direction omit `-connect` from both commands and mount the socket directory read-only into control. Run the verifier under a service manager. Mount the pin read-only and set `AGENTGATE_VERIFIER_FILE` to its absolute path inside Community. Restart Community and compare the verifier key and boot measurements under **Targets**. The service must keep the verifier pin configured across upgrades. Withdrawing a pin disables mandatory checks for future ordinary plans. A queued plan with a pinned verifier still requires it.

For rollback, stop new submissions, wait for teardown, disable the fixed CI shortcut and restore the previous units, matching images, bindings and guest configuration together. Retain the original launch events, authority public pins and backup. Do not rotate the enrolled host key just to update the guest software.
