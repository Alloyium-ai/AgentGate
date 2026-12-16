# Experimental source-preview status

This document describes a source preview. It does not attest a production workload, kernel target or complete confinement policy.
The public identity and exact file hashes appear in `SOURCE-MANIFEST.json`.

## Current build checks

The exported context builds without the private monorepo or fleet adapter.
Its Docker targets run Go race tests, schema unit tests, a browser workspace test with owned mock responses, TypeScript checks and npm audit.
The BPF target compiles the guard objects. Build results and kernel behavior evidence have separate meanings.
Some kernel tests require a marked disposable VM or explicit protected fixtures. Read the actual test output for skips and prerequisites.

Normal full-policy admission remains unavailable when any required capability lacks complete, fresh behavior evidence.
A successful build, available hook or signed report alone does not establish that evidence.
This preview provides no real-agent or model-turn qualification.

## Disposable guest results

An x86-64 QEMU guest ran Ubuntu `6.8.0-142-generic` with BPF LSM, BTF, cgroup v2, bpffs and rootful Docker.
The diagnostic image at `7c739cdd465b6a59cd3a5da243933e0a527e7da7` built from the repository Dockerfile.
The guard's `preflight` and `load-check` both exited successfully. The test loaded each program separately and closed it.

| Object | Programs accepted | SHA-256 prefix |
| --- | ---: | --- |
| `network_policy.bpf.o` | 6 / 6 | `b7b07b744b8cb4c4` |
| `fs_access.bpf.o` | 20 / 20 | `6b1b57f35f35af65` |
| `process_guard.bpf.o` | 3 / 3 | `db92138ceba0b20d` |

On the earlier filesystem object, the verifier rejected five hooks when it could not prove that a child name fit in
the path buffer. The corrected implementation bounds the full-width offset passed to the copy helper. Keep all five
hooks in the load check when changing the compiler or kernel. Program acceptance alone says nothing about the decisions
made for a workload. Protocol v1 keeps `kernel_verified` false.

### Guarded Docker launch

The same disposable guest built the diagnostic artifacts, coding target and taskboard bridge from
`5f6f3efca201543590d8c958ddcbcb68410c6fc2` using the repository Dockerfiles. A fresh instance ran the
[full verification kit](../poc/ssh-diagnostic/README.md#verify-the-guest-kernel) in 13 seconds.

| Stage | Observed result |
| --- | --- |
| Preflight and load | All 6 network, 20 filesystem and 3 process programs loaded. |
| Deny precedence | The control policy validated. The validator refused a more specific allowance inside an explicit deny. |
| Guarded launch | All 33 checks passed. The command exited 0. The receipt recorded complete evidence, an empty domain and released enforcement. |
| Host evidence | All eight required host denials matched. The fixture's ELF header was readable and its execution returned EPERM with an execute denial at the exact path. |
| Accounting | 918 filesystem and 2 process decisions, zero lost or dropped events. The guest had no probe network, target, guard links or pins left after cleanup. |

The check used a writable fixture bind, a private TCP listener in place of the credential broker and a synthetic
secret canary. It covers one operating system, kernel, CPU architecture and launch profile. It cannot establish
production trust, verify an upstream credential exchange or qualify a different host.

A repeat on `115f0a1adeadc02721a2fd74196397ec299bbc07` rebuilt all three images and ran the kit on
a fresh instance in nine seconds. All 29 programs loaded, all 33 checks passed and all eight host denials
matched. The receipt recorded 918 filesystem and two process decisions with no lost or dropped events.

A second repeat rebuilt the diagnostic, target and bridge images from `55234b02fe9cedb330cea1b264d2b0d437d2ef4e`.
On another fresh instance all four stages passed in 11 seconds. All 29 programs loaded, all 33 probes passed
and all eight host denials matched. The receipt recorded the same decision counts, zero loss and clean teardown.

### Control plane and host daemon

At `5f6f3efca201543590d8c958ddcbcb68410c6fc2` the guest built the binaries with `make agentgate`, ran
`deploy/install.sh --from build`, started Community and Caddy with `agentgate up --skip-host`, installed
the Docker host daemon under systemd and approved its enrollment key. The operator created a Python profile
with a read-only repository mount. A separate local approver authorized the command. The CLI streamed
`12` from `python3 -c 'print(6+6)'`. The receipt recorded exit 0, complete evidence, an empty domain,
released enforcement and zero dropped events. The guest retained no BPF pins or LSM programs after the run.

The first launch stopped during setup because the preset named a different task board from the isolated
bridge. A second instance matched the preset and succeeded. Use **Access profiles → Change access → Network**
to match the target's private address, TCP port and task ID before launching.

The guest used a minimal Ubuntu image containing the built Community binary and a placeholder index,
a local digest-pinned target and no credentials broker. Browser tests exercise the web build separately.
The walkthrough with the release control image and a live upstream remains unverified.

The control plane, CLI and daemon at `55234b02fe9cedb330cea1b264d2b0d437d2ef4e` repeated the launch against
the `115f0a1` instance with the original non-default bridge. The operator ran a `taskboard` grant as a dry run,
applied it and confirmed the saved version 3 digest matched the preview. The plan named the changed endpoint and
task ID. A different account approved it. Python printed `12` and the launch recorded exit 0, complete evidence,
clean teardown and zero dropped events. The task board service needed no changes. The tester selected the
instance in the idle daemon's configuration and restarted it before the test. The target used a local digest
reference without a port. Registry references with a port have automated tests only.

### SSH transport

With a pinned host key and ephemeral command key on guest loopback, Python printed `12` and the taskboard
bridge returned a synthetic task. On the first `exit 7` check Docker exceeded the gateway's five-second
removal timeout. The gateway correctly reported incomplete cleanup and returned 1. Three retries returned 7.
The follow-up gives Docker up to 15 seconds after the domain kill and checks a failed second removal against
an independent inspection. The command lifetime stays capped at 25 seconds.

On the fresh `115f0a1` instance all 33 SSH commands returned their expected results. Each round ran
Python, read the synthetic task through the Unix socket and checked exit 7. Five rounds ran on an idle guest
and six under CPU load. No cleanup error recurred. This sample cannot rule out rare timeouts.

## Historical scope

Engineering notes dated 14 October 2026 reported local login, role, policy, restart and restore checks.
They also reported a selected existing-file write and a new IPv4 TCP connection on a dedicated Linux 6.8.0-142 VM.
Those notes do not provide a current public source-to-artifact attestation. They do not qualify this snapshot.
The private raw evidence and infrastructure details are excluded from this distribution.

## Kernel assumptions to re-verify on each new kernel

The SSH and launch POC's filesystem component (`bpf/fs_access.bpf.c`) depends on kernel internals that are not a stable
interface. Its target is Linux 6.8.0-142. Before relying on a run, check each item below against that kernel's source
and BTF, then [run the guest verifier](../poc/ssh-diagnostic/README.md#verify-the-guest-kernel).

1. **`path_mknod` caller set.** `security_path_mknod` is called only from `may_o_create()` (open with `O_CREAT` of a missing
   name, `mode` = `S_IFREG|perm`, `dev` = 0, `dir` = `&nd->path`), `do_mknodat()` and `unix_bind_bsd()` (plus `init_mknod()`
   during boot). A new caller needs its own review.
2. **`current->nameidata` timing.** It is published (`set_nameidata()` in `do_filp_open()`/`do_file_open_root()`) while
   `may_o_create()` runs, and restored (`restore_nameidata()` at the end of `filename_create()`'s walk) before `do_mknodat()` and
   `unix_bind_bsd()` call the hook.
3. **Open intent.** `open_last_lookups()` ORs `op->intent` into `nd->flags` before `lookup_open()`; `build_open_flags()` sets
   `LOOKUP_OPEN` (0x0100) and, for `O_CREAT`, `LOOKUP_CREATE` (0x0200); `filename_create()` never sets `LOOKUP_OPEN` on its walk.
4. **Directory argument.** `lookup_open()` passes `&nd->path` to `may_o_create()`.
5. **Syscall numbers.** `task_pt_regs(current)->orig_ax` is the x86-64 syscall in progress: `open` 2, `creat` 85, `openat` 257,
   `openat2` 437 (`mknod` 133, `mknodat` 259); `bpf_task_pt_regs` is available to BPF LSM programs.
6. **`FMODE_CREATED`** is 0x100000 and `lookup_open()` sets it after `->create()` and before `security_file_open()`.
7. **Sleepable LSM hook set.** `bpf_d_path` is called only from hooks in the kernel's sleepable set (`file_open`,
   `file_receive`, `bprm_check_security`, `inode_getattr`, `mmap_file`, `path_mkdir`, `path_unlink`, `path_rmdir`,
   `path_rename`, `path_symlink`, `path_chmod`, `path_chown`, `path_truncate`); `internal/fsrules` tests enforce the source side.
8. **CO-RE fields** (`task_struct.nameidata`, `nameidata.path`, `nameidata.flags`, `pt_regs.orig_ax`, and the `file`, `inode`,
   `dentry`, `super_block` fields the object declares) exist in the kernel's BTF with compatible types.
9. **Pipe identity.** Anonymous pipes live on pipefs (`PIPEFS_MAGIC` 0x50495045) and keep one inode number for their lifetime;
   the gateway's recorded stdio pipes are matched by that number and the `file_permission` mask bits `MAY_READ` (4) and
   `MAY_WRITE` (2).

Items 2 to 4 fail closed when they change: creating a new file with `open(O_CREAT)` is denied, and `mknod(2)` stays denied
because item 5 is the syscall ABI. The kit's `allow-create` and `deny-mknod-regular` probes observe both sides.

## Remaining product work

Full filesystem, executable, descriptor, network, socket, process, memory and lifecycle contracts need exact target behavior evidence.
The full-policy report producer refuses incomplete coverage. The limited inspection path has the narrower limits stated in the README.
Existing descriptors and established connections lack immediate revocation in that limited path.
Host and node custody remain trusted. Audit signatures do not replace those trust assumptions.

Independent code, security and privacy review, exact dependency notices and provenance review precede a source release.
Production and image releases require separate supported-platform and workload acceptance.
The authorized first-party Community migration is complete: user-space source uses Apache-2.0.
BPF retains GPL-2.0-only, documentation retains CC-BY-4.0, and third-party components retain their supplier terms.
