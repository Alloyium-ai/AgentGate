# Working on AgentGate Community

These instructions apply throughout the repository. Start with [README.md](README.md), [CONTRIBUTING.md](CONTRIBUTING.md) and the [architecture](docs/ARCHITECTURE.md). Treat this checkout as an experimental source preview.

## Find the owner of a change

| Surface | Code and contract | Focused checks |
| --- | --- | --- |
| Community API, roles, policy versions and receipts | `cmd/community`, `internal/control`, `internal/access`, [provisioning](docs/PROVISIONING.md) | `go test ./internal/control ./internal/access` |
| CLI and first install | `cmd/agentgate`, `internal/cli`, [CLI](docs/CLI.md), `deploy/` | `go test ./internal/cli ./deploy`. Tests read documented commands and exit codes. |
| Enrolled host and credential broker | `cmd/agentgate-hostd`, `internal/hostd`, `internal/hostproto`, `cmd/agentgate-broker`, `internal/broker`, [broker](docs/BROKER.md) | `go test ./internal/hostd ./internal/hostproto ./internal/broker` |
| Browser and assistant | `web/src`, `web/qa`, [UI](docs/UI.md), [assistant](docs/ASSISTANT.md) | Run unit tests, type checking, build and affected browser suites. |
| SSH, bridge and diagnostic fixtures | `ssh/`, `poc/ssh-diagnostic/`, `cmd/pilot-network-diagnostic` | `docker build -f ssh/Dockerfile --target test .` and `docker build --target diagnostic-tests .` |
| Kernel objects | `bpf/` and [qualification](docs/QUALIFICATION.md) | `docker build --target bpf .` compiles only. Preserve the distinct GPL license and reviewed hashes. |

## Work locally

Use Linux x86-64, Go 1.26.x, Node.js 24 and the checked-in npm lock. Run commands from the repository root. Check `git status --short` before editing and keep unrelated work intact.

```sh
make verify
npm --prefix web ci --ignore-scripts
npm --prefix web run test:unit
npm --prefix web run typecheck
npm --prefix web run build
```

- Run `gofmt` on changed Go files. For API changes, exercise the service, CLI and browser consumers together. Update the examples, fixtures and error cases. The service owns authorization and policy decisions.
- Use `make test` for the race suite on a compatible Linux builder. Tests check file modes and parent ownership. Use `docker build --target go .` if your temporary filesystem is shared or under a protected tree. Keep those checks intact.
- Use the [browser integration test](docs/DEVELOPMENT.md#browser-integration-test) for login, approval, persistence, keyboard and mobile behavior. Fixture suites cannot establish host behavior. The test issuer belongs only in local QA.
- Use `make policy-lab` only in a private interactive terminal. Never capture the console password in a log, issue or screenshot.

## Preserve boundaries

- Use synthetic data and loopback services. Keep enrollment, system installation, kernel loading, live workloads, provider access and publishing out of routine development. They require explicit authorization and the relevant isolated environment.
- Keep host key approval, reviewer separation, sealed secrets and per-launch scope intact across all clients. Test denied, stale and incomplete requests as well as successful ones.
- Keep boot verification, host observations and workload output distinct. Preserve incomplete evidence and `kernel_verified: false` where required by the protocol. Never infer qualification from a green build.
- Keep local keys, tokens, state, trust directories and private reports outside the checkout. Read [SECURITY.md](SECURITY.md) before reporting a sensitive issue.

## Prepare a pull request

1. Stage only intended files. Add an explicit entry for every new source path in `COMPONENT-LICENSES.json`. Follow the [license guide](docs/LICENSING.md) and retain applicable notices.
2. For first-party edits with unchanged dependencies, follow [the inventory workflow](CONTRIBUTING.md#refresh-the-inventory). Never edit hashes to silence a failure. Dependency and preserved-source changes require independent evidence.
3. Run `make verify` and `git diff --cached --check`. Review the staged diff including generated records. Include the test commands, results, remaining limits and any migration or rollback needs. Keep release and deployment decisions separate from merging code.
