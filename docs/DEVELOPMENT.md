# Development in Docker and cloud workspaces

Use a Linux x86-64 Docker host with BuildKit and enough storage for the pinned builders and browser dependencies.
A cloud workspace needs only the exported source, Docker access and network access for dependency download.
The build uses pinned container digests, `go.sum` and `web/package-lock.json`.
No fleet account, Redis service, model endpoint or provider credential is required for these build checks.

## Verify the source

Use the pinned Node image declared by the Dockerfile. Run the verifier in a container with the source mounted read-only:

```sh
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" --cap-drop ALL   --security-opt no-new-privileges -v "$PWD:/source:ro" -w /source   node@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392   node tools/verify-source.mjs .
```

Run `node tools/licenses.mjs .` in the same pinned container to verify the exact component map, owned source headers and preserved BPF bytes.
The verifier checks the public content identifier, listed file sizes and hashes, and generated artifact hashes.
It rejects linked files and paths outside the source directory. Compare the printed identifier with the independently reviewed release identifier.
Pass that identifier as the final verifier argument to require an exact match.

## Build targets

`docker build --target web-tests .` runs the web unit tests, build, TypeScript check, dependency audit and two offline browser suites.
The full policy and provisioning suites use local API fixtures. They perform no workload or provider requests.
`docker build --target go .` runs the Go race suite with bounded package parallelism and builds both public commands.
`docker build --target bpf .` compiles the inspection, network, filesystem and process BPF objects without loading them.
A source-only export uses `docker build --target runtime .` before inventory generation.
The published preview already includes its inventory; `docker build .` packages that inventory and retains dependency notices.

## Local policy lab

Run `make policy-lab` from the repository root in a private terminal on Linux. It needs Go 1.26, Make, Node 24,
npm and OpenSSL. The first build downloads dependencies. If an existing `web/node_modules` is out of date,
run `npm --prefix web ci --ignore-scripts` to reinstall the locked dependencies.

Open [the sample profile](https://127.0.0.1:19443/#/profiles/build-agent) on the same machine.
The lab uses a self-signed certificate. Compare its SHA-256 fingerprint with the terminal before entering the
temporary password. Only continue if they match. The lab makes no changes to the system trust store.

The HTTPS front uses port `19443`. Community uses a free port behind it. Both bind only to IPv4 loopback.
The lab initializes signed SQLite state in a private temporary directory, uses the CLI with an isolated
configuration to create the sample and revokes its bootstrap token. It has no enrolled targets.
Use test data only. Select **Export vN JSON** before stopping the lab with Ctrl+C. The next run starts fresh.
Use the [browser test](#browser-integration-test) to check the login and editing flows automatically.

## Browser integration test

From the repository root on Linux, use Go 1.26, Node 24, npm, OpenSSL, Make and Chromium. The test creates an isolated service, a temporary signed SQLite store, a loopback HTTPS front and a test OIDC issuer. All accounts and secrets are temporary. It needs no external identity provider or target. The test issuer is excluded from `make agentgate` and the runtime image.

```sh
make build/community build/browser-issuer
cd web
npm ci --ignore-scripts
npm run build
npx playwright install chromium
QA_OUTPUT="$(mktemp -d)" npm run test:community-browser
```

To use an existing browser, omit the Playwright install and set `QA_CHROMIUM` to its executable. Set `QA_OUTPUT` to an owned directory to retain the screenshots. `QA_COMMUNITY` and `QA_ISSUER` override the default binaries in `build/`.

The test logs in locally, round-trips both SSH policy versions, invalidates a dry run, persists a new version, opens the launch form for that version and submits a full draft. It checks user roles, identity linking, audit results, mobile layouts and keyboard navigation. It then publishes the actual planner fragment, restarts the service and exercises OIDC with a denied group and a viewer. The synthetic provider checks the redirect and PKCE. No workload runs.

## Dependency records

Export the build notices to a fresh local directory, then generate the source dependency inventory:

```sh
docker build --target source-notices --output type=local,dest=build-notices .
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" --cap-drop ALL   --security-opt no-new-privileges -v "$PWD:/source" -w /source   node@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392   node tools/sbom.mjs . build-notices/notices/go/downloads.json
```

`SBOM.cdx.json` lists the Go modules used by the default build and test set and all packages in the npm lock file, including optional platform packages.
It is a source dependency inventory, not a claim about the packages linked into every binary.
The npm license fields come from the lock file. Go license expressions come from the pinned supplier evidence in DEPENDENCY-LICENSES.json.
The build verifies each reviewed module version, checksum and notice hash. It rejects an unreviewed dependency or changed supplier text.
The exact binary metadata identifies fifteen linked modules. The default source checks also compile x/net; neither packaged binary includes it.
Module-root declarations do not replace embedded component terms; inspect the retained supplier notices.
The Go record retains the verified module directory checksum. The npm record retains its declared download integrity.
The build keeps Go, npm and runtime package inventories and supplier notice files under `/opt/agentgate/notices`.
`DEPENDENCY-NOTICES/` preserves the collected supplier texts byte for byte and records their generated artifact hashes.
Keep those notices with any distributed image. A source inventory does not grant relicensing rights.

## Isolated application work

The preview image contains the local control command, browser assets and deployment examples.
The examples require durable state, trust, backup and TLS storage. The TLS example binds only to loopback.
Before any application deployment, use an independently reviewed CI image pinned by digest and protect its bootstrap input.
This source preview supplies no prebuilt image or production deployment approval.
Read the local configuration and authentication code before using the examples with real data.

The browser workspace test uses owned mock API responses. These browser fixtures do not replace the SSH POC network guard.
