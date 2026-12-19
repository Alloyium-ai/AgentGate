FROM node@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392 AS web
WORKDIR /web
ENV TMPDIR=/web/build-tmp
COPY web/package.json web/package-lock.json ./
RUN mkdir -p "$TMPDIR" && npm ci --ignore-scripts
RUN --mount=type=bind,source=web,target=/input \
    --mount=type=bind,source=internal,target=/internal \
    cp -R /input/src /input/qa /input/index.html /input/tsconfig.json . && \
    npm run test:unit && npm run build && npm run typecheck && npm audit && \
    mkdir -p /notices/web && npm ls --all --json > /notices/web/dependencies.json && \
    find node_modules -type f \( -iname '*license*' -o -iname '*notice*' -o -iname 'copying*' \) -exec cp --parents '{}' /notices/web/ \; && \
    find /notices -type d -exec chmod 755 '{}' + && find /notices -type f -exec chmod 644 '{}' +

FROM web AS web-tests
RUN npx playwright install --with-deps chromium
RUN --network=none --mount=type=bind,source=internal,target=/internal \
    mkdir -p /qa-output && export QA_OUTPUT=/qa-output && npm run test:policy-browser && npm run test:provisioning-browser

FROM golang@sha256:5cf287a799e6b94384bad13d16b14904c531f51ba65792237e122ce42b392f61 AS go-deps
WORKDIR /src
ENV TMPDIR=/src/build-tmp
ENV GOMAXPROCS=2
RUN mkdir -p "$TMPDIR"
COPY go.mod go.sum ./
RUN go mod download

# Tests create disposable files under /srv and exercise fake host commands.
# Keep them off the developer's machine and out of the packaged runtime.
FROM python@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7 AS diagnostic-tests
COPY --from=go-deps /usr/local/go /usr/local/go
COPY --from=go-deps /go/pkg/mod /go/pkg/mod
ENV PATH=/usr/local/go/bin:$PATH GOMODCACHE=/go/pkg/mod GOPROXY=off GOMAXPROCS=2
# The stand-in runner intentionally uses a minimal system PATH.
RUN ln -s /usr/local/bin/python3 /usr/bin/python3 && mkdir -p /srv
RUN --network=none --mount=type=bind,target=/input \
    cd /input && python3 -B -m unittest discover -s poc/ssh-diagnostic -p 'test_*.py' && \
    python3 -B -m unittest discover -s ssh/tests -p 'test_*.py'

FROM go-deps AS go
# Keep the same layout as the checkout for Go tests that verify shipped
# configuration, Python parity, kernel sources and browser fixtures.
RUN --mount=type=bind,target=/input \
    cd /input && cp -R --parents cmd internal poc/ssh-diagnostic bpf deploy settings.json compose.yaml Caddyfile docs web/qa/fixtures /src/
RUN --mount=type=cache,id=agentgate-community-go,target=/root/.cache/go-build,sharing=locked go test -race -timeout 20m -p 2 ./... && CGO_ENABLED=0 go build -trimpath -o /agentgate ./cmd/community && CGO_ENABLED=0 go build -trimpath -o /agentgate-node ./cmd/poc
RUN mkdir -p /notices/go && go list -deps -test -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}' ./... | sed '/^$/d' | sort -u > /notices/go/module-ids.txt && xargs go mod download -json < /notices/go/module-ids.txt > /notices/go/downloads.json && \
    while read -r identifier; do go list -m -f '{{.Path}} {{.Version}} {{.Dir}}' "${identifier%@*}"; done < /notices/go/module-ids.txt > /notices/go/modules.txt && go version -m /agentgate /agentgate-node > /notices/go/build.txt && while read -r module version directory; do if [ -n "$directory" ]; then target="/notices/go/$module/$version"; mkdir -p "$target"; find "$directory" -type f \( -iname '*license*' -o -iname '*notice*' -o -iname 'copying*' \) -exec cp --parents '{}' "$target/" \;; fi; done < /notices/go/modules.txt && \
    cp "$(go env GOROOT)/LICENSE" /notices/go/toolchain-LICENSE && \
    find /notices -type d -exec chmod 755 '{}' + && find /notices -type f -exec chmod 644 '{}' +

FROM scratch AS source-notices
COPY --from=go /notices /notices/
COPY --from=web-tests /notices /notices/

FROM ubuntu@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55 AS bpf
ENV TMPDIR=/var/cache/agentgate-build
RUN mkdir -p "$TMPDIR" && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends clang libbpf-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY bpf bpf
RUN set -e; for name in enforce network_policy fs_access process_guard runtime_anonymous; do \
    clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c bpf/$name.bpf.c -o /$name.bpf.o; \
    done

FROM ubuntu@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55 AS runtime
ENV TMPDIR=/var/cache/agentgate-build
RUN mkdir -p "$TMPDIR" && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* && groupadd -g 10001 agentgate && useradd -u 10001 -g 10001 -d /var/lib/agentgate -s /usr/sbin/nologin agentgate && mkdir -p /var/lib/agentgate /var/lib/agentgate-trust /var/backups/agentgate && chmod 700 /var/lib/agentgate /var/lib/agentgate-trust /var/backups/agentgate && chown 10001:10001 /var/lib/agentgate /var/lib/agentgate-trust /var/backups/agentgate
COPY --from=go /agentgate /agentgate-node /opt/agentgate/
COPY --from=web-tests /web/dist /opt/agentgate/web/
COPY --from=bpf /enforce.bpf.o /opt/agentgate/enforce.bpf.o
COPY --from=go /notices /opt/agentgate/notices/
COPY --from=web-tests /notices /opt/agentgate/notices/
COPY LICENSE LICENSE-DOCS /opt/agentgate/licenses/
COPY COMPONENT-LICENSES.json DEPENDENCY-LICENSES.json /opt/agentgate/licenses/source/
COPY licenses /opt/agentgate/licenses/
COPY docs /opt/agentgate/docs/
COPY README.md /opt/agentgate/docs/README.md
COPY compose.yaml settings.json Caddyfile /opt/agentgate/deployment/
COPY --chmod=644 SOURCE-MANIFEST.json /opt/agentgate/SOURCE-MANIFEST.json
ENV PATH=/opt/agentgate:$PATH TMPDIR=/var/lib/agentgate/data/spool
ARG SOURCE_REVISION
LABEL org.opencontainers.image.title="AgentGate experimental source preview" org.opencontainers.image.version="0.2.6-community-candidate" org.opencontainers.image.revision=$SOURCE_REVISION org.opencontainers.image.licenses="Apache-2.0 AND GPL-2.0-only AND CC-BY-4.0"
RUN mkdir -p /opt/agentgate/notices/runtime && dpkg-query -W > /opt/agentgate/notices/runtime/packages.txt && chmod -R a+rX /opt/agentgate
USER 10001:10001
EXPOSE 8930
ENTRYPOINT ["/opt/agentgate/agentgate"]
CMD ["serve"]

FROM runtime AS release
COPY SBOM.cdx.json /opt/agentgate/notices/SBOM.cdx.json
COPY --chmod=644 SOURCE-MANIFEST.json /opt/agentgate/SOURCE-MANIFEST.json
