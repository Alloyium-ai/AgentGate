.PHONY: all test agentgate policy-lab verify refresh-inventory FORCE
all: build/community build/agentgate-node build/enforce.bpf.o

verify:
	node tools/inventory.mjs

refresh-inventory:
	node tools/inventory.mjs --write

# Local evaluation only. Keep its assets separate from web/dist.
policy-lab:
	mkdir -p build/lab
	CGO_ENABLED=0 go build -trimpath -o build/lab/ ./cmd/community ./cmd/agentgate
	test -d web/node_modules || npm --prefix web ci --ignore-scripts
	npm --prefix web run build -- --outDir ../build/lab/web
	node web/qa/policy-lab.mjs

build/community: FORCE
	mkdir -p build
	CGO_ENABLED=0 go build -trimpath -o $@ ./cmd/community

# Loopback-only provider for web/qa/community.mjs, outside the release set.
build/browser-issuer: FORCE
	mkdir -p build
	CGO_ENABLED=0 go build -trimpath -o $@ ./internal/control/oidctest/cmd/browser-issuer

# The AgentGate release set: the CLI, the host agent, the credential broker
# and the control service, with SHA256SUMS for deploy/install.sh. Static
# binaries; go build decides whether anything is stale.
AGENTGATE_BINARIES := build/agentgate build/agentgate-hostd build/agentgate-broker build/community
AGENTGATE_RELEASE := $(AGENTGATE_BINARIES) build/agentgate-broker@.service
agentgate: $(AGENTGATE_RELEASE) build/SHA256SUMS
build/agentgate build/agentgate-hostd build/agentgate-broker: FORCE
	mkdir -p build
	CGO_ENABLED=0 go build -trimpath -o $@ ./cmd/$(notdir $@)
build/agentgate-broker@.service: cmd/agentgate-broker/agentgate-broker@.service
	mkdir -p build
	cp $< $@
build/SHA256SUMS: $(AGENTGATE_RELEASE)
	cd build && sha256sum $(notdir $(AGENTGATE_RELEASE)) > SHA256SUMS.tmp && mv SHA256SUMS.tmp SHA256SUMS
FORCE:
build/agentgate-node:
	mkdir -p build
	CGO_ENABLED=0 go build -trimpath -o $@ ./cmd/poc
build/enforce.bpf.o:
	mkdir -p build
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c bpf/enforce.bpf.c -o $@
test:
	go test -race -timeout 20m -p 2 ./...

# Fixed diagnostic artifacts. This target does not load BPF or grant admission.
build/pilot-network-diagnostic:
	mkdir -p build
	CGO_ENABLED=0 go build -trimpath -ldflags "-X alloyium.local/kernel-poc/internal/buildinfo.SourceRevision=$(SOURCE_REVISION)" -o $@ ./cmd/pilot-network-diagnostic
build/network_policy.bpf.o:
	mkdir -p build
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c bpf/network_policy.bpf.c -o $@
build/fs_access.bpf.o:
	mkdir -p build
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c bpf/fs_access.bpf.c -o $@
build/process_guard.bpf.o:
	mkdir -p build
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c bpf/process_guard.bpf.c -o $@
build/runtime_anonymous.bpf.o:
	mkdir -p build
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c bpf/runtime_anonymous.bpf.c -o $@
