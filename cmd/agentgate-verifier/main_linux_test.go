// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"alloyium.local/kernel-poc/internal/hostproto"
	"golang.org/x/sys/unix"
)

func TestSealedBootMeasurement(t *testing.T) {
	fd, err := unix.MemfdCreate("test", unix.MFD_ALLOW_SEALING|unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	name := fmt.Sprintf("/proc/self/fd/%d", fd)
	data := []byte("boot image")
	if _, err = unix.Write(fd, data); err != nil {
		t.Fatal(err)
	}
	if fileHash(name, true) != "" {
		t.Fatal("accepted writable input")
	}
	if _, err = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_SEAL|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK); err != nil {
		t.Fatal(err)
	}
	if fileHash(name, true) != hostproto.SHA256Hex(data) {
		t.Fatal("wrong memfd measurement")
	}
	if _, err = unix.Write(fd, data); err == nil {
		t.Fatal("sealed input modified")
	}
}

func TestPinnedBootRequired(t *testing.T) {
	d := strings.Repeat("a", 64)
	id := d[:32]
	uid := uint32(101)
	p := config{TargetID: id, HostKeyID: "ed25519:" + id, QEMU: d, Kernel: d, Initrd: d, ClientUID: &uid, VMGroup: "/vm", ClientGroup: "/api", Supervisor: filepath.Join(t.TempDir(), "pid"), Socket: "/host/v", ClientSocket: "/client/v"}
	for _, s := range []string{"", "lsm=bpf", "lsm=nobpf sysctl.kernel.kexec_load_disabled=1", "lsm=bpf -- sysctl.kernel.kexec_load_disabled=1"} {
		p.Cmdline = s
		if p.valid() {
			t.Fatal("invalid cmdline accepted", s)
		}
	}
	p.Cmdline = "root=/dev/vda1 lsm=landlock,bpf sysctl.kernel.kexec_load_disabled=1"
	if !p.valid() {
		t.Fatal("valid config rejected")
	}
	baseline := p.reference().Digest()
	p.Cmdline += " audit=0"
	if baseline == p.reference().Digest() {
		t.Fatal("command change invisible")
	}
	if _, _, e := p.measure(); e == nil {
		t.Fatal("missing VM accepted")
	}
	if err := os.WriteFile(p.Supervisor, []byte(fmt.Sprint(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, e := p.measure(); e == nil {
		t.Fatal("wrong namespace accepted")
	}
}
