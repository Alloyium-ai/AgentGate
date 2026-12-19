// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
// Command agentgate-verifier runs on the Linux hypervisor, outside both
// AgentGate and the VM. It signs only measurements made here. No HTTP,
// guest-provided reports, dynamic paths, or execution of helper commands.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"alloyium.local/kernel-poc/internal/hostproto"
	"golang.org/x/sys/unix"
)

type config struct {
	TargetID     string  `json:"target_id"`
	HostKeyID    string  `json:"host_key_id"`
	QEMU         string  `json:"qemu_sha256"`
	Kernel       string  `json:"kernel_sha256"`
	Initrd       string  `json:"initrd_sha256"`
	Cmdline      string  `json:"cmdline"`
	Supervisor   string  `json:"supervisor_pid_file"`
	Socket       string  `json:"socket"`
	ClientSocket string  `json:"client_socket"`
	ClientUID    *uint32 `json:"client_uid"`
	VMGroup      string  `json:"vm_cgroup_prefix"`
	ClientGroup  string  `json:"client_cgroup_prefix"`
}

func (p config) args() []byte {
	args := []string{"qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-m", "3072", "-smp", "2",
		"-drive", "file=/state/disk.qcow2,if=virtio", "-drive", "file=/state/seed.img,format=raw,if=virtio",
		"-netdev", "user,id=n1,hostfwd=tcp:127.0.0.1:23265-:22", "-device", "virtio-net-pci,netdev=n1",
		"-monitor", "unix:/state/monitor.sock,server=on,wait=off", "-nographic",
		"-name", "agentgate-" + p.TargetID, "-kernel", "/proc/1/fd/80", "-initrd", "/proc/1/fd/81", "-append", p.Cmdline}
	return []byte(strings.Join(args, "\x00") + "\x00")
}

func (p config) reference() hostproto.BootInputs {
	return hostproto.BootInputs{QEMU: p.QEMU, Kernel: p.Kernel, Initrd: p.Initrd, Command: hostproto.SHA256Hex(p.args())}
}

func (p config) valid() bool {
	if !hostproto.NewChallenge(p.TargetID, p.HostKeyID).Valid() || p.reference().Digest() == "" || p.ClientUID == nil ||
		!filepath.IsAbs(p.Socket) || !filepath.IsAbs(p.ClientSocket) || !filepath.IsAbs(p.Supervisor) ||
		!filepath.IsAbs(p.VMGroup) || !filepath.IsAbs(p.ClientGroup) || p.VMGroup == "/" || p.ClientGroup == "/" ||
		len(p.Cmdline) > 2047 || strings.ContainsAny(p.Cmdline, "\x00\r\n") {
		return false
	}
	var bpf, kexec bool
	for _, arg := range strings.Fields(p.Cmdline) {
		if arg == "--" {
			break
		}
		if list, ok := strings.CutPrefix(arg, "lsm="); ok {
			bpf = strings.Contains(","+list+",", ",bpf,")
		}
		if v, ok := strings.CutPrefix(arg, "sysctl.kernel.kexec_load_disabled="); ok {
			kexec = v == "1"
		}
	}
	return bpf && kexec
}

func read(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func inGroup(root, prefix string) bool {
	group, ok := strings.CutPrefix(read(root+"/cgroup"), "0::")
	return ok && strings.HasPrefix(group, prefix)
}

func fileHash(path string, sealed bool) string {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	meta, e := f.Stat()
	if e != nil || !meta.Mode().IsRegular() || meta.Size() <= 0 || meta.Size() > 512<<20 {
		return ""
	}
	if sealed {
		const required = unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE | unix.F_SEAL_SEAL
		seals, e := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
		if e != nil || seals&required != required {
			return ""
		}
	}
	h := sha256.New()
	if n, e := io.CopyN(h, f, meta.Size()); e != nil || n != meta.Size() {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func hasKVM(root string) bool {
	fds, _ := os.ReadDir(root + "/fd")
	for _, fd := range fds {
		if link, e := os.Readlink(root + "/fd/" + fd.Name()); e == nil && link == "/dev/kvm" {
			return true
		}
	}
	return false
}

// Include the physical host boot ID, PID and start ticks. A restarted VM
// produces a new instance even if the kernel and command are identical.
func identity(root string) string {
	stat := read(root + "/stat")
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return ""
	}
	fields := strings.Fields(stat[i+1:])
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return ""
	}
	return root + "/" + fields[1] + "/" + fields[19]
}

func (p config) measure() (hostproto.BootInputs, string, error) {
	var m hostproto.BootInputs
	pid := read(p.Supervisor)
	n, e := strconv.Atoi(pid)
	if e != nil || n < 2 || strconv.Itoa(n) != pid {
		return m, "", errors.New("missing appliance supervisor")
	}
	parent := "/proc/" + pid
	ns, e := os.Readlink(parent + "/ns/pid")
	own, _ := os.Readlink("/proc/self/ns/pid")
	start := identity(parent)
	if e != nil || ns == own || start == "" || !inGroup(parent, p.VMGroup) {
		return m, "", errors.New("wrong supervisor namespace or cgroup")
	}
	var init bool
	for _, line := range strings.Split(read(parent+"/status"), "\n") {
		if fields := strings.Fields(line); len(fields) > 2 && fields[0] == "NSpid:" && fields[len(fields)-1] == "1" {
			init = true
		}
	}
	if !init {
		return m, "", errors.New("appliance supervisor is not PID 1")
	}
	var root string
	for _, child := range strings.Fields(read(parent + "/task/" + pid + "/children")) {
		path := "/proc/" + child
		raw, err := os.ReadFile(path + "/cmdline")
		if err == nil && bytes.Equal(raw, p.args()) {
			if root != "" {
				return m, "", errors.New("ambiguous VM")
			}
			root = path
			m.Command = hostproto.SHA256Hex(raw)
		}
	}
	if root == "" {
		return m, "", errors.New("no child matching pinned QEMU arguments")
	}
	childNS, e := os.Readlink(root + "/ns/pid")
	before := identity(root)
	if e != nil || childNS != ns || before == "" || !inGroup(root, p.VMGroup) || !hasKVM(root) {
		return m, "", errors.New("missing KVM or wrong VM namespace")
	}
	m.QEMU = fileHash(root+"/exe", false)
	m.Kernel = fileHash(parent+"/fd/80", true)
	m.Initrd = fileHash(parent+"/fd/81", true)
	boot := read("/proc/sys/kernel/random/boot_id")
	if m != p.reference() || boot == "" || identity(root) != before || identity(parent) != start || read(p.Supervisor) != pid {
		return m, "", fmt.Errorf("VM changed or unpinned inputs (qemu=%t kernel=%t initrd=%t)", m.QEMU == p.QEMU, m.Kernel == p.Kernel, m.Initrd == p.Initrd)
	}
	return m, hostproto.SHA256Hex([]byte(boot + "/" + start + "/" + before)), nil
}

func (p config) peer(c *net.UnixConn) bool {
	raw, e := c.SyscallConn()
	if e != nil {
		return false
	}
	var peer *unix.Ucred
	if raw.Control(func(fd uintptr) { peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) != nil || peer == nil || peer.Uid != *p.ClientUID {
		return false
	}
	return inGroup(fmt.Sprintf("/proc/%d", peer.Pid), p.ClientGroup)
}

func (p config) handle(c *net.UnixConn, key ed25519.PrivateKey, reverse bool) {
	defer c.Close()
	if !reverse && c.SetDeadline(time.Now().Add(1500*time.Millisecond)) != nil {
		return
	}
	if !p.peer(c) {
		log.Print("control peer identity mismatch")
		return
	}
	data, e := bufio.NewReaderSize(c, 2048).ReadSlice('\n')
	var req hostproto.Challenge
	if e != nil || hostproto.DecodeStrict(data, &req) != nil || !req.Valid() || req.TargetID != p.TargetID || req.HostKeyID != p.HostKeyID {
		return
	}
	if c.SetWriteDeadline(time.Now().Add(1500*time.Millisecond)) != nil {
		return
	}
	m, id, e := p.measure()
	if e != nil {
		log.Printf("withholding attestation: %v", e)
		return
	}
	now := time.Now()
	r := hostproto.HostReport{Challenge: req, MeasuredMS: now.UnixMilli(), ExpiresMS: now.Add(30 * time.Second).UnixMilli(), Instance: id, Baseline: m.Digest(), Inputs: m}
	env, e := hostproto.Seal(hostproto.DomainAttestation, key, r)
	if e == nil {
		_ = json.NewEncoder(c).Encode(env)
	}
}

// Where MAC policy disallows a container connecting to a native process,
// the signer initiates three idle, single-use streams. Control still selects
// a fresh nonce and must verify each signed response.
func (p config) connect(key ed25519.PrivateKey) {
	for {
		c, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: p.Socket, Net: "unix"})
		if e != nil {
			time.Sleep(time.Second)
			continue
		}
		p.handle(c, key, true)
		time.Sleep(100 * time.Millisecond)
	}
}

func main() {
	reverse := flag.Bool("connect", false, "connect to a control-owned private Unix listener")
	cfg := flag.String("config", "", "operator JSON configuration")
	seed := flag.String("key", "", "private seed file")
	initKey := flag.Bool("init", false, "generate a key exclusively, print control pin and exit")
	pin := flag.Bool("pin", false, "print existing public control pin")
	check := flag.Bool("check", false, "measure the running appliance and exit")
	flag.Parse()
	var p config
	b, e := os.ReadFile(*cfg)
	if e != nil || len(b) > 8192 || hostproto.DecodeStrict(b, &p) != nil || !p.valid() {
		log.Fatal("invalid verifier configuration")
	}
	if *check {
		_, id, e := p.measure()
		if e != nil {
			log.Fatal(e)
		}
		fmt.Println("VM matched", id, p.reference().Digest())
		return
	}
	if *initKey {
		f, e := os.OpenFile(*seed, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			log.Fatal(e)
		}
		if _, e = io.CopyN(f, rand.Reader, ed25519.SeedSize); e != nil || f.Sync() != nil || f.Close() != nil {
			log.Fatal("key creation failed")
		}
	}
	meta, e := os.Lstat(*seed)
	if e != nil || !meta.Mode().IsRegular() || meta.Mode().Perm()&0077 != 0 || meta.Size() != ed25519.SeedSize {
		log.Fatal("private verifier key required")
	}
	b, e = os.ReadFile(*seed)
	if e != nil || len(b) != ed25519.SeedSize {
		log.Fatal("invalid key")
	}
	key := ed25519.NewKeyFromSeed(b)
	public := key.Public().(ed25519.PublicKey)
	if hostproto.KeyID(public) == p.HostKeyID {
		log.Fatal("host key reuse")
	}
	if *initKey || *pin {
		if e = json.NewEncoder(os.Stdout).Encode(map[string]any{"target_id": p.TargetID, "host_key_id": p.HostKeyID, "public_key": hostproto.EncodeKey(public), "baseline_sha256": p.reference().Digest(), "socket": p.ClientSocket, "listen": *reverse}); e != nil {
			log.Fatal(e)
		}
		return
	}
	if e = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); e != nil {
		log.Fatal(e)
	}
	if *reverse {
		go p.connect(key)
		go p.connect(key)
		p.connect(key)
		return
	}
	if st, e := os.Lstat(p.Socket); e == nil {
		if st.Mode()&os.ModeSocket == 0 {
			log.Fatal("socket path occupied")
		}
		if active, e := net.DialTimeout("unix", p.Socket, time.Second); e == nil {
			active.Close()
			log.Fatal("verifier already active")
		}
		if e = os.Remove(p.Socket); e != nil {
			log.Fatal(e)
		}
	}
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: p.Socket, Net: "unix"})
	if e != nil {
		log.Fatal(e)
	}
	defer listener.Close()
	// The socket lives in a private directory shared read-only with control.
	// Unix peer credentials gate the mapped UID even inside that namespace.
	if e = os.Chmod(p.Socket, 0666); e != nil {
		log.Fatal(e)
	}
	slots := make(chan struct{}, 3)
	for {
		conn, e := listener.AcceptUnix()
		if e != nil {
			log.Fatal(e)
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); p.handle(conn, key, false) }()
		default:
			conn.Close()
		}
	}
}
