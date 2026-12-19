#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Dan Metcalf
set -eu
poc=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
eval "$(python3 "$poc/settings.py" "$poc/settings.json")"
test -d "$domain"
grep -q 'populated 0' "$domain/cgroup.events"
test ! -e "$root/guard-ready" && test ! -e "$root/guard-receipt.json" && test ! -e "$root/config.json"
start_ns=$(python3 -c 'import time; print(time.monotonic_ns())')
# The positional list carries the optional host objects as separate, quoted words.
set --
case "$host_controls" in
1)
  # Filesystem and process enforcement attach with the network guard, or not at all.
  test ! -e "$host_pins"
  set -- "$component/fs_access.bpf.o" "$component/process_guard.bpf.o" ;;
0) ;;
*) echo invalid_host_controls >&2; exit 2 ;;
esac
umask 077
nohup "$poc/pilot-network-diagnostic" \
  "$diag/target.json" "$diag/policy-active.json" \
  "$component/network_policy.bpf.o" --network-policy - \
  "$root/guard-ready" "$root/guard-receipt.json" "$source" "$domain" "$@" \
  </dev/null >"$root/guard.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
python3 - "$poc" "$pid" "$name" "$network" "$domain" "$source" "$policy" "$start_ns" "$diag/policy-active.json" "$host_controls" "$host_pins" "$pins" <<'PY'
import hashlib,json,os,pathlib,subprocess,sys,time
root=pathlib.Path(sys.argv[1]); pid=int(sys.argv[2]); name,network,domain,source,policy=sys.argv[3:8]
start_ns=int(sys.argv[8]); policy_path=pathlib.Path(sys.argv[9])
host_controls=sys.argv[10]=='1'; host_pins=sys.argv[11] if host_controls else ''
sys.path.insert(0,str(root))
# gateway.py holds the only link counts and the same check the gateway repeats.
from gateway import host_link_count,NETWORK_LINKS,command_deadline,pins_live,valid_host_mounts,wait_for_guard
document=json.loads(policy_path.read_text())
job_eventfd=(document.get('process') or {}).get('job_eventfd',False)
assert isinstance(job_eventfd,bool) and (host_controls or not job_eventfd),'invalid job event counter policy'
mode=document.get('mode'); duration=document['duration_seconds']
assert mode is None or host_controls,'a launch requires host controls'
try:
    ticks=wait_for_guard(pid,root/'guard-ready',mode,duration,start_ns)
except (OSError,RuntimeError,ValueError) as error:
    subprocess.run(['tail','-n','20',str(root/'guard.log')],stdout=sys.stderr,check=False)
    sys.exit(str(error))
assert pins_live(sys.argv[12],NETWORK_LINKS),'network guard pins incomplete'
assert not host_controls or pins_live(host_pins,host_link_count(job_eventfd)),'host control pins incomplete'
target_record=json.loads((root/'target.json').read_text())
host_mounts=target_record.get('host_mounts',[])
# The bridge fields are all present or all absent (restart-target.sh).
taskboard_bridge='bridge_path' in target_record
assert valid_host_mounts(host_mounts) and (host_controls or not host_mounts),'host folder mounts require host controls'
deadline_ns=command_deadline(mode,duration,start_ns,time.monotonic_ns())
target=json.loads(subprocess.check_output(['/usr/bin/docker','inspect',name],timeout=5))[0]
assert target['State']['Running'] and target['Config']['User']=='65534:65534'
runner=root/'run-in-target.sh'
config={'container':name,'container_id':target['Id'],'image_id':target['Image'],
        'network':network,'domain':domain,
        'runner_path':str(runner),
        'runner_sha256':hashlib.sha256(runner.read_bytes()).hexdigest(),
        'guard_pid':pid,'guard_start_ticks':ticks,'guard_ready':str(root/'guard-ready'),'guard_pins':str(pathlib.Path('/sys/fs/bpf')/('ag-mvp-net-'+pathlib.Path(domain).name)),
        'deadline_ns':deadline_ns,
        'audit_path':str(root/'audit.jsonl'),
        'source_revision':source,'policy_digest':policy,
        'host_controls':host_controls,'host_pins':host_pins,'host_mounts':host_mounts,
        'taskboard_bridge':taskboard_bridge,'job_eventfd':job_eventfd}
path=root/'config.json'
fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,'w') as file:
    json.dump(config,file,sort_keys=True)
    file.flush(); os.fsync(file.fileno())
print('guard_attached_before_ssh=true target_image_bound=true',flush=True)
PY

trap - EXIT
