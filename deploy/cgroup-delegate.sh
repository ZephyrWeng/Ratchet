#!/bin/bash
# Delegate a cgroup v2 subtree to the ratchet service so the sandbox can cap
# the memory and CPU of each command tree without running as root.
#
#   deploy/cgroup-delegate.sh [user]
#
# cgroup v2 refuses to move a process into a subtree it does not already
# belong to, and refuses to enable a controller in a cgroup that still has
# member processes. The drop-in therefore puts the service's processes in a
# "supervisor" subgroup (systemd 254+, DelegateSubgroup=), and an ExecStartPre
# running as root enables the memory controller in system.slice and in the
# unit cgroup and creates the sandbox cgroup.
set -euo pipefail
USER_NAME="${1:-ratchet}"
DROPIN=/etc/systemd/system/ratchet.service.d/delegate.conf

if [ "$(stat -fc %T /sys/fs/cgroup)" != "cgroup2fs" ]; then
  echo "cgroup v2 is required at /sys/fs/cgroup" >&2
  exit 1
fi

mkdir -p /etc/systemd/system/ratchet.service.d
cat > "$DROPIN" <<CONF
[Service]
Delegate=yes
DelegateSubgroup=supervisor
ExecStartPre=+/bin/sh -c 'echo '+memory +cpu' > /sys/fs/cgroup/system.slice/cgroup.subtree_control; echo '+memory +cpu' > /sys/fs/cgroup/system.slice/ratchet.service/cgroup.subtree_control; mkdir -p /sys/fs/cgroup/system.slice/ratchet.service/sandbox; chown -R ${USER_NAME}:${USER_NAME} /sys/fs/cgroup/system.slice/ratchet.service/sandbox'
CONF

systemctl daemon-reload
systemctl restart ratchet
sleep 4
DIR=/sys/fs/cgroup/system.slice/ratchet.service/sandbox
echo "delegated $DIR to $USER_NAME"
ls "$DIR" | grep -E '^(memory\.max|memory\.swap\.max|cgroup\.procs)$' | tr '\n' ' '
echo
