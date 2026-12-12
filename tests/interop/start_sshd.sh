#!/usr/bin/env bash
# Starts an OpenSSH server for the interoperability tests, as the current user, with its own host keys.
# Usage: start_sshd.sh <directory> <port> [host key types, default "ed25519"]
# The server logs to <directory>/sshd.log. Stop it with: kill $(cat <directory>/sshd.pid)
set -eu
dir=$1
port=$2
types=${3:-ed25519}
mkdir -p "$dir"
chmod 700 "$dir"
{
  echo "Port $port"
  echo "ListenAddress 0.0.0.0"
  echo "PidFile $dir/sshd.pid"
  echo "AuthorizedKeysFile $dir/authorized_keys"
  echo "StrictModes no"
  echo "UsePAM no"
  echo "PasswordAuthentication no"
  echo "LogLevel DEBUG1"
  echo "Subsystem sftp internal-sftp"
  for type in $types; do
    [ -f "$dir/host_$type" ] || ssh-keygen -q -t "$type" -N "" -f "$dir/host_$type"
    echo "HostKey $dir/host_$type"
  done
} > "$dir/sshd_config"
touch "$dir/authorized_keys"
[ -f "$dir/sshd.pid" ] && kill "$(cat "$dir/sshd.pid")" 2>/dev/null || true
/usr/sbin/sshd -f "$dir/sshd_config" -E "$dir/sshd.log"
for type in $types; do ssh-keygen -lf "$dir/host_$type.pub"; done
