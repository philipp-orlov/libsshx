#!/usr/bin/env bash
# The interoperability tests of the authentication: each method against the servers of servers.sh.
#   run.sh <sshx_login> <host> <port> <client directory of servers.sh>
# Prints one line for each test. Exit code 0 when each test passed.
set -u
login=$1
host=$2
port=$3
dir=$4
user=sshxtest
failed=0
out=$(mktemp)
chmod 600 "$dir"/id_* 2>/dev/null

# check <expected exit code> <name> <command...>
check() {
  local expected=$1 title=$2 code
  shift 2
  "$@" >"$out" 2>&1
  code=$?
  if [ $code -eq "$expected" ]; then
    echo "ok    $title"
  else
    echo "FAIL  $title (exit code $code)"
    sed 's/^/      /' "$out"
    failed=1
  fi
}

eval "$(ssh-agent -s)" >/dev/null
trap 'ssh-agent -k >/dev/null; rm -f "$out"' EXIT

for server in "OpenSSH $port" "Dropbear $((port + 1))"; do
  set -- $server
  name=$1
  p=$2
  check 0 "$name none" "$login" "$host" "$p" $user none
  SSHX_PASSWORD=$(cat "$dir/password") check 0 "$name password" "$login" "$host" "$p" $user password
  SSHX_PASSWORD=wrong check 1 "$name password, wrong" "$login" "$host" "$p" $user password
  if [ "$name" = OpenSSH ]; then  # Dropbear has no keyboard-interactive
    SSHX_PASSWORD=$(cat "$dir/password") check 0 "$name keyboard-interactive" "$login" "$host" "$p" $user interactive
    SSHX_PASSWORD=wrong check 1 "$name keyboard-interactive, wrong" "$login" "$host" "$p" $user interactive
  fi
  check 0 "$name key file" "$login" "$host" "$p" $user key "$dir/id_plain"
  SSHX_PASSPHRASE="interop passphrase" check 0 "$name key file with passphrase" "$login" "$host" "$p" $user key "$dir/id_locked"
  check 1 "$name key file, not authorized" "$login" "$host" "$p" $user key "$dir/id_unknown"
  for key in plain rsa ecdsa; do
    ssh-add -q -D 2>/dev/null
    ssh-add -q "$dir/id_$key" 2>/dev/null
    check 0 "$name agent, $key key" "$login" "$host" "$p" $user agent
  done
  ssh-add -q -D 2>/dev/null
  ssh-add -q "$dir/id_unknown" "$dir/id_ecdsa" 2>/dev/null
  check 0 "$name agent, second key" "$login" "$host" "$p" $user agent
  ssh-add -q -D 2>/dev/null
  ssh-add -q "$dir/id_unknown" 2>/dev/null
  check 1 "$name agent, not authorized" "$login" "$host" "$p" $user agent
done
exit $failed
