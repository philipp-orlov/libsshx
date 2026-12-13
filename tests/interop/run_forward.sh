#!/usr/bin/env bash
# The interoperability tests of forwards and ProxyJump against the servers of servers.sh.
#   run_forward.sh <build directory with the tools> <host> <first port> <client directory of servers.sh>
# Prints one line for each test. Exit code 0 when each test passed.
set -u
tools=$1
host=$2
port=$3
dir=$4
key=$dir/id_plain
failed=0
work=$(mktemp -d)
pids=""
trap 'kill $pids 2>/dev/null; [ -n "${SSH_AGENT_PID:-}" ] && ssh-agent -k >/dev/null; rm -rf "$work"' EXIT
chmod 600 "$dir"/id_* 2>/dev/null

check() {
  local title=$1 want=$2 got=$3
  if [ "$got" = "$want" ]; then
    echo "ok    $title"
  else
    echo "FAIL  $title: got '$got', expected '$want'"
    failed=1
  fi
}
# Starts sshx_forward in the background and waits for its "listening PORT" line. Sets $listening.
forward() {
  local out=$work/forward.$RANDOM
  "$tools/sshx_forward" "$host" "$port" sshxtest "$key" "$@" > "$out" 2>&1 &
  pids="$pids $!"
  disown
  listening=""
  for _ in $(seq 50); do
    listening=$(sed -n 's/^listening //p' "$out")
    [ -n "$listening" ] && return
    sleep 0.1
  done
  cat "$out"
}
on_server() { "$tools/sshx_exec" "$host" "$port" sshxtest "$key" "$1" 2>&1; }

# ---- ProxyJump: a connection inside a direct-tcpip channel
check "jump: OpenSSH through OpenSSH" "inner 0" \
  "$("$tools/sshx_forward" "$host" "$port" sshxtest "$key" jump 127.0.0.1 "$port" 'echo inner; exit 0' 2>&1 | tr '\n' ' ')$?"
check "jump: Dropbear through OpenSSH, exit code" "7" \
  "$("$tools/sshx_forward" "$host" "$port" sshxtest "$key" jump 127.0.0.1 $((port + 1)) 'exit 7' >/dev/null 2>&1; echo $?)"
check "jump: OpenSSH through Dropbear" "inner" \
  "$("$tools/sshx_forward" "$host" $((port + 1)) sshxtest "$key" jump 127.0.0.1 "$port" 'echo inner' 2>&1)"
check "jump: 20 MB through the tunnel" "20000000" \
  "$("$tools/sshx_forward" "$host" "$port" sshxtest "$key" jump 127.0.0.1 "$port" 'head -c 20000000 /dev/zero' 2>/dev/null | wc -c | tr -d ' ')"
check "jump: no inner host" "255" \
  "$("$tools/sshx_forward" "$host" "$port" sshxtest "$key" jump 127.0.0.1 1 'echo x' >/dev/null 2>&1; echo $?)"

# ---- -L: a local port goes to the SSH server itself, and a second client logs in through it
forward local 0 127.0.0.1 "$port"
check "local forward: the listener" "yes" "$([ -n "$listening" ] && echo yes)"
check "local forward: a login through the port" "through" \
  "$("$tools/sshx_exec" 127.0.0.1 "$listening" sshxtest "$key" 'echo through' 2>&1)"
check "local forward: 50 MB from the server" "bytes 50000000" \
  "$("$tools/sshx_exec" --count 127.0.0.1 "$listening" sshxtest "$key" 'head -c 50000000 /dev/zero' 2>&1 | cut -d' ' -f1-2)"
check "local forward: 20 MB to the server" "20000000" \
  "$("$tools/sshx_exec" --send 20000000 127.0.0.1 "$listening" sshxtest "$key" 'wc -c' 2>&1 | tr -d ' ')"
a=$("$tools/sshx_exec" 127.0.0.1 "$listening" sshxtest "$key" 'sleep 1; echo a' 2>&1 &
    "$tools/sshx_exec" 127.0.0.1 "$listening" sshxtest "$key" 'echo b' 2>&1; wait)
check "local forward: two connections at one time" "b a" "$(echo $a)"
forward local 0 127.0.0.1 1
check "local forward: a target that refuses" "255" "$("$tools/sshx_exec" 127.0.0.1 "$listening" sshxtest "$key" 'echo x' >/dev/null 2>&1; echo $?)"

# ---- -R: the server listens, and a program on the server connects to this side
remote_port=$((20000 + RANDOM % 20000))
forward remote "$remote_port" "$host" "$port"
check "remote forward: the listener" "$remote_port" "$listening"
check "remote forward: a connection from the server" "SSH-2.0-" \
  "$(on_server "exec 3<>/dev/tcp/127.0.0.1/$remote_port && head -c 8 <&3")"
forward remote 0 "$host" "$port"
check "remote forward: the server selects the port" "SSH-2.0-" \
  "$(on_server "exec 3<>/dev/tcp/127.0.0.1/$listening && head -c 8 <&3")"
forward remote "$((remote_port + 1))" 127.0.0.1 1
check "remote forward: a target that refuses" "" \
  "$(on_server "exec 3<>/dev/tcp/127.0.0.1/$((remote_port + 1)) && head -c 8 <&3" 2>/dev/null)"

# ---- -A: a program on the server uses the agent of this side
eval "$(ssh-agent -s)" >/dev/null
ssh-add -q "$key" 2>/dev/null
want=$(ssh-keygen -lf "$key.pub" | cut -d' ' -f2)
check "agent forward: the server lists the key" "$want" \
  "$("$tools/sshx_forward" "$host" "$port" sshxtest "$key" agent 'ssh-add -l' 2>&1 | cut -d' ' -f2)"
check "agent forward: a login from the server with the agent" "second" \
  "$("$tools/sshx_forward" "$host" "$port" sshxtest "$key" agent \
     "ssh -F none -p $port -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentityFile=none -o LogLevel=ERROR sshxtest@127.0.0.1 echo second" 2>&1)"
check "no agent forward with no request" "1" "$(on_server 'ssh-add -l >/dev/null 2>&1; [ -z "$SSH_AUTH_SOCK" ] && echo 1')"
exit $failed
