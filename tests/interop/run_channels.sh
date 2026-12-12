#!/usr/bin/env bash
# The interoperability tests of the channels against the servers of servers.sh.
#   run_channels.sh <sshx_exec> <host> <port> <client directory of servers.sh>
# Prints one line for each test. Exit code 0 when each test passed.
set -u
exec_tool=$1
host=$2
port=$3
dir=$4
failed=0
chmod 600 "$dir"/id_* 2>/dev/null

sha() { if command -v sha256sum >/dev/null; then sha256sum | cut -c1-64; else shasum -a 256 | cut -c1-64; fi; }
# The bytes that sshx_exec --send sends: the numbers 0 to 250 again and again.
pattern() { python3 -c "import sys; n=int(sys.argv[1]); d=bytes(i%251 for i in range(251*4096)); q,r=divmod(n,len(d)); [sys.stdout.buffer.write(d) for _ in range(q)]; sys.stdout.buffer.write(d[:r])" "$1"; }

# check <name> <expected exit code> <expected output> <options and command...>
check() {
  local title=$1 code_want=$2 want=$3 got code
  shift 3
  got=$("$exec_tool" "${@:1:$#-1}" "$host" "$p" sshxtest "$dir/id_plain" "${@: -1}" 2>/dev/null)
  code=$?
  got=$(printf '%s' "$got" | tr -d '\r')
  if [ "$code" -eq "$code_want" ] && [ "$got" = "$want" ]; then
    echo "ok    $title"
  else
    echo "FAIL  $title (exit code $code, output: $(echo "$got" | head -c 200))"
    failed=1
  fi
}

for server in "OpenSSH $port" "Dropbear $((port + 1))"; do
  set -- $server
  name=$1
  p=$2
  check "$name command and exit code" 3 "hello" 'echo hello; exit 3'
  check "$name terminal size" 0 "30 100 xterm-256color" --pty 100x30 'echo $(stty size) $TERM'
  check "$name terminal resize" 0 "25 90" --pty 100x30 --resize 90x25 'sleep 0.5; stty size'
  check "$name signal" 128 "" 'kill -TERM $$'
  check "$name 100 MB from the server" 0 "bytes 100000000 sha256 $(head -c 100000000 /dev/zero | sha)" --count 'head -c 100000000 /dev/zero'
  check "$name 50 MB to the server" 0 "$(pattern 50000000 | sha)" --send 50000000 'sha256sum | cut -c1-64'
  check "$name 20 MB to the server and back" 0 "bytes 20000000 sha256 $(pattern 20000000 | sha)" --send 20000000 --count 'cat'
done
# The same data with AES-GCM: only OpenSSH has it, and only a processor with AES instructions.
export SSHX_CIPHER=aes256-gcm@openssh.com
p=$port
check "OpenSSH 100 MB from the server, AES-GCM" 0 "bytes 100000000 sha256 $(head -c 100000000 /dev/zero | sha)" --count 'head -c 100000000 /dev/zero'
check "OpenSSH 20 MB to the server and back, AES-GCM" 0 "bytes 20000000 sha256 $(pattern 20000000 | sha)" --send 20000000 --count 'cat'
exit $failed
