#!/usr/bin/env bash
# The interoperability tests of SFTP against the OpenSSH server of servers.sh: each request, and copies of files.
#   run_sftp.sh <sshx_sftp> <sshx_exec> <host> <port> <client directory of servers.sh> [megabytes of the large file]
# Prints one line for each test. Exit code 0 when each test passed. The default large file has 100 MB.
set -u
sftp_tool=$1
exec_tool=$2
host=$3
port=$4
dir=$5
megabytes=${6:-100}
key=$dir/id_plain
failed=0
work=$(mktemp -d)
remote=/tmp/sshx-sftp-$$
trap 'rm -rf "$work"' EXIT
chmod 600 "$dir"/id_* 2>/dev/null

sha() { if command -v sha256sum >/dev/null; then sha256sum | cut -c1-64; else shasum -a 256 | cut -c1-64; fi; }
on_server() { "$exec_tool" "$host" "$port" sshxtest "$key" "$1" 2>/dev/null; }
check() {
  local title=$1 want=$2 got=$3
  if [ "$got" = "$want" ]; then
    echo "ok    $title"
  else
    echo "FAIL  $title: got '$got', expected '$want'"
    failed=1
  fi
}

on_server "mkdir $remote"
"$sftp_tool" "$host" "$port" sshxtest "$key" check "$remote" | sed 's/^ok  /ok   /' | sed 's/^/      /'
check "each request" 0 "${PIPESTATUS[0]}"

for size in 0 1 32768 32769 1000000; do
  : > "$work/up"
  [ $size -eq 0 ] || head -c $size /dev/urandom > "$work/up"
  "$sftp_tool" "$host" "$port" sshxtest "$key" put "$work/up" "$remote/file" >/dev/null
  check "put, $size bytes" "$(sha < "$work/up")" "$(on_server "sha256sum $remote/file | cut -c1-64")"
  "$sftp_tool" "$host" "$port" sshxtest "$key" get "$remote/file" "$work/down" >/dev/null
  check "get, $size bytes" "$(sha < "$work/up")" "$(sha < "$work/down")"
done
"$sftp_tool" "$host" "$port" sshxtest "$key" get "$remote/none" "$work/down" >/dev/null 2>&1
check "get of no file fails" 1 $?
"$sftp_tool" "$host" "$port" sshxtest "$key" put "$work/up" "/proc/none/file" >/dev/null 2>&1
check "put to no directory fails" 1 $?

# The large file: up, down, and the same SHA-256.
head -c $((megabytes * 1000000)) /dev/urandom > "$work/large"
want=$(sha < "$work/large")
now() { perl -MTime::HiRes=time -e 'printf "%.2f", time'; }
since() { perl -MTime::HiRes=time -e 'printf "%.2f", time - $ARGV[0]' "$1"; }
start=$(now)
"$sftp_tool" "$host" "$port" sshxtest "$key" put "$work/large" "$remote/large" >/dev/null
up=$(since "$start")
check "put, $megabytes MB ($up s)" "$want" "$(on_server "sha256sum $remote/large | cut -c1-64")"
start=$(now)
"$sftp_tool" "$host" "$port" sshxtest "$key" get "$remote/large" "$work/large.down" >/dev/null
down=$(since "$start")
check "get, $megabytes MB ($down s)" "$want" "$(sha < "$work/large.down")"
on_server "rm -rf $remote"
exit $failed
