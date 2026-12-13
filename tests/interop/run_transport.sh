#!/usr/bin/env bash
# The interoperability tests of the transport: each host key type and each cipher against the servers of servers.sh.
#   run_transport.sh <sshx_probe> <host> <port> <client directory of servers.sh>
# With SSHX_OPENSSH10=1 it also tests the server of OpenSSH 10 on <port>+7.
# Prints one line for each test. Exit code 0 when each test passed.
set -u
probe=$1
host=$2
port=$3
dir=$4
failed=0
out=$(mktemp)
trap 'rm -f "$out"' EXIT

# check <name> <text that the output must have> <arguments of sshx_probe...>
check() {
  local title=$1 text=$2 code
  shift 2
  "$probe" "$@" >"$out" 2>&1
  code=$?
  if [ $code -eq 0 ] && grep -qF -- "$text" "$out"; then
    echo "ok    $title"
  else
    echo "FAIL  $title (exit code $code, no '$text')"
    sed 's/^/      /' "$out"
    failed=1
  fi
}

fingerprint() { ssh-keygen -lf "$dir/$1.pub" | awk '{print $2}'; }

check "OpenSSH, Ed25519 host key" "host key: ssh-ed25519 $(fingerprint host_ed25519)" "$host" "$port"
check "OpenSSH, chacha20-poly1305" "cipher: chacha20-poly1305@openssh.com" "$host" "$port"
check "OpenSSH, aes256-gcm" "cipher: aes256-gcm@openssh.com" --cipher aes256-gcm@openssh.com "$host" "$port"
check "OpenSSH, aes128-gcm" "cipher: aes128-gcm@openssh.com" --cipher aes128-gcm@openssh.com "$host" "$port"
check "Dropbear, Ed25519 host key" "host key: ssh-ed25519" "$host" $((port + 1))
check "OpenSSH, RSA host key, SHA-512" "host key: rsa-sha2-512 $(fingerprint host_rsa)" "$host" $((port + 2))
check "OpenSSH, RSA host key, SHA-256" "host key: rsa-sha2-256 $(fingerprint host_rsa)" --hostkey rsa-sha2-256 "$host" $((port + 2))
check "OpenSSH, RSA host key, aes256-gcm" "cipher: aes256-gcm@openssh.com" --cipher aes256-gcm@openssh.com "$host" $((port + 2))
check "OpenSSH, ECDSA host key" "host key: ecdsa-sha2-nistp256 $(fingerprint host_ecdsa)" "$host" $((port + 3))
check "OpenSSH, ECDSA P-384 host key" "host key: ecdsa-sha2-nistp384 $(fingerprint host_p384)" "$host" $((port + 4))
check "OpenSSH, ECDSA P-521 host key" "host key: ecdsa-sha2-nistp521 $(fingerprint host_p521)" "$host" $((port + 5))
# Without an authority line the client offers no certificate algorithm, and the server shows the plain key.
check "OpenSSH, host certificate, no authority line" "host key: ssh-ed25519 $(fingerprint host_cert)" "$host" $((port + 6))
check "OpenSSH, host certificate" "host certificate: known" --known-hosts "$dir/known_hosts_authority" "$host" $((port + 6))
check "OpenSSH, host certificate, the algorithm" "host key: ssh-ed25519-cert-v01@openssh.com" --known-hosts "$dir/known_hosts_authority" "$host" $((port + 6))
"$probe" --known-hosts "$dir/known_hosts_other_authority" "$host" $((port + 6)) >"$out" 2>&1
if [ $? -ne 0 ] && grep -q "host certificate: bad certificate: no @cert-authority line" "$out"; then
  echo "ok    OpenSSH, host certificate of an authority that is not known: refused"
else
  echo "FAIL  OpenSSH, host certificate of an authority that is not known"
  sed 's/^/      /' "$out"
  failed=1
fi
# The server with a plain key, and an authority line: the key is not known.
"$probe" --known-hosts "$dir/known_hosts_authority" "$host" "$port" >"$out" 2>&1
if [ $? -ne 0 ] && grep -q "known hosts: unknown" "$out"; then
  echo "ok    OpenSSH, plain host key with an authority line: not known"
else
  echo "FAIL  OpenSSH, plain host key with an authority line"
  sed 's/^/      /' "$out"
  failed=1
fi
check "OpenSSH, curve25519-sha256" "kex: curve25519-sha256," --kex curve25519-sha256 "$host" "$port"
if [ -n "${SSHX_OPENSSH10:-}" ]; then  # servers.sh started the server of OpenSSH 10
  check "OpenSSH 10, mlkem768x25519-sha256" "kex: mlkem768x25519-sha256," "$host" $((port + 7))
  check "OpenSSH 10, mlkem768x25519-sha256, aes256-gcm" "kex: mlkem768x25519-sha256, cipher: aes256-gcm@openssh.com" --cipher aes256-gcm@openssh.com "$host" $((port + 7))
  check "OpenSSH 10, curve25519-sha256" "kex: curve25519-sha256," --kex curve25519-sha256 "$host" $((port + 7))
fi
# A client that offers only Ed25519 does not connect to the server with only an RSA key.
"$probe" --hostkey ssh-ed25519 "$host" $((port + 2)) >"$out" 2>&1
if grep -q "no common host key algorithm\|disconnected" "$out"; then
  echo "ok    OpenSSH, RSA host key, client with Ed25519 only: refused"
else
  echo "FAIL  OpenSSH, RSA host key, client with Ed25519 only"
  sed 's/^/      /' "$out"
  failed=1
fi
exit $failed
