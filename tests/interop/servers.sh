#!/usr/bin/env bash
# The servers for the interoperability tests, on Linux: OpenSSH on <port>, Dropbear on <port>+1, OpenSSH with only an
# RSA host key on <port>+2, and OpenSSH with only an ECDSA P-256 host key on <port>+3. The servers run as root
# (sudo), because a server reads the password database only as root. More OpenSSH servers: only an ECDSA P-384 host
# key on <port>+4, only an ECDSA P-521 host key on <port>+5, an Ed25519 host key with a certificate of an RSA
# authority on <port>+6. With SSHX_SSHD10=<path of an sshd of OpenSSH 10>: that server on <port>+7.
#
#   servers.sh start <directory> [port]   makes the user sshxtest with a random password, the keys, and starts the servers
#   servers.sh stop <directory>           stops the servers
#   servers.sh remove <directory>         stops the servers and removes the user sshxtest
#
# <directory>/client has what the client needs: the password and the keys. Give it to run.sh.
set -eu
action=$1
dir=$2
port=${3:-2230}
user=sshxtest

stop() {
  for name in sshd sshd_rsa sshd_ecdsa sshd_p384 sshd_p521 sshd_cert sshd_10 dropbear; do
    if [ -f "$dir/server/$name.pid" ]; then
      sudo kill "$(sudo cat "$dir/server/$name.pid")" 2>/dev/null || true
      sudo rm -f "$dir/server/$name.pid"
    fi
  done
}

case $action in
start)
  stop
  mkdir -p "$dir/server" "$dir/client"
  chmod 700 "$dir/server" "$dir/client"
  id $user >/dev/null 2>&1 || sudo useradd -m -s /bin/bash $user
  [ -f "$dir/client/password" ] || (umask 077; head -c 18 /dev/urandom | base64 | tr -d '/+=' > "$dir/client/password")
  echo "$user:$(cat "$dir/client/password")" | sudo chpasswd
  cd "$dir/client"
  [ -f id_plain ] || ssh-keygen -q -t ed25519 -N "" -C plain -f id_plain
  [ -f id_locked ] || ssh-keygen -q -t ed25519 -N "interop passphrase" -C locked -f id_locked
  [ -f id_rsa ] || ssh-keygen -q -t rsa -b 3072 -N "" -C rsa -f id_rsa
  [ -f id_ecdsa ] || ssh-keygen -q -t ecdsa -b 256 -N "" -C ecdsa -f id_ecdsa
  [ -f id_unknown ] || ssh-keygen -q -t ed25519 -N "" -C "not in authorized_keys" -f id_unknown
  cat id_plain.pub id_locked.pub id_rsa.pub id_ecdsa.pub > "$dir/server/authorized_keys"
  sudo install -d -o $user -g $user -m 700 /home/$user/.ssh
  sudo install -o $user -g $user -m 600 "$dir/server/authorized_keys" /home/$user/.ssh/authorized_keys
  cd "$dir/server"
  [ -f host_ed25519 ] || ssh-keygen -q -t ed25519 -N "" -f host_ed25519
  cat > sshd_config <<EOF
Port $port
ListenAddress 0.0.0.0
HostKey $dir/server/host_ed25519
PidFile $dir/server/sshd.pid
UsePAM yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
PubkeyAuthentication yes
AllowUsers $user
LogLevel DEBUG1
Subsystem sftp internal-sftp
EOF
  sudo mkdir -p /run/sshd
  sudo /usr/sbin/sshd -f "$dir/server/sshd_config" -E "$dir/server/sshd.log"
  # The servers with one host key of another type.
  [ -f host_rsa ] || ssh-keygen -q -t rsa -b 3072 -N "" -f host_rsa
  [ -f host_ecdsa ] || ssh-keygen -q -t ecdsa -b 256 -N "" -f host_ecdsa
  n=2
  for type in rsa ecdsa; do
    sed -e "s|^Port .*|Port $((port + n))|" -e "s|host_ed25519|host_$type|" -e "s|sshd.pid|sshd_$type.pid|" sshd_config > "sshd_$type.config"
    sudo /usr/sbin/sshd -f "$dir/server/sshd_$type.config" -E "$dir/server/sshd_$type.log"
    n=$((n + 1))
  done
  [ -f host_p384 ] || ssh-keygen -q -t ecdsa -b 384 -N "" -f host_p384
  [ -f host_p521 ] || ssh-keygen -q -t ecdsa -b 521 -N "" -f host_p521
  for type in p384 p521; do
    sed -e "s|^Port .*|Port $((port + n))|" -e "s|host_ed25519|host_$type|" -e "s|sshd.pid|sshd_$type.pid|" sshd_config > "sshd_$type.config"
    sudo /usr/sbin/sshd -f "$dir/server/sshd_$type.config" -E "$dir/server/sshd_$type.log"
    n=$((n + 1))
  done
  # The server with a host certificate: the authority signs for the names of this computer.
  [ -f authority ] || ssh-keygen -q -t rsa -b 3072 -N "" -C authority -f authority
  [ -f other_authority ] || ssh-keygen -q -t ed25519 -N "" -C "other authority" -f other_authority
  [ -f host_cert ] || ssh-keygen -q -t ed25519 -N "" -f host_cert
  ssh-keygen -q -s authority -t rsa-sha2-512 -h -I "sshx test host" -n "localhost,127.0.0.1,$(hostname),$(hostname).*" -V -5m:+520w host_cert.pub
  sed -e "s|^Port .*|Port $((port + 6))|" -e "s|host_ed25519|host_cert|" -e "s|sshd.pid|sshd_cert.pid|" sshd_config > sshd_cert.config
  echo "HostCertificate $dir/server/host_cert-cert.pub" >> sshd_cert.config
  sudo /usr/sbin/sshd -f "$dir/server/sshd_cert.config" -E "$dir/server/sshd_cert.log"
  echo "@cert-authority * $(cat authority.pub)" > "$dir/client/known_hosts_authority"
  echo "@cert-authority * $(cat other_authority.pub)" > "$dir/client/known_hosts_other_authority"
  if [ -n "${SSHX_SSHD10:-}" ]; then
    sed -e "s|^Port .*|Port $((port + 7))|" -e "s|sshd.pid|sshd_10.pid|" -e "/^UsePAM/d" sshd_config > sshd_10.config
    sudo "$SSHX_SSHD10" -f "$dir/server/sshd_10.config" -E "$dir/server/sshd_10.log"
  fi
  cp host_ed25519.pub host_rsa.pub host_ecdsa.pub host_p384.pub host_p521.pub host_cert.pub "$dir/client/"
  [ -f dropbear_host ] || dropbearkey -t ed25519 -f dropbear_host >/dev/null 2>&1
  # The daemon keeps its output open: give it the log file, not the terminal.
  sudo sh -c "dropbear -E -p $((port + 1)) -r '$dir/server/dropbear_host' -P '$dir/server/dropbear.pid' </dev/null >>'$dir/server/dropbear.log' 2>&1"
  sleep 0.5
  echo "OpenSSH on port $port, Dropbear on port $((port + 1)), OpenSSH with an RSA host key on port $((port + 2)), OpenSSH with an ECDSA host key on port $((port + 3)), user $user"
  ;;
stop) stop ;;
remove)
  stop
  sudo userdel -r $user 2>/dev/null || true
  ;;
*)
  echo "usage: $0 start|stop|remove <directory> [port]" >&2
  exit 2
  ;;
esac
