# libsshx

libsshx is the SSH protocol of a client and of a server, in portable C++17. The core does no I/O: the owner moves the bytes between
the library and the socket. The cryptography is libcrypt of libcore. The library uses no third-party code.

WARNING: Do not release libsshx before a person with cryptography experience reviews libcrypt and this library.

## Contents

| Header | Content |
|---|---|
| `sshx/wire.hpp` | Readers and writers of the SSH data types, with a bounds check for each field |
| `sshx/transport.hpp` | The version line, packets, the key exchange, strict KEX, rekeying (RFC 4253) |
| `sshx/host_key.hpp` | Verification of a host key signature; the reader of an OpenSSH certificate |
| `sshx/known_hosts.hpp` | The known_hosts file: plain and hashed names, patterns, ports, `@revoked`, `@cert-authority` |
| `sshx/key_file.hpp` | The OpenSSH private key file with an Ed25519 key, plain or encrypted |
| `sshx/agent.hpp` | The messages of the SSH agent protocol |
| `sshx/auth.hpp` | The authentication: none, password, public key, keyboard-interactive (RFC 4252, RFC 4256) |
| `sshx/channel.hpp` | Channels and flow control: session, terminal, shell, exec, subsystem, `direct-tcpip`, `tcpip-forward`, agent forwarding (RFC 4254) |
| `sshx/tunnel.hpp` | A connection inside a `direct-tcpip` channel of another connection (ProxyJump) |
| `sshx/sftp.hpp` | SFTP version 3 with the OpenSSH extensions `posix-rename`, `statvfs`, `fsync`, `limits`, `copy-data`, `home-directory`; a file copy with 64 requests in flight at most |
| `sshx/server_auth.hpp` | The side of a server: the login of a client that the owner knows from somewhere else (the address of a VPN). The host key comes with `TransportConfig::hostKey`, the channels with `ChannelConfig::server`. |
| `sshx/sftp_server.hpp` | An SFTP server on the files of the process, for a program at the end of a channel (POSIX) |
| `sshx/config.hpp` | A subset of the ssh config file. Each keyword that the reader does not know gives a warning. |
| `sshx/net_transport.hpp`, `sshx/net_agent.hpp`, `sshx/net_pipe.hpp` | The connectors on libnet of libcore (the library `sshx::net`) |

## Algorithms

| Kind | Algorithms |
|---|---|
| Key exchange | `mlkem768x25519-sha256`, `curve25519-sha256`, `curve25519-sha256@libssh.org`, strict KEX, `ext-info-c` |
| Host keys | `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `rsa-sha2-512`, `rsa-sha2-256` |
| Host certificates | `*-cert-v01@openssh.com` for each host key type. The transport offers them only when the owner gives them in `TransportConfig::hostKeyAlgorithms`; `KnownHosts::algorithms` gives them for a host with a `@cert-authority` line. `KnownHosts::checkCertificate` checks the certificate. |
| Ciphers | `chacha20-poly1305@openssh.com`. `aes256-gcm@openssh.com` and `aes128-gcm@openssh.com` when the processor has AES instructions. |
| User keys in files | `ssh-ed25519` |
| User keys in the agent | Each key type of the agent. RSA signs with SHA-256 or SHA-512, not with SHA-1. |

## Build

1. Get libcore: `git submodule update --init`.
2. Configure: `cmake -S . -B build`.
3. Build: `cmake --build build`.
4. Run the tests: `ctest --test-dir build`.

## Tests

| Test | How to run it |
|---|---|
| Unit tests against a fake server | `ctest` |
| Sanitizers | Configure with `-DSSHX_SANITIZE=address,undefined` |
| Fuzzers | Configure with `-DCMAKE_CXX_COMPILER=clang++ -DSSHX_BUILD_FUZZ=ON`, then `fuzz_packet -max_total_time=3600 <corpus directory>`. The other targets: `fuzz_kex`, `fuzz_keyfile`, `fuzz_known_hosts`, `fuzz_sftp`, `fuzz_config`. |
| Interoperability servers (Linux, sudo) | `tests/interop/servers.sh start <directory> [port]` starts OpenSSH, Dropbear, and OpenSSH servers with one host key each: RSA, ECDSA P-256, P-384, P-521, and Ed25519 with a certificate. With `SSHX_SSHD10=<sshd of OpenSSH 10>` it also starts that server; `SSHX_OPENSSH10=1 run_transport.sh ...` then checks `mlkem768x25519-sha256`. |
| Transport | `tests/interop/run_transport.sh <sshx_probe> <host> <port> <directory>/client` |
| Authentication | `tests/interop/run.sh <sshx_login> <host> <port> <directory>/client` |
| Channels | `tests/interop/run_channels.sh <sshx_exec> <host> <port> <directory>/client` |
| SFTP | `tests/interop/run_sftp.sh`; see the first lines of the script for its parameters |
| Forwards and ProxyJump | `tests/interop/run_forward.sh`; see the first lines of the script for its parameters |

## Safety rules of the parser

1. The transport refuses a packet longer than 256 KiB before it stores or decrypts the packet.
2. Each reader checks the bounds of each field. The first bad field ends the connection.
3. The transport refuses a second KEXINIT in one key exchange.
4. With strict KEX, the transport refuses each message before NEWKEYS that is not of the key exchange, and it starts the sequence numbers again after NEWKEYS.
5. The channel layer limits the count of channels and of forwarded ports. The host can open only a channel that the client asked for.
6. The SFTP reader refuses a packet longer than its limit, and limits the count of requests in flight.

## License

Apache License 2.0. See `LICENSE`.
