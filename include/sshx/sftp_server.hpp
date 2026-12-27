// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The SFTP protocol of a server, version 3, on the files of the process: for a program that runs as the user, with a
// channel at its input and output (as sftp-server of OpenSSH). It has the OpenSSH extensions posix-rename, statvfs,
// fstatvfs, hardlink, fsync, lsetstat, limits and home-directory. It allocates its two buffers when it starts; a
// directory allocates while it is open.
#pragma once

namespace sshx {

/// Serves until the end of `in`. Both descriptors block. Returns 0, or 1 after bytes that are not SFTP or after an error.
int serveSftp(int in, int out);

}  // namespace sshx
