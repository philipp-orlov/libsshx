// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Key files for the tests, made with ssh-keygen. They protect nothing: do not use them for a login.
#pragma once

namespace sshx_test {

// ssh-keygen -t ed25519 -N "" -C plain@test
inline const char kPlainKey[] =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
    "QyNTUxOQAAACCWUpIK41S4JD3iAs8ta4jLgZh/n8Hd/4j4UaJWo8PS5AAAAJC44Pa7uOD2\n"
    "uwAAAAtzc2gtZWQyNTUxOQAAACCWUpIK41S4JD3iAs8ta4jLgZh/n8Hd/4j4UaJWo8PS5A\n"
    "AAAECh9EUOHRnoVxVx7H3kpIN3p1HGZNf7rEmTjYQ85e/705ZSkgrjVLgkPeICzy1riMuB\n"
    "mH+fwd3/iPhRolajw9LkAAAACnBsYWluQHRlc3QBAgM=\n"
    "-----END OPENSSH PRIVATE KEY-----\n";
inline const char kPlainPublic[] = "AAAAC3NzaC1lZDI1NTE5AAAAIJZSkgrjVLgkPeICzy1riMuBmH+fwd3/iPhRolajw9Lk";

// ssh-keygen -t ed25519 -N secret -a 4 -C locked@test (aes256-ctr, bcrypt)
inline const char kLockedKey[] =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBeTj7EZi\n"
    "OBDsBhAzL37/epAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIJU97uIk4hv/5sjz\n"
    "W8bBVN7O9TLc9CbmuOnuCkk5KHZfAAAAkCm9sOAWBxq06Pt22j2eSYcwsuSLEK41eeXGr7\n"
    "oHhAbQwgUW6vJ8wz7d7hHZ95zyjhC3Bp2iy0Gt5iVfQIjy4/m7+R9gHuTziqViqekvoOEV\n"
    "PIJ/uQ3jJdJmSOD7Dsoo1S9x3m+/C2dMY47K345hz5VAMvyy6IQoWmXtz9nrBSro4obgDD\n"
    "zp2WfgVBdBicweHQ==\n"
    "-----END OPENSSH PRIVATE KEY-----\n";
inline const char kLockedPublic[] = "AAAAC3NzaC1lZDI1NTE5AAAAIJU97uIk4hv/5sjzW8bBVN7O9TLc9CbmuOnuCkk5KHZf";

// ssh-keygen -t ed25519 -N secret -a 3 -Z aes128-ctr -C locked128
inline const char kLocked128Key[] =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAACmFlczEyOC1jdHIAAAAGYmNyeXB0AAAAGAAAABACDdhEkj\n"
    "3FrdWj0pqctUazAAAAAwAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIGW327sxLEX+UYUP\n"
    "LjmKQh4EqSzw0xjo/eQrwAOMMIzeAAAAkKP1XHwlLPr6yeMDiBNxsQ/fsbBpmmYz2gWOzV\n"
    "FG+2z2UWAknm5xTYfSW9y/mAs0YL5/2CBDKeD3yJT/ZfFvGnugMifUgqlyT7pApDb8qG+8\n"
    "DUWnsFs4cUCr8nk4Z+f+uFqtUbkkuAeZxiEY0sWWvjC+uuNpTp3AuTtfUuRxz5ol4in8lz\n"
    "WHqHcTEdU0xIlvxQ==\n"
    "-----END OPENSSH PRIVATE KEY-----\n";
inline const char kLocked128Public[] = "AAAAC3NzaC1lZDI1NTE5AAAAIGW327sxLEX+UYUPLjmKQh4EqSzw0xjo/eQrwAOMMIze";

// ssh-keygen -t ed25519 -N secret -a 2 -Z aes256-gcm@openssh.com: a cipher that the reader does not have
inline const char kGcmKey[] =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAAFmFlczI1Ni1nY21Ab3BlbnNzaC5jb20AAAAGYmNyeXB0AA\n"
    "AAGAAAABBXYUAFQscjE2z+1MVB/XFsAAAAAgAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAA\n"
    "IIU9JSjUYK0p7Iqonf381ZglrH6DFcZOfhkiaY7IZyY1AAAAkPRve6j5+XZAR3nVKEDML4\n"
    "LwvXkY6OzI/Xd5loYOpHJ67D/wMgDZwju37r5UYBMI5j7GGHUE+EKreBLmW07wsWq+cmDd\n"
    "hoqwBV6jNTSaIM8qr5W1qvMwL0ximhlmZb3CxIV0FUimKByjqln7Y0OoWfh4Dcuo0mHsDf\n"
    "zqjiFdtVyUhVbKGMxhLzL+XMLLvEEqCwLcQ8ocLfOmbVPBJ10OZlk=\n"
    "-----END OPENSSH PRIVATE KEY-----\n";
inline const char kGcmPublic[] = "AAAAC3NzaC1lZDI1NTE5AAAAIIU9JSjUYK0p7Iqonf381ZglrH6DFcZOfhkiaY7IZyY1";

// ssh-keygen -t ecdsa -b 256 -N "": a key type that only the agent signs with
inline const char kEcdsaKey[] =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS\n"
    "1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQTS4EIBBSVfv0BwciYl/Pl+f+8nfQQf\n"
    "jY4eg5Vvy7S7V2ShfIgtETXKwaOXTQxGQF1gBjn92P1I4Kh4bLg9UakuAAAAqAYJZQ8GCW\n"
    "UPAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNLgQgEFJV+/QHBy\n"
    "JiX8+X5/7yd9BB+Njh6DlW/LtLtXZKF8iC0RNcrBo5dNDEZAXWAGOf3Y/UjgqHhsuD1RqS\n"
    "4AAAAgPiE3XxXZtY/If9oWzx1+kNftuAmSALrwzFut7vp4EmgAAAAKZWNkc2FAdGVzdAEC\n"
    "AwQFBg==\n"
    "-----END OPENSSH PRIVATE KEY-----\n";
inline const char kEcdsaPublic[] = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNLgQgEFJV+/QHByJiX8+X5/7yd9BB+Njh6DlW/LtLtXZKF8iC0RNcrBo5dNDEZAXWAGOf3Y/UjgqHhsuD1RqS4=";

}  // namespace sshx_test
