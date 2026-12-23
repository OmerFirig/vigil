# SPDX-License-Identifier: Apache-2.0
"""Prints `<misses> <runs id> <name>` for every loaded eBPF program of Vigil the
kernel skipped because the same program was already running on that CPU."""
import ctypes, os, struct

libc = ctypes.CDLL(None, use_errno=True)
NR_BPF = 321  # x86_64
PROG_GET_NEXT_ID, PROG_GET_FD_BY_ID, OBJ_GET_INFO_BY_FD = 11, 13, 15


def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(attr, 128)
    return libc.syscall(NR_BPF, cmd, buf, 128), buf


pid = 0
while True:
    r, buf = bpf(PROG_GET_NEXT_ID, struct.pack("II", pid, 0))
    if r < 0:
        break
    pid = struct.unpack_from("I", buf, 4)[0]
    fd, _ = bpf(PROG_GET_FD_BY_ID, struct.pack("I", pid))
    if fd < 0:
        continue
    info = ctypes.create_string_buffer(224)
    r, _ = bpf(OBJ_GET_INFO_BY_FD, struct.pack("IIQ", fd, 224, ctypes.addressof(info)))
    os.close(fd)
    name = info.raw[64:80].split(b"\0")[0].decode()
    misses = struct.unpack_from("Q", info, 208)[0]
    if r == 0 and misses and name.startswith("vigil"):
        print(misses, pid, name)
