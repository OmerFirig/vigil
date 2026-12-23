# SPDX-License-Identifier: Apache-2.0
"""Does its work through io_uring instead of system calls.
usage: uring.py plain|worker|poll FILE NEWFILE HOST PORT NAME"""
import ctypes, mmap, os, socket, struct, sys, time

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
how, file, new, host, port, name = sys.argv[1:7]
params = ctypes.create_string_buffer(struct.pack("<4I", 0, 0, 2 if how == "poll" else 0, 0) + struct.pack("<I", 2000), 120)
fd = libc.syscall(425, 8, params)
if fd < 0:
    sys.exit(f"io_uring_setup: {os.strerror(ctypes.get_errno())}")
p = struct.unpack("<10I", params[:40])
sq, cq = struct.unpack("<8I", params[40:72]), struct.unpack("<8I", params[80:112])
size = max(sq[6] + p[0] * 4, cq[5] + p[1] * 16)
ring = mmap.mmap(fd, size, offset=0)
cring = ring if p[5] & 1 else mmap.mmap(fd, size, offset=0x8000000)
sqes = mmap.mmap(fd, p[0] * 64, offset=0x10000000)
u32 = lambda m, at: struct.unpack_from("<I", m, at)[0]
keep = []


def do(op, f, addr, length=0, off=0, flags=0):
    buf = ctypes.create_string_buffer(addr, len(addr) + 1)
    keep.append(buf)
    tail = u32(ring, sq[1])
    i = tail & u32(ring, sq[2])
    sqes[i * 64 : i * 64 + 64] = struct.pack("<BBHiQQIIQ", op, 16 if how == "worker" else 0, 0, f, off, ctypes.addressof(buf), length, flags, op).ljust(64, b"\0")
    struct.pack_into("<I", ring, sq[6] + i * 4, i)
    struct.pack_into("<I", ring, sq[1], tail + 1)
    if libc.syscall(426, fd, 1, 1, 3 if how == "poll" else 1, None, 0) < 0:
        sys.exit(f"io_uring_enter: {os.strerror(ctypes.get_errno())}")
    head = u32(cring, cq[0])
    while head == u32(cring, cq[1]):
        time.sleep(0.01)
    res = struct.unpack_from("<i", cring, cq[5] + (head & u32(cring, cq[2])) * 16 + 8)[0]
    struct.pack_into("<I", cring, cq[0], head + 1)
    print(op, res, os.strerror(-res) if res < 0 else "", flush=True)
    return res


OPENAT, CONNECT, SEND = 18, 16, 26
do(OPENAT, -100, file.encode())
do(OPENAT, -100, new.encode(), 0o600, 0, os.O_CREAT | os.O_WRONLY | os.O_APPEND)
s = socket.socket()
do(CONNECT, s.fileno(), struct.pack("<H", socket.AF_INET) + struct.pack(">H", int(port)) + socket.inet_aton(host) + bytes(8), 0, 16)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.connect((host, 53))
q = struct.pack(">6H", 1, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0\0\1\0\1"
do(SEND, u.fileno(), q, len(q))
time.sleep(300)
