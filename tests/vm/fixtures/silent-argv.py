# SPDX-License-Identifier: Apache-2.0
"""A process whose command line lies in a file that never answers: a FUSE file
system without a library that leaves every READ open. Whoever reads the memory
through the page fault handler waits forever. Prints `ready <pid>`."""
import ctypes, os, struct, sys, time

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
where = sys.argv[1]
os.makedirs(where, exist_ok=True)
fd = os.open("/dev/fuse", os.O_RDWR)
opts = f"fd={fd},rootmode=40000,user_id=0,group_id=0,allow_other".encode()
if libc.mount(b"vt99", where.encode(), b"fuse", 0, opts):
    sys.exit(f"mount: {os.strerror(ctypes.get_errno())}")


def attr(node):
    mode, size = (0o40755, 0) if node == 1 else (0o100644, 4096)
    return struct.pack("<6Q10I", node, size, 8, 0, 0, 0, 0, 0, 0, mode, 1, 0, 0, 0, 4096, 0)


if os.fork() == 0:
    f = os.open(where + "/f", os.O_RDONLY)
    a = libc.mmap(None, 4096, 1, 2, f, 0)  # PROT_READ, MAP_PRIVATE
    for what, addr in ((8, a), (9, a + 100)):  # PR_SET_MM: ARG_START, ARG_END
        if libc.prctl(35, what, ctypes.c_ulong(addr), 0, 0):
            sys.exit(f"prctl: {os.strerror(ctypes.get_errno())}")
    print("ready", os.getpid(), flush=True)
    time.sleep(600)
    os._exit(0)
while True:
    req = os.read(fd, 1 << 20)
    _, op, unique, node = struct.unpack_from("<IIQQ", req)
    if op in (2, 15, 36, 42):  # FORGET, READ, INTERRUPT, BATCH_FORGET: silence
        continue
    err, out = 0, b""
    if op == 26:  # INIT
        out = struct.pack("<4I2H2I2H8I", 7, 31, 0, 0, 8, 8, 4096, 1, 1, 0, *[0] * 8)
    elif op == 1:  # LOOKUP
        out = struct.pack("<4Q2I", 2, 1, 600, 600, 0, 0) + attr(2)
    elif op == 3:  # GETATTR
        out = struct.pack("<Q2I", 600, 0, 0) + attr(node)
    elif op == 14:  # OPEN
        out = struct.pack("<Q2I", 1, 0, 0)
    else:
        err = -38
    os.write(fd, struct.pack("<IiQ", 16 + len(out), err, unique) + out)
