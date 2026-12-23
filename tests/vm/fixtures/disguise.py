# SPDX-License-Identifier: Apache-2.0
# ld.so python3 disguise.py <program> <python code>: makes /proc/self/exe point to another
# program, then runs the code. PR_SET_MM_MAP allows it once the old program's
# file is not mapped any more, so its pages are replaced by copies first.
# Needs CAP_CHECKPOINT_RESTORE or CAP_SYS_ADMIN in the user namespace: any
# user has them after `unshare -r`. Started through ld.so (or a copy of it),
# because that is then the program to replace: Python's own data would change
# while it is copied.
import ctypes, os, struct, sys

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = libc.mremap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mremap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_int, ctypes.c_void_p]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.sbrk.restype = ctypes.c_void_p

own = os.readlink("/proc/self/exe")
for line in open("/proc/self/maps").readlines():
    f = line.split(None, 5)
    if len(f) < 6 or f[5].strip() != own:
        continue
    a, b = (int(x, 16) for x in f[0].split("-"))
    prot = sum(bit for c, bit in zip(f[1], (1, 2, 4)) if c != "-")
    new = libc.mmap(None, b - a, 3, 0x22, -1, 0)  # PRIVATE | ANONYMOUS
    if prot & 1:
        ctypes.memmove(new, a, b - a)
    libc.mprotect(new, b - a, prot)
    libc.mremap(new, b - a, b - a, 3, a)  # MAYMOVE | FIXED

s = open("/proc/self/stat").read().rsplit(")", 1)[1].split()
v = lambda n: int(s[n - 3])
fd = os.open(sys.argv[1], os.O_RDONLY)
m = struct.pack("12QII", v(26), v(27), v(45), v(46), v(47), libc.sbrk(0), v(28), v(48), v(49), v(50), v(51), 0, 0, fd)
if libc.prctl(35, ctypes.c_ulong(14), m, ctypes.c_ulong(len(m)), ctypes.c_ulong(0)):  # PR_SET_MM, PR_SET_MM_MAP
    print("disguise failed:", os.strerror(ctypes.get_errno()))
print("exe is", os.readlink("/proc/self/exe"), flush=True)
exec(sys.argv[2])
