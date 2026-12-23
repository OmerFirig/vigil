# SPDX-License-Identifier: Apache-2.0
"""Try to open every BPF map (read-write, then read-only) and every link by
id, as an attacker with root would before deleting denies or detaching
programs. Prints JSON: how many opens were refused with EPERM, by kind and
by map name."""
import ctypes, ctypes.util, errno, json, os, struct

libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
SYS_BPF = 321  # x86_64
MAP_GET_NEXT_ID, MAP_GET_FD_BY_ID = 12, 14
LINK_GET_FD_BY_ID, LINK_GET_NEXT_ID = 30, 31
OBJ_GET_INFO_BY_FD = 15
F_RDONLY = 1 << 3

def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(attr, 128)
    r = libc.syscall(SYS_BPF, cmd, buf, 128)
    return r, ctypes.get_errno(), buf.raw

def ids(next_cmd):
    out, start = [], 0
    while True:
        r, e, raw = bpf(next_cmd, struct.pack("III", start, 0, 0))
        if r < 0:
            return out
        start = struct.unpack_from("I", raw, 4)[0]
        out.append(start)

def map_name(fd):
    info = ctypes.create_string_buffer(256)
    r, _, _ = bpf(OBJ_GET_INFO_BY_FD, struct.pack("IIQ", fd, 256, ctypes.addressof(info)))
    return info.raw[24:40].split(b"\0")[0].decode() if r == 0 else "?"

res = {"map_rw_eperm": [], "map_ro_ok": 0, "map_ro_eperm": 0, "link_eperm": 0, "link_ok": 0}
for i in ids(MAP_GET_NEXT_ID):
    r, e, _ = bpf(MAP_GET_FD_BY_ID, struct.pack("III", i, 0, 0))
    if r >= 0:
        os.close(r)
    elif e == errno.EPERM:
        ro, e2, _ = bpf(MAP_GET_FD_BY_ID, struct.pack("III", i, 0, F_RDONLY))
        name = map_name(ro) if ro >= 0 else "?"
        res["map_rw_eperm"].append(name)
        if ro >= 0:
            res["map_ro_ok"] += 1
            os.close(ro)
        elif e2 == errno.EPERM:
            res["map_ro_eperm"] += 1
for i in ids(LINK_GET_NEXT_ID):
    r, e, _ = bpf(LINK_GET_FD_BY_ID, struct.pack("III", i, 0, 0))
    if r >= 0:
        res["link_ok"] += 1
        os.close(r)
    elif e == errno.EPERM:
        res["link_eperm"] += 1
print(json.dumps(res))
