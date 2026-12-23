# SPDX-License-Identifier: Apache-2.0
"""Accepts one connection on 127.0.0.1:4444 and records when it was
accepted and closed (CLOCK_MONOTONIC seconds) in /tmp/listener.json."""
import json
import socket
import time

def save(state):
    with open("/tmp/listener.json.tmp", "w") as f:
        json.dump(state, f)
    import os
    os.replace("/tmp/listener.json.tmp", "/tmp/listener.json")

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 4444))
s.listen(1)
save({"listening": True})
c, _ = s.accept()
state = {"listening": True, "accepted": time.monotonic()}
save(state)
c.settimeout(None)
while c.recv(4096):
    pass
state["closed"] = time.monotonic()
save(state)
