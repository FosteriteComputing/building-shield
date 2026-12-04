#!/usr/bin/env python3
"""
Creates two FAKE BACnet/IP capture files so you can try Building Shield
without a real building:

  test_data/day1_normal.pcap  - a normal weekday: controllers announce
                                themselves, the building's own workstation
                                changes a setpoint.
  test_data/day2_attack.pcap  - a simulated night-time intrusion: an unknown
                                laptop joins, changes settings, disables a
                                controller's communication and restarts it.
"""
import datetime as dt
import os
import socket
import struct

FRONT_END = "10.0.5.10"      # the building's own workstation (trusted)
INTRUDER = "10.0.9.77"       # unknown laptop
CONTROLLERS = [              # (ip, device instance, vendor id)
    ("10.0.5.21", 1001, 5), ("10.0.5.22", 1002, 5), ("10.0.5.23", 2001, 17),
    ("10.0.5.24", 2002, 17), ("10.0.5.25", 3001, 36),
]


def obj_id(obj_type, instance):
    return struct.pack("!I", (obj_type << 22) | instance)


def bvlc(function, npdu_apdu):
    return bytes([0x81, function]) + struct.pack("!H", 4 + len(npdu_apdu)) + npdu_apdu


def i_am(instance, vendor_id):
    apdu = (b"\x10\x00" + b"\xC4" + obj_id(8, instance) + b"\x22\x05\xC4"
            + b"\x91\x00" + b"\x21" + bytes([vendor_id]))
    npdu = b"\x01\x20\xFF\xFF\x00\xFF"  # global broadcast
    return bvlc(0x0B, npdu + apdu)


def write_property(invoke, obj_type, instance, prop, value_bytes):
    apdu = (bytes([0x00, 0x05, invoke, 0x0F]) + b"\x0C" + obj_id(obj_type, instance)
            + b"\x19" + bytes([prop]) + b"\x3E" + value_bytes + b"\x3F")
    return bvlc(0x0A, b"\x01\x04" + apdu)


def confirmed(invoke, service, body):
    return bvlc(0x0A, b"\x01\x04" + bytes([0x00, 0x05, invoke, service]) + body)


def frame(src_ip, dst_ip, payload):
    udp = struct.pack("!HHHH", 47808, 47808, 8 + len(payload), 0) + payload
    total = 20 + len(udp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 17, 0,
                     socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    eth = b"\xff" * 6 + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + ip + udp


def write_pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for when, src, dst, payload in packets:
            data = frame(src, dst, payload)
            ts = when.timestamp()
            f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(data), len(data)))
            f.write(data)


def main():
    os.makedirs("test_data", exist_ok=True)
    day1 = dt.datetime(2026, 12, 7, 9, 0)  # Monday morning
    pkts = [(day1 + dt.timedelta(seconds=i), ip, "10.0.5.255", i_am(inst, vid))
            for i, (ip, inst, vid) in enumerate(CONTROLLERS)]
    # Normal work: the trusted workstation changes a setpoint to 22.0
    pkts.append((day1 + dt.timedelta(hours=2), FRONT_END, "10.0.5.21",
                 write_property(1, 2, 3, 85, b"\x44\x41\xb0\x00\x00")))
    pkts.append((day1 + dt.timedelta(hours=2, seconds=1), "10.0.5.30", "10.0.5.21",
                 b"\x00\x01garbage"))  # a non-BACnet packet on the port
    write_pcap("test_data/day1_normal.pcap", pkts)

    night = dt.datetime(2026, 12, 9, 2, 0)  # Wednesday, 2 a.m.
    pkts = [(night + dt.timedelta(seconds=i), ip, "10.0.5.255", i_am(inst, vid))
            for i, (ip, inst, vid) in enumerate(CONTROLLERS)]
    pkts += [
        (night + dt.timedelta(minutes=1), "10.0.9.50", "10.0.5.255", i_am(9999, 99)),
        (night + dt.timedelta(minutes=3), INTRUDER, "10.0.5.21",
         write_property(7, 2, 3, 85, b"\x44\x42\x48\x00\x00")),        # setpoint to 50.0
        (night + dt.timedelta(minutes=4), INTRUDER, "10.0.5.23",
         write_property(8, 4, 1, 81, b"\x91\x01")),                     # out-of-service = true
        (night + dt.timedelta(minutes=5), INTRUDER, "10.0.5.23",
         confirmed(9, 17, b"\x19\x01")),                                 # disable communication
        (night + dt.timedelta(minutes=6), INTRUDER, "10.0.5.22",
         confirmed(10, 20, b"\x09\x00")),                                # cold restart
    ]
    write_pcap("test_data/day2_attack.pcap", pkts)
    print("Wrote test_data/day1_normal.pcap and test_data/day2_attack.pcap (fake data)")


if __name__ == "__main__":
    main()
