"""
Minimal, read-only BACnet/IP decoder for Building Shield.

It understands just enough of the protocol to answer three questions:
  1. Which controllers are on this network? (I-Am announcements)
  2. Is anyone changing settings? (WriteProperty / WritePropertyMultiple)
  3. Is anyone doing something risky? (restarts, disabling communication,
     uploading files/firmware, creating or deleting objects)

Nothing in this module sends traffic. It only decodes bytes it is given.
"""

BACNET_PORT = 47808  # 0xBAC0

# --- Lookup tables (subset of the BACnet standard) -------------------------

OBJECT_TYPES = {
    0: "analog-input", 1: "analog-output", 2: "analog-value",
    3: "binary-input", 4: "binary-output", 5: "binary-value",
    6: "calendar", 8: "device", 10: "file", 13: "multi-state-input",
    14: "multi-state-output", 17: "schedule", 19: "multi-state-value",
    20: "trend-log",
}

PROPERTIES = {
    77: "object-name", 81: "out-of-service", 85: "present-value",
    87: "priority-array", 104: "relinquish-default", 123: "weekly-schedule",
}

# Vendor IDs are assigned by ASHRAE. A few common building-controls vendors;
# check the official list (bacnet.org/vendorid) before relying on these.
VENDORS = {
    2: "Trane", 5: "Johnson Controls", 7: "Siemens", 8: "Delta Controls",
    17: "Honeywell", 24: "Automated Logic", 36: "Tridium",
}

CONFIRMED_SERVICES = {
    6: "AtomicReadFile", 7: "AtomicWriteFile", 10: "CreateObject",
    11: "DeleteObject", 12: "ReadProperty", 14: "ReadPropertyMultiple",
    15: "WriteProperty", 16: "WritePropertyMultiple",
    17: "DeviceCommunicationControl", 20: "ReinitializeDevice",
}

UNCONFIRMED_SERVICES = {
    0: "I-Am", 1: "I-Have", 2: "UnconfirmedCOVNotification",
    6: "TimeSynchronization", 7: "Who-Has", 8: "Who-Is",
    9: "UTCTimeSynchronization",
}

# How worrying each service is when seen on the network.
RISK = {
    "WriteProperty": "info",
    "WritePropertyMultiple": "info",
    "CreateObject": "medium",
    "DeleteObject": "medium",
    "AtomicWriteFile": "high",            # program or firmware upload
    "DeviceCommunicationControl": "high",  # can silence a controller
    "ReinitializeDevice": "high",          # restarts a controller
}


class DecodeError(Exception):
    """The bytes are not a BACnet/IP message at all."""


class MalformedError(DecodeError):
    """The message starts like BACnet/IP but is broken or cut short.
    On a real network this can mean a faulty device or someone probing it."""


def _object_id(raw4):
    value = int.from_bytes(raw4, "big")
    obj_type = value >> 22
    instance = value & 0x3FFFFF
    return OBJECT_TYPES.get(obj_type, f"type-{obj_type}"), instance


def _read_tag(data, i):
    """Return (tag_number, is_context, length, value_start) for the tag at i."""
    if i >= len(data):
        raise DecodeError("tag past end of data")
    b = data[i]
    tag_number = b >> 4
    is_context = bool(b & 0x08)
    length = b & 0x07
    i += 1
    if tag_number == 15:  # extended tag number
        tag_number = data[i]
        i += 1
    if length == 5:  # extended length
        length = data[i]
        i += 1
        if length == 254:
            length = int.from_bytes(data[i:i + 2], "big")
            i += 2
    return tag_number, is_context, length, i


def _decode_i_am(body):
    """I-Am: object id, max APDU, segmentation, vendor id (application tags)."""
    values = []
    i = 0
    while i < len(body) and len(values) < 4:
        tag, _ctx, length, start = _read_tag(body, i)
        values.append((tag, body[start:start + length]))
        i = start + length
    if len(values) < 4 or values[0][0] != 12:
        raise DecodeError("malformed I-Am")
    obj_type, instance = _object_id(values[0][1])
    vendor_id = int.from_bytes(values[3][1], "big")
    return {
        "device_instance": instance,
        "object_type": obj_type,
        "vendor_id": vendor_id,
        "vendor": VENDORS.get(vendor_id, f"vendor {vendor_id}"),
    }


def _decode_write_target(body):
    """WriteProperty: context tag [0] object id, [1] property id."""
    target = {}
    try:
        tag, ctx, length, start = _read_tag(body, 0)
        if ctx and tag == 0 and length == 4:
            obj_type, instance = _object_id(body[start:start + 4])
            target["object"] = f"{obj_type} {instance}"
            tag, ctx, length, start2 = _read_tag(body, start + 4)
            if ctx and tag == 1:
                prop = int.from_bytes(body[start2:start2 + length], "big")
                target["property"] = PROPERTIES.get(prop, f"property {prop}")
    except (DecodeError, IndexError):
        pass
    return target


def decode(payload):
    """
    Decode one UDP payload sent to or from port 47808.
    Returns a dict describing the message, or raises DecodeError.
    """
    if len(payload) < 4 or payload[0] != 0x81:
        raise DecodeError("not BACnet/IP (bad BVLC type)")
    function = payload[1]
    i = 4
    if function == 0x04:  # Forwarded-NPDU carries the original sender's address
        i += 6
    elif function not in (0x0A, 0x0B):  # unicast / broadcast NPDU
        return {"kind": "bvlc", "bvlc_function": function}

    # NPDU
    if i + 2 > len(payload) or payload[i] != 0x01:
        raise MalformedError("network header missing or wrong version")
    control = payload[i + 1]
    i += 2
    try:
        if control & 0x20:  # destination network present
            dlen = payload[i + 2]
            i += 3 + dlen
        if control & 0x08:  # source network present
            slen = payload[i + 2]
            i += 3 + slen
    except IndexError:
        raise MalformedError("network header cut short")
    if control & 0x20:
        i += 1  # hop count
    if control & 0x80:
        return {"kind": "network-message"}

    # APDU
    if i >= len(payload):
        raise MalformedError("header promises a message but none follows")
    pdu_type = payload[i] >> 4
    if pdu_type == 1:  # unconfirmed request
        service = UNCONFIRMED_SERVICES.get(payload[i + 1], f"unconfirmed-{payload[i + 1]}")
        msg = {"kind": "request", "service": service, "confirmed": False}
        if service == "I-Am":
            msg.update(_decode_i_am(payload[i + 2:]))
        return msg
    if pdu_type == 0:  # confirmed request
        segmented = bool(payload[i] & 0x08)
        j = i + 3 + (2 if segmented else 0)
        code = payload[j]
        service = CONFIRMED_SERVICES.get(code, f"confirmed-{code}")
        msg = {"kind": "request", "service": service, "confirmed": True}
        if service == "WriteProperty":
            msg.update(_decode_write_target(payload[j + 1:]))
        return msg
    return {"kind": "response", "pdu_type": pdu_type}
