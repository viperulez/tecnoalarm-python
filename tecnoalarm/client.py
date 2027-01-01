"""
Tecnoalarm panel client library.

Implements the DLE protocol with AES-128-CFB encryption over TCP port 10001.
Supports 16 panel models (TP42/E, TP312/E, TP440/E, TP888/E/P/PE,
EV50/E, EV150/E, EV424/E).

Requires: cryptography
"""

import logging
import os
import socket
import struct
import time
from datetime import datetime, timedelta

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
try:
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:
    from cryptography.hazmat.primitives.ciphers.modes import CFB

logger = logging.getLogger("tecnoalarm")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DLE, STX, ACK, RDY, NAK, BUSY = 0x10, 0x02, 0x06, 0x0C, 0x15, 0x0F

# DLE record types (hex notation; decimal = hex value)
REC_CLOCK       = 0x0001  # 1    — panel clock
REC_BRIDGE      = 0x0900  # 2304 — bridge wrapper
REC_AUTH        = 0x0901  # 2305 — authentication
REC_OPER        = 0x0902  # 2306 — operations (arm/disarm/remote/etc.)
REC_PROG_DESC   = 0x0903  # 2307 — program description
REC_REMOTE_DESC = 0x0904  # 2308 — remote description (TP models)
REC_CODE_DESC   = 0x0905  # 2309 — code description
REC_ZONE_DESC   = 0x0906  # 2310 — zone description
REC_LOG_START   = 0x0907  # 2311 — start event log session
REC_LOG_READ    = 0x0908  # 2312 — read event log batch
REC_PANEL_INFO  = 0x0909  # 2313 — panel information (model, etc.)
REC_PERMISSIONS = 0x090A  # 2314 — user permissions
REC_ZONE_STATUS = 0x090C  # 2316 — zone status batch
REC_GROUP       = 0x090D  # 2317 — program/remote group status (TP)
REC_PANEL_STATE = 0x090E  # 2318 — panel status (voltages, flags)
REC_PRIORITY    = 0x090F  # 2319 — priority (sent before operations)
REC_ISOLATE     = 0x0910  # 2320 — isolate zone
REC_REINTEGRATE = 0x0911  # 2321 — reintegrate zone
REC_EV_REMOTE   = 0x0923  # 2339 — Evolution remote description
REC_EV_GROUP    = 0x0924  # 2340 — Evolution program/remote status

# Operation codes for REC_OPER (MKOPER payload byte 0)
OP_ARM           = 3
OP_DISARM        = 4
OP_PARTIAL_START = 7
OP_PARTIAL_END   = 8
OP_REMOTE_SET    = 11
OP_REMOTE_RESET  = 12
OP_MEM_CLEAR     = 16
OP_OPEN_ZONES    = 24

MODELS = {
    13: "TP256", 24: "TP512C", 25: "TP96V",
    29: "TP828P", 30: "TP828G", 31: "TP828PE", 32: "TP828GE",
    33: "TP888", 34: "TP888E", 35: "TP440", 36: "TP440E",
    38: "TP42", 39: "TP42E", 40: "TP828BS", 41: "TP28PBS",
    42: "EV424", 43: "EV424E", 44: "TP440BS",
    45: "TP888P", 46: "TP888PE", 47: "TP312", 48: "TP312E",
    49: "EV50", 50: "EV50E", 57: "EV150", 58: "EV150E",
}

EVOLUTION_MODELS = {49, 50, 57, 58}
LONG_TEXT_MODELS = {35, 36, 38, 39, 42, 43, 44, 45, 46, 47, 48, 49, 50, 57, 58}

# (max_programs, max_remotes, max_zones, max_codes, max_events)
MODEL_LIMITS = {
    13: (32, 16, 256, 201, 2000),
    24: (32, 32, 512, 301, 2000),
    25: (8, 8, 96, 201, 2000),
    29: (8, 8, 28, 121, 1500), 30: (8, 8, 28, 121, 1500),
    31: (8, 8, 28, 121, 1500), 32: (8, 8, 28, 121, 1500),
    33: (8, 8, 88, 201, 1500), 34: (8, 8, 88, 201, 1500),
    35: (32, 32, 440, 301, 2000), 36: (32, 32, 440, 301, 2000),
    38: (8, 8, 42, 121, 1500), 39: (8, 8, 42, 121, 1500),
    40: (8, 8, 28, 121, 1500), 41: (8, 8, 28, 121, 1500),
    42: (6, 6, 24, 49, 2000), 43: (6, 6, 24, 49, 2000),
    44: (32, 32, 440, 301, 2000),
    45: (16, 16, 88, 201, 1500), 46: (16, 16, 88, 201, 1500),
    47: (32, 32, 312, 301, 2000), 48: (32, 32, 312, 301, 2000),
    49: (8, 32, 50, 121, 2000), 50: (8, 32, 50, 121, 2000),
    57: (16, 32, 150, 201, 2000), 58: (16, 32, 150, 201, 2000),
}

PROGRAM_STATES = {
    0: "disarmed", 1: "pre_exit", 2: "exit", 3: "armed",
    4: "partial_exit", 5: "partial", 6: "partial_end",
}

GENERAL_STATUS_BITS = (
    ("standby", "fault", "battery_alarm", "power_alarm",
     "tamper_active", "anomaly_active", "robbery_active", "technical_active"),
    ("chime", "line_status", "prealarm", "program_alarm",
     "access_denied", "alarm", "system_ok", "cellular_status"),
    ("tamper_alarm", "anomaly_alarm", "false_code_alarm", "false_key_alarm",
     "alive_alarm", "mask_alarm", "robbery_alarm", "technical_alarm"),
    ("generic_memory", "exit_time", "maintenance", "call_active",
     "partial_warning", "automatic_warning", "zones_isolated", "mask_active"),
    ("tamper_memory", "anomaly_memory", "false_code_memory", "false_key_memory",
     "call_memory", "battery_memory", "power_memory", "line_memory"),
    ("cellular_memory", "voice_memory_expired", "answerer_on", "internal_siren",
     "external_siren", "output_1", "output_2", "local_expansion"),
    ("panic", "failure_alarm", "failure_active", "mask_key_active",
     "output_3", "output_4", "isolation_inhibited", "failure_memory"),
    ("tecno_out_int_siren", "tecno_out_ext_siren", "tecno_out_1", "tecno_out_2",
     "tecno_out_3", "tecno_out_4", "reserved_6", "reserved_7"),
)


def get_limits(model_id):
    prg, rem, zon, cod, evt = MODEL_LIMITS.get(model_id, (8, 8, 28, 121, 1500))
    return {"programs": prg, "remotes": rem, "zones": zon, "codes": cod, "events": evt}


def group_layout(model_id):
    """(record, response_length, remote_bytes, program_offset, program_count)."""
    rec = REC_EV_GROUP if model_id in EVOLUTION_MODELS else REC_GROUP
    if model_id == 13:
        return rec, 34, 2, 2, 32
    if model_id in (24, 35, 36, 44, 47, 48):
        return rec, 36, 4, 4, 32
    if model_id in (57, 58):
        return rec, 64, 4, 32, 16
    if model_id in (45, 46):
        return rec, 20, 4, 4, 16
    if model_id in (49, 50):
        return rec, 64, 4, 32, 8
    if model_id in (42, 43):
        return rec, 12, 2, 4, 6
    return rec, 12, 4, 4, 8


def desc_params(kind, model_id):
    """(record, response_length) for a description type."""
    if kind == "program":
        return REC_PROG_DESC, 32 if model_id in LONG_TEXT_MODELS else 24
    if kind == "remote":
        if model_id in EVOLUTION_MODELS:
            return REC_EV_REMOTE, 38
        return REC_REMOTE_DESC, 34 if model_id in LONG_TEXT_MODELS else 26
    if kind == "zone":
        return REC_ZONE_DESC, 32 if model_id in LONG_TEXT_MODELS else 24
    if kind == "code":
        return REC_CODE_DESC, 24 if model_id in LONG_TEXT_MODELS else 16
    raise ValueError(f"unknown description type {kind!r}")


# ---------------------------------------------------------------------------
# Protocol helpers
# ---------------------------------------------------------------------------

def crc16(data):
    value = 0xFFFF
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0xA001 if value & 1 else 0)
    return value & 0xFFFF


def make_key(passphrase):
    return bytes(ord(c) & 0xFF for c in passphrase[:16].ljust(16))


def dle_frame(record, session=0, index=0, payload=b""):
    body = struct.pack("<HHHHHH", REC_BRIDGE, session, len(payload) + 6,
                       record, index, len(payload)) + payload
    frame = body + struct.pack("<H", crc16(body))
    return bytes((DLE, STX)) + frame.replace(b"\x10", b"\x10\x10")


class Connection:
    def __init__(self, host, port, key, timeout=10.0):
        self.host = host
        self.port = port
        self.sock = None
        try:
            self.sock = socket.create_connection((host, port), timeout=timeout)
            self.sock.settimeout(timeout)
            iv = os.urandom(16)
            cipher = Cipher(algorithms.AES(key), CFB(iv))
            self.tx = cipher.encryptor()
            self.rx_cipher = cipher.decryptor()
            time.sleep(0.5)
            self.sock.sendall(iv)
            logger.debug("TCP connected to %s:%d, IV sent", host, port)
        except Exception:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def send(self, plaintext):
        self.sock.sendall(self.tx.update(plaintext))

    def recv_raw(self, length):
        buf = bytearray()
        while len(buf) < length:
            part = self.sock.recv(length - len(buf))
            if not part:
                raise ConnectionError("connection closed by panel")
            buf.extend(part)
        return self.rx_cipher.update(bytes(buf))

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None
            logger.debug("connection closed")


def dle_exchange(conn, record, payload=b"", expected=0, session=0, index=0):
    logger.debug("TX record=0x%04X index=%d payload=%d bytes", record, index, len(payload))
    conn.send(dle_frame(record, session, index, payload))

    control = conn.recv_raw(2)
    if control == bytes((DLE, BUSY)):
        logger.debug("BUSY received, waiting for real control")
        control = conn.recv_raw(2)
    if control == bytes((DLE, ACK)):
        if expected:
            raise OSError(f"panel returned ACK without expected {expected} bytes of data")
        logger.debug("RX ACK (no data)")
        return b""
    if control == bytes((DLE, NAK)):
        raise OSError("panel rejected the request (NAK)")
    if control != bytes((DLE, RDY)):
        raise OSError(f"unexpected control: {control.hex()}")

    total = expected + 14
    response = bytearray()
    while len(response) < total:
        byte = conn.recv_raw(1)
        if byte == b"\x10":
            esc = conn.recv_raw(1)
            if esc != b"\x10":
                raise OSError(f"invalid DLE escape: 10 {esc.hex()}")
        response.extend(byte)

    got_crc = struct.unpack_from("<H", response, len(response) - 2)[0]
    if got_crc != crc16(response[:-2]):
        raise OSError("CRC mismatch")
    hdr = struct.unpack_from("<6H", response)
    if hdr[3] != record:
        raise OSError(f"record mismatch: expected 0x{record:04X}, got 0x{hdr[3]:04X}")
    if hdr[5] != expected:
        raise OSError(f"payload length mismatch: expected {expected}, got {hdr[5]}")

    logger.debug("RX record=0x%04X payload=%d bytes", hdr[3], hdr[5])
    return bytes(response[12:-2])


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

def login(conn, appid, code):
    clock = dle_exchange(conn, REC_CLOCK, expected=10)
    logger.info("clock handshake OK")

    auth = bytearray(48)
    struct.pack_into("<H", auth, 0, appid)
    for i, digit in enumerate(code):
        auth[2 + i] = int(digit)
    auth[8] = 1

    reply = dle_exchange(conn, REC_AUTH, bytes(auth), expected=3)
    if reply[0] != ACK:
        raise OSError(f"authentication denied: {reply.hex()}")
    session = struct.unpack_from("<H", reply, 1)[0]
    logger.info("authenticated, session=%d master=%s", session, session == 1)
    return session, clock


# ---------------------------------------------------------------------------
# Panel info and status
# ---------------------------------------------------------------------------

def read_panel_info(conn, session):
    raw = dle_exchange(conn, REC_PANEL_INFO, expected=16, session=session)
    model_id = raw[0]
    limits = get_limits(model_id)
    return {
        "model_id": model_id,
        "model": MODELS.get(model_id, f"model-{model_id}"),
        "firmware_nature": raw[1],
        **limits,
        "raw": raw.hex(),
    }


def read_panel_status(conn, session):
    data = dle_exchange(conn, REC_PANEL_STATE, expected=16, session=session)
    general = data[8:16]
    flags = {
        name: bool(general[byte_idx] & (1 << bit))
        for byte_idx, names in enumerate(GENERAL_STATUS_BITS)
        for bit, name in enumerate(names)
    }
    flags.update(
        battery=flags["battery_alarm"] or flags["battery_memory"],
        powerless=flags["power_alarm"] or flags["power_memory"],
        tamper=flags["tamper_active"] or flags["tamper_memory"],
        anomaly=flags["anomaly_active"] or flags["anomaly_memory"],
        false_code=flags["false_code_alarm"] or flags["false_code_memory"],
        false_key=flags["false_key_alarm"] or flags["false_key_memory"],
    )
    return {
        "firmware_nature": data[0], "firmware_release": data[1],
        "hardware_release": data[2],
        "vocabulary_nature": data[3], "vocabulary_release": data[4],
        "supply_voltage_raw": data[5], "battery_voltage_raw": data[6],
        "phone_call_active": bool(data[7] & 0x01),
        "answerer_active": bool(data[7] & 0x02),
        "secure_connection": bool(data[7] & 0x04),
        "general": flags,
        "raw": data.hex(),
    }


# ---------------------------------------------------------------------------
# Group status (programs + remotes)
# ---------------------------------------------------------------------------

def read_group_status(conn, session, model_id):
    rec, length, remote_bytes, prog_offset, prog_count = group_layout(model_id)
    data = dle_exchange(conn, rec, expected=length, session=session)
    limits = get_limits(model_id)

    remote_bits = int.from_bytes(data[:remote_bytes], "little")
    remotes = [
        {"remote": i + 1, "on": bool(remote_bits & (1 << i))}
        for i in range(limits["remotes"])
    ]

    programs = []
    for i in range(min(prog_count, limits["programs"])):
        val = data[prog_offset + i] if (prog_offset + i) < len(data) else 0
        state = val & 0x0F
        programs.append({
            "program": i + 1,
            "state": state,
            "state_name": PROGRAM_STATES.get(state, f"unknown({state})"),
            "armed": state != 0,
            "prealarm": bool(val & 0x10),
            "alarm": bool(val & 0x20),
            "alarm_memory": bool(val & 0x40),
        })

    return {"programs": programs, "remotes": remotes, "raw": data.hex()}


# ---------------------------------------------------------------------------
# Permissions
# ---------------------------------------------------------------------------

def read_permissions(conn, session, model_id):
    length = 12 if model_id in (35, 36, 47, 48) else 8
    data = dle_exchange(conn, REC_PERMISSIONS, expected=length,
                        session=session, index=session)
    mask = int.from_bytes(data[:4], "little")
    limits = get_limits(model_id)

    remote_flag_offset = (4 if model_id in (35, 36, 47, 48, 57, 58) else 0) + 6
    remote_access = (
        not bool(data[remote_flag_offset] & 0x02)
        if remote_flag_offset < len(data) else None
    )

    return {
        "program_mask": mask,
        "programs": [i + 1 for i in range(limits["programs"]) if mask & (1 << i)],
        "remote_access": remote_access,
        "raw": data.hex(),
    }


# ---------------------------------------------------------------------------
# Descriptions (names)
# ---------------------------------------------------------------------------

def read_description(conn, session, kind, index, model_id, nationality=0):
    rec, length = desc_params(kind, model_id)
    raw = dle_exchange(conn, rec, expected=length, session=session, index=index)
    encoding = "iso-8859-7" if nationality == 5 else "utf-8"
    text = raw[:16].split(b"\0", 1)[0].decode(encoding, errors="replace").rstrip()
    fallback = {"program": "P", "remote": "T", "zone": "Z", "code": "Cod"}
    return text or f"{fallback[kind]}{index + 1}"


def read_all_descriptions(conn, session, kind, model_id, nationality=0, start=0, count=None):
    limits = get_limits(model_id)
    maximum = limits["codes"] if kind == "code" else limits[f"{kind}s"]
    if count is None:
        count = maximum - start
    return [
        {kind: i + 1, "name": read_description(conn, session, kind, i, model_id, nationality)}
        for i in range(start, min(start + count, maximum))
    ]


# ---------------------------------------------------------------------------
# Zone status
# ---------------------------------------------------------------------------

def read_zone_batch(conn, session, start, count):
    raw = dle_exchange(conn, REC_ZONE_STATUS,
                       payload=struct.pack("<H", count),
                       expected=count * 4, session=session, index=start)
    zones = []
    for i in range(count):
        d = raw[i * 4: i * 4 + 4]
        zones.append({
            "zone": start + i + 1,
            "isolated": bool(d[0] & 0x01),
            "open": bool(d[0] & 0x02 or d[3] & 0x02),
            "raw": d.hex(),
        })
    return zones


def read_all_zones(conn, session, model_id):
    max_z = get_limits(model_id)["zones"]
    result = []
    for start in range(0, max_z, 25):
        batch = min(25, max_z - start)
        result.extend(read_zone_batch(conn, session, start, batch))
    return result


# ---------------------------------------------------------------------------
# Event log
# ---------------------------------------------------------------------------

def decode_event(index, data):
    if data[:4] == b"\xff\xff\xff\xff":
        return None
    seconds = int.from_bytes(data[4:8], "little")
    ts = datetime(2000, 1, 1) + timedelta(seconds=seconds)
    return {
        "index": index,
        "timestamp": ts.isoformat(sep=" "),
        "event": data[0] | ((data[1] << 8) & 0x300),
        "argument": data[2] | ((data[3] << 8) & 0x300),
        "detail_1": (data[1] >> 2) & 0x3F,
        "detail_2": (data[3] >> 2) & 0x3F,
        "raw": data.hex(),
    }


def read_events(conn, session, model_id, limit=50):
    capacity = get_limits(model_id)["events"]
    wanted = capacity if limit == 0 else min(limit, capacity)

    start_index = int.from_bytes(
        dle_exchange(conn, REC_LOG_START, expected=2, session=session), "little")

    result = []
    while len(result) < wanted:
        batch = min(12, wanted - len(result))
        raw = dle_exchange(conn, REC_LOG_READ,
                           payload=struct.pack("<H", batch),
                           expected=batch * 8, session=session,
                           index=len(result) + 1)
        for i in range(batch):
            ev = decode_event(len(result) + 1, raw[i * 8: i * 8 + 8])
            if ev is None:
                return {"start_index": start_index, "events": result}
            result.append(ev)
    return {"start_index": start_index, "events": result}


# ---------------------------------------------------------------------------
# Operations (arm / disarm / remote / etc.)
# ---------------------------------------------------------------------------

def _oper_payload(action, target, session, open_zones=()):
    payload = bytearray(60)
    payload[0] = action
    payload[1] = target
    struct.pack_into("<H", payload, 4, session)
    payload[6] = 14   # DEVIP_GENERIC
    payload[7] = 32   # IPDEV_APP
    for pos, zone in enumerate(open_zones[:25]):
        struct.pack_into("<H", payload, 10 + pos * 2, zone)
    return bytes(payload)


def send_priority(conn, session):
    dle_exchange(conn, REC_PRIORITY, payload=b"\x01\x00\x00\x00", session=session)


def make_oper(conn, session, action, target, open_zones=()):
    payload = _oper_payload(action, target, session, open_zones)
    reply = dle_exchange(conn, REC_OPER, payload, expected=1, session=session)
    if reply[0] != ACK:
        raise OSError(f"operation rejected: {reply.hex()}")


def read_open_zones(conn, session, program):
    payload = _oper_payload(OP_OPEN_ZONES, program, session)
    reply = dle_exchange(conn, REC_OPER, payload, expected=104, session=session)
    if reply[0] != ACK:
        raise OSError(f"open-zone query failed: {reply.hex()}")
    count = int.from_bytes(reply[2:4], "little")
    if count > 50:
        raise OSError(f"invalid open-zone count {count}")
    return [int.from_bytes(reply[4 + i * 2: 6 + i * 2], "little")
            for i in range(count)]


def isolate_zone(conn, session, zone):
    send_priority(conn, session)
    reply = dle_exchange(conn, REC_ISOLATE, expected=1,
                         session=session, index=zone)
    if reply[0] != ACK:
        raise OSError(f"isolate failed: {reply.hex()}")


def reintegrate_zone(conn, session, zone):
    send_priority(conn, session)
    reply = dle_exchange(conn, REC_REINTEGRATE, expected=1,
                         session=session, index=zone)
    if reply[0] != ACK:
        raise OSError(f"reintegrate failed: {reply.hex()}")


def do_arm(conn, session, model_id, program, exclude_open=False):
    perms = read_permissions(conn, session, model_id)
    if (program + 1) not in perms["programs"]:
        raise OSError(f"access code cannot control program {program + 1}")
    status = read_panel_status(conn, session)
    if status["general"]["maintenance"]:
        raise OSError("panel is in maintenance mode")

    zones = read_open_zones(conn, session, program)
    if zones and not exclude_open:
        shown = ", ".join(str(z + 1) for z in zones)
        raise OSError(f"open zones ({shown}); close them or use --exclude-open")
    if len(zones) > 25:
        raise OSError("cannot exclude more than 25 open zones")

    send_priority(conn, session)
    make_oper(conn, session, OP_ARM, program, zones)
    return zones


def do_disarm(conn, session, model_id, program):
    perms = read_permissions(conn, session, model_id)
    if (program + 1) not in perms["programs"]:
        raise OSError(f"access code cannot control program {program + 1}")
    send_priority(conn, session)
    make_oper(conn, session, OP_DISARM, program)


def do_remote(conn, session, model_id, remote, turn_on):
    perms = read_permissions(conn, session, model_id)
    if perms["remote_access"] is False:
        raise OSError("access code cannot control remotes")
    send_priority(conn, session)
    make_oper(conn, session, OP_REMOTE_SET if turn_on else OP_REMOTE_RESET, remote)


# ---------------------------------------------------------------------------
# Full sync
# ---------------------------------------------------------------------------

def full_sync(conn, session, model_id, nationality):
    info = read_panel_info(conn, session)
    perms = read_permissions(conn, session, model_id)
    group = read_group_status(conn, session, model_id)

    for p in group["programs"]:
        p["name"] = read_description(conn, session, "program", p["program"] - 1,
                                     model_id, nationality)
        p["enabled"] = p["program"] in perms["programs"]
    for r in group["remotes"]:
        r["name"] = read_description(conn, session, "remote", r["remote"] - 1,
                                     model_id, nationality)
        r["enabled"] = perms["remote_access"]

    zones = read_all_zones(conn, session, model_id)
    for z in zones:
        z["name"] = read_description(conn, session, "zone", z["zone"] - 1,
                                     model_id, nationality)

    codes = read_all_descriptions(conn, session, "code", model_id, nationality)

    return {
        "panel": info, "permissions": perms,
        "programs": group["programs"], "remotes": group["remotes"],
        "zones": zones, "code_names": codes,
    }


# ---------------------------------------------------------------------------
# Watch mode
# ---------------------------------------------------------------------------

def watch(host, port, key, appid, code, interval=30.0):
    """Yield alarm/state events, reconnecting between polls."""
    previous = None
    disconnected = False

    while True:
        pending = []
        delay = interval
        conn = None
        try:
            conn = Connection(host, port, key)
            session, _ = login(conn, appid, code)
            info = read_panel_info(conn, session)
            model_id = info["model_id"]
            group = read_group_status(conn, session, model_id)
            programs = group["programs"]

            started = []
            state_changes = []
            if previous is not None:
                for prog in programs:
                    before = previous.get(prog["program"], {})
                    detected_by = [
                        name for name in ("alarm", "alarm_memory")
                        if prog[name] and not before.get(name, False)
                    ]
                    if detected_by:
                        started.append((prog, detected_by))
                    if prog["state"] != before.get("state"):
                        old_state = before.get("state")
                        if old_state == 0 and prog["state"] in (1, 2, 4):
                            state_changes.append(("program_arming", prog, old_state))
                        elif prog["state"] in (3, 5, 6):
                            state_changes.append(("program_armed", prog, old_state))
                        elif prog["state"] == 0:
                            state_changes.append(("program_disarmed", prog, old_state))

            panel = read_panel_status(conn, session)["general"] if started else None
            log = read_events(conn, session, model_id, 1)["events"] if started else []

        except (OSError, ConnectionError) as exc:
            if not disconnected:
                pending.append({
                    "type": "connection_lost",
                    "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
                    "error": str(exc),
                })
            disconnected = True
            delay = interval
            logger.info("watch poll failed: %s", exc)
        else:
            ts = datetime.now().astimezone().isoformat(timespec="seconds")
            if disconnected:
                pending.append({"type": "connection_restored", "timestamp": ts})
                disconnected = False

            for prog, detected_by in started:
                pending.append({
                    "type": "alarm", "timestamp": ts,
                    "program": prog["program"], "detected_by": detected_by,
                    "program_status": prog, "panel_status": panel,
                    "latest_event": log[0] if log else None,
                })
            for event_type, prog, old_state in state_changes:
                pending.append({
                    "type": event_type, "timestamp": ts,
                    "program": prog["program"],
                    "previous_state": old_state,
                    "previous_state_name": PROGRAM_STATES.get(old_state, "unknown"),
                    "mode": (
                        "partial" if prog["state"] in (4, 5)
                        else "full" if prog["state"] in (1, 2, 3, 6) else None
                    ),
                    "program_status": prog,
                })
            previous = {p["program"]: p for p in programs}
        finally:
            if conn is not None:
                conn.close()

        yield from pending
        time.sleep(delay)
