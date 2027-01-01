"""Offline protocol test suite for the tecnoalarm client."""

import struct
import pytest
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch, PropertyMock

from tecnoalarm.client import (
    crc16, make_key, dle_frame, decode_event, _oper_payload,
    get_limits, group_layout, desc_params, read_panel_status,
    login, read_panel_info, read_group_status, read_permissions,
    read_description, read_zone_batch, read_all_zones, read_events,
    read_open_zones, send_priority, make_oper, isolate_zone,
    reintegrate_zone, do_arm, do_disarm, do_remote, full_sync, watch,
    Connection, dle_exchange,
    MODELS, MODEL_LIMITS, EVOLUTION_MODELS, LONG_TEXT_MODELS,
    GENERAL_STATUS_BITS, PROGRAM_STATES,
    DLE, STX, ACK, RDY, NAK, BUSY,
    REC_BRIDGE, REC_CLOCK, REC_AUTH, REC_OPER, REC_PANEL_INFO,
    REC_PANEL_STATE, REC_GROUP, REC_EV_GROUP, REC_PERMISSIONS,
    REC_ZONE_STATUS, REC_PRIORITY, REC_ISOLATE, REC_REINTEGRATE,
    REC_PROG_DESC, REC_REMOTE_DESC, REC_EV_REMOTE, REC_ZONE_DESC,
    REC_CODE_DESC, REC_LOG_START, REC_LOG_READ,
    OP_ARM, OP_DISARM, OP_PARTIAL_START, OP_PARTIAL_END,
    OP_REMOTE_SET, OP_REMOTE_RESET, OP_MEM_CLEAR, OP_OPEN_ZONES,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def build_response(record, session, payload):
    """Build a raw DLE response frame (DLE+RDY + escaped body)."""
    body = struct.pack("<HHHHHH", REC_BRIDGE, session, len(payload) + 6,
                       record, 0, len(payload)) + payload
    crc = struct.pack("<H", crc16(body))
    raw = body + crc
    escaped = raw.replace(b"\x10", b"\x10\x10")
    return bytes((DLE, RDY)) + escaped


class FakeConn:
    """Simulates Connection for protocol-level tests."""

    def __init__(self, responses=None):
        self.sent = []
        self._responses = list(responses or [])
        self._rx_buf = bytearray()

    def _enqueue(self, data):
        self._rx_buf.extend(data)

    def send(self, plaintext):
        self.sent.append(bytes(plaintext))

    def recv_raw(self, length):
        if len(self._rx_buf) < length and self._responses:
            self._rx_buf.extend(self._responses.pop(0))
        if len(self._rx_buf) < length:
            raise ConnectionError("no data")
        result = bytes(self._rx_buf[:length])
        del self._rx_buf[:length]
        return result

    def close(self):
        pass


def fake_conn_ack():
    """FakeConn that returns DLE+ACK."""
    conn = FakeConn()
    conn._enqueue(bytes((DLE, ACK)))
    return conn


def fake_conn_rdy(record, session, payload):
    """FakeConn that returns DLE+RDY + response."""
    conn = FakeConn()
    conn._enqueue(build_response(record, session, payload))
    return conn


# ===================================================================
# CRC-16/MODBUS
# ===================================================================

class TestCRC16:
    def test_standard_vector(self):
        assert crc16(b"123456789") == 0x4B37

    def test_empty(self):
        assert crc16(b"") == 0xFFFF

    def test_single_byte(self):
        assert crc16(b"\x00") == 0x40BF

    def test_all_ff(self):
        assert crc16(b"\xff" * 4) == 0xB001

    def test_incremental_consistency(self):
        data = b"hello tecnoalarm"
        assert crc16(data) == crc16(data)

    def test_different_data_different_crc(self):
        assert crc16(b"\x00") != crc16(b"\x01")


# ===================================================================
# make_key
# ===================================================================

class TestMakeKey:
    def test_exact_16_chars(self):
        assert make_key("abcdefghijklmnop") == b"abcdefghijklmnop"

    def test_short_padded_with_spaces(self):
        key = make_key("abc")
        assert len(key) == 16
        assert key == b"abc" + b" " * 13

    def test_long_truncated(self):
        key = make_key("a" * 20)
        assert len(key) == 16
        assert key == b"a" * 16

    def test_non_ascii(self):
        key = make_key("\xe0\xe8\xec\xf2\xf9\xe1\xe9\xed\xf3\xfa123456")
        assert key == bytes([0xE0, 0xE8, 0xEC, 0xF2, 0xF9, 0xE1, 0xE9, 0xED,
                             0xF3, 0xFA, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36])

    def test_empty(self):
        key = make_key("")
        assert key == b" " * 16

    def test_always_16_bytes(self):
        for length in range(0, 25):
            assert len(make_key("x" * length)) == 16


# ===================================================================
# DLE frame construction
# ===================================================================

class TestDleFrame:
    def test_basic_structure(self):
        frame = dle_frame(REC_AUTH, session=0, payload=b"\x01\x02")
        assert frame[:2] == bytes((DLE, STX))

    def test_no_payload(self):
        frame = dle_frame(REC_CLOCK)
        unescaped = frame[2:].replace(b"\x10\x10", b"\x10")
        hdr = struct.unpack_from("<6H", unescaped)
        assert hdr[0] == REC_BRIDGE
        assert hdr[1] == 0  # session
        assert hdr[2] == 6  # inner_length (0 payload + 6)
        assert hdr[3] == REC_CLOCK
        assert hdr[4] == 0  # index
        assert hdr[5] == 0  # payload_len

    def test_session_and_index(self):
        frame = dle_frame(REC_PANEL_INFO, session=42, index=7, payload=b"")
        unescaped = frame[2:].replace(b"\x10\x10", b"\x10")
        hdr = struct.unpack_from("<6H", unescaped)
        assert hdr[1] == 42
        assert hdr[4] == 7

    def test_dle_escaping(self):
        payload = bytes([DLE])
        frame = dle_frame(REC_OPER, payload=payload)
        body = frame[2:]
        assert b"\x10\x10" in body

    def test_all_dle_payload(self):
        payload = b"\x10" * 8
        frame = dle_frame(REC_OPER, session=1, payload=payload)
        header = struct.pack("<HHHHHH", REC_BRIDGE, 1, 14, REC_OPER, 0, 8)
        raw_body = header + payload
        raw_crc = struct.pack("<H", crc16(raw_body))
        raw_all = raw_body + raw_crc
        expected_escaped = raw_all.replace(b"\x10", b"\x10\x10")
        assert frame[2:] == expected_escaped

    def test_crc_covers_body_not_itself(self):
        payload = b"\x01\x02\x03\x04"
        body = struct.pack("<HHHHHH", REC_BRIDGE, 5, len(payload) + 6,
                           REC_OPER, 0, len(payload)) + payload
        expected_crc = crc16(body)
        frame = dle_frame(REC_OPER, session=5, payload=payload)
        unescaped = frame[2:].replace(b"\x10\x10", b"\x10")
        frame_crc = struct.unpack_from("<H", unescaped, len(unescaped) - 2)[0]
        assert frame_crc == expected_crc


# ===================================================================
# dle_exchange
# ===================================================================

class TestDleExchange:
    def test_ack_response(self):
        conn = fake_conn_ack()
        result = dle_exchange(conn, REC_PRIORITY, payload=b"\x01\x00\x00\x00")
        assert result == b""

    def test_ack_when_data_expected_raises(self):
        conn = fake_conn_ack()
        with pytest.raises(OSError, match="ACK without expected"):
            dle_exchange(conn, REC_PANEL_INFO, expected=16)

    def test_nak_raises(self):
        conn = FakeConn()
        conn._enqueue(bytes((DLE, NAK)))
        with pytest.raises(OSError, match="NAK"):
            dle_exchange(conn, REC_AUTH, expected=3)

    def test_rdy_response(self):
        payload = b"\x01\x02\x03\x04"
        conn = fake_conn_rdy(REC_PANEL_INFO, 1, payload)
        result = dle_exchange(conn, REC_PANEL_INFO, expected=4, session=1)
        assert result == payload

    def test_busy_then_ack(self):
        conn = FakeConn()
        conn._enqueue(bytes((DLE, BUSY, DLE, ACK)))
        result = dle_exchange(conn, REC_PRIORITY, payload=b"\x01\x00\x00\x00")
        assert result == b""

    def test_busy_then_rdy(self):
        payload = b"\x38\x00" + bytes(14)
        conn = FakeConn()
        conn._enqueue(bytes((DLE, BUSY)))
        conn._enqueue(build_response(REC_PANEL_INFO, 1, payload))
        result = dle_exchange(conn, REC_PANEL_INFO, expected=16, session=1)
        assert result == payload

    def test_record_mismatch_raises(self):
        payload = bytes(4)
        conn = fake_conn_rdy(REC_PANEL_STATE, 1, payload)
        with pytest.raises(OSError, match="record mismatch"):
            dle_exchange(conn, REC_PANEL_INFO, expected=4, session=1)

    def test_unexpected_control_raises(self):
        conn = FakeConn()
        conn._enqueue(bytes((0xFF, 0xFF)))
        with pytest.raises(OSError, match="unexpected control"):
            dle_exchange(conn, REC_CLOCK, expected=10)


# ===================================================================
# Model data tables
# ===================================================================

class TestModelTables:
    def test_all_models_in_limits(self):
        for mid in MODELS:
            assert mid in MODEL_LIMITS, f"model {mid} has no limits"

    def test_all_limits_have_model_name(self):
        for mid in MODEL_LIMITS:
            assert mid in MODELS, f"model_id {mid} in limits but not in MODELS"

    def test_evolution_models_subset(self):
        for mid in EVOLUTION_MODELS:
            assert mid in MODEL_LIMITS
            assert mid in MODELS

    def test_long_text_models_subset(self):
        for mid in LONG_TEXT_MODELS:
            assert mid in MODEL_LIMITS

    def test_limits_positive(self):
        for mid, (prg, rem, zon, cod, evt) in MODEL_LIMITS.items():
            assert prg > 0 and rem > 0 and zon > 0 and cod > 0 and evt > 0

    def test_program_states_complete(self):
        assert 0 in PROGRAM_STATES
        assert 3 in PROGRAM_STATES
        for key in PROGRAM_STATES:
            assert isinstance(PROGRAM_STATES[key], str)


# ===================================================================
# get_limits
# ===================================================================

class TestGetLimits:
    def test_known_model(self):
        lim = get_limits(38)
        assert lim == {"programs": 8, "remotes": 8, "zones": 42,
                        "codes": 121, "events": 1500}

    def test_unknown_model_defaults(self):
        lim = get_limits(999)
        assert lim == {"programs": 8, "remotes": 8, "zones": 28,
                        "codes": 121, "events": 1500}


# ===================================================================
# group_layout
# ===================================================================

class TestGroupLayout:
    def test_evolution_uses_ev_record(self):
        for mid in EVOLUTION_MODELS:
            rec, *_ = group_layout(mid)
            assert rec == REC_EV_GROUP

    def test_tp_uses_group_record(self):
        for mid in MODEL_LIMITS:
            if mid not in EVOLUTION_MODELS:
                rec, *_ = group_layout(mid)
                assert rec == REC_GROUP

    def test_programs_fit_in_response(self):
        for mid in MODEL_LIMITS:
            rec, length, remote_bytes, prog_offset, prog_count = group_layout(mid)
            max_prog = get_limits(mid)["programs"]
            actual = min(prog_count, max_prog)
            assert prog_offset + actual - 1 < length, f"model {mid} overflow"

    def test_remotes_fit_in_bytes(self):
        for mid in MODEL_LIMITS:
            rec, length, remote_bytes, *_ = group_layout(mid)
            max_rem = get_limits(mid)["remotes"]
            assert max_rem <= remote_bytes * 8, f"model {mid}: remotes overflow"
            assert remote_bytes <= length


# ===================================================================
# desc_params
# ===================================================================

class TestDescParams:
    def test_all_kinds_valid(self):
        for kind in ("program", "remote", "zone", "code"):
            for mid in MODEL_LIMITS:
                rec, length = desc_params(kind, mid)
                assert rec > 0
                assert length > 0

    def test_invalid_kind_raises(self):
        with pytest.raises(ValueError, match="unknown"):
            desc_params("invalid", 38)

    def test_evolution_remote_uses_ev_record(self):
        for mid in EVOLUTION_MODELS:
            rec, length = desc_params("remote", mid)
            assert rec == REC_EV_REMOTE
            assert length == 38

    def test_long_text_longer_than_short(self):
        for kind in ("program", "zone", "code"):
            long_mid = next(m for m in LONG_TEXT_MODELS if m not in EVOLUTION_MODELS)
            short_mid = next(m for m in MODEL_LIMITS
                             if m not in LONG_TEXT_MODELS and m not in EVOLUTION_MODELS)
            _, len_long = desc_params(kind, long_mid)
            _, len_short = desc_params(kind, short_mid)
            assert len_long > len_short, f"{kind}: long={len_long} short={len_short}"


# ===================================================================
# General status bits
# ===================================================================

class TestGeneralStatusBits:
    def test_total_64_bits(self):
        total = sum(len(t) for t in GENERAL_STATUS_BITS)
        assert total == 64

    def test_8_bytes(self):
        assert len(GENERAL_STATUS_BITS) == 8

    def test_no_duplicate_non_reserved(self):
        names = [n for t in GENERAL_STATUS_BITS for n in t if not n.startswith("reserved")]
        assert len(names) == len(set(names))

    def test_convenience_flags_reference_valid_bits(self):
        all_names = {n for t in GENERAL_STATUS_BITS for n in t}
        deps = [
            "battery_alarm", "battery_memory", "power_alarm", "power_memory",
            "tamper_active", "tamper_memory", "anomaly_active", "anomaly_memory",
            "false_code_alarm", "false_code_memory", "false_key_alarm", "false_key_memory",
        ]
        for dep in deps:
            assert dep in all_names, f"missing bit name: {dep}"


# ===================================================================
# Event decode
# ===================================================================

class TestDecodeEvent:
    def test_basic(self):
        data = b"\x01\x00\x02\x00\x00\x00\x00\x00"
        ev = decode_event(1, data)
        assert ev["index"] == 1
        assert ev["event"] == 1
        assert ev["argument"] == 2
        assert ev["detail_1"] == 0
        assert ev["detail_2"] == 0
        assert ev["timestamp"] == "2000-01-01 00:00:00"

    def test_sentinel(self):
        assert decode_event(1, b"\xff\xff\xff\xff\x00\x00\x00\x00") is None

    def test_max_timestamp(self):
        max_secs = 0xFFFFFFFF
        data = bytes(4) + max_secs.to_bytes(4, "little")
        ev = decode_event(1, data)
        expected = datetime(2000, 1, 1) + timedelta(seconds=max_secs)
        assert ev["timestamp"] == expected.isoformat(sep=" ")

    def test_10bit_event(self):
        data = bytes([0xFF, 0x03, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00])
        ev = decode_event(1, data)
        assert ev["event"] == 0x3FF  # 1023

    def test_10bit_argument(self):
        data = bytes([0x00, 0x00, 0xFF, 0x03, 0x01, 0x00, 0x00, 0x00])
        ev = decode_event(1, data)
        assert ev["argument"] == 0x3FF

    def test_6bit_details(self):
        data = bytes([0x00, 0xFC, 0x00, 0xFC, 0x01, 0x00, 0x00, 0x00])
        ev = decode_event(1, data)
        assert ev["detail_1"] == 63
        assert ev["detail_2"] == 63

    def test_bit_extraction_comprehensive(self):
        data = bytes([0xAB, 0xCD, 0xEF, 0x12, 0x01, 0x00, 0x00, 0x00])
        ev = decode_event(5, data)
        assert ev["index"] == 5
        assert ev["event"] == 0xAB | ((0xCD << 8) & 0x300)
        assert ev["argument"] == 0xEF | ((0x12 << 8) & 0x300)
        assert ev["detail_1"] == (0xCD >> 2) & 0x3F
        assert ev["detail_2"] == (0x12 >> 2) & 0x3F

    def test_random_inputs_dont_crash(self):
        import random
        rng = random.Random(42)
        for _ in range(200):
            data = bytes(rng.getrandbits(8) for _ in range(8))
            result = decode_event(1, data)
            if data[:4] == b"\xff\xff\xff\xff":
                assert result is None
            else:
                assert isinstance(result, dict)
                assert 0 <= result["event"] < 1024
                assert 0 <= result["argument"] < 1024
                assert 0 <= result["detail_1"] < 64
                assert 0 <= result["detail_2"] < 64


# ===================================================================
# Operation payload
# ===================================================================

class TestOperPayload:
    def test_basic_arm(self):
        p = _oper_payload(OP_ARM, 2, 1)
        assert len(p) == 60
        assert p[0] == OP_ARM
        assert p[1] == 2
        assert struct.unpack_from("<H", p, 4)[0] == 1
        assert p[6] == 14   # DEVIP_GENERIC
        assert p[7] == 32   # IPDEV_APP

    def test_with_open_zones(self):
        zones = [0, 5, 10]
        p = _oper_payload(OP_ARM, 0, 1, zones)
        for i, z in enumerate(zones):
            assert struct.unpack_from("<H", p, 10 + i * 2)[0] == z

    def test_max_25_zones(self):
        zones = list(range(30))
        p = _oper_payload(OP_ARM, 0, 1, zones)
        for i in range(25):
            assert struct.unpack_from("<H", p, 10 + i * 2)[0] == i

    def test_all_op_codes(self):
        for op in (OP_ARM, OP_DISARM, OP_PARTIAL_START, OP_PARTIAL_END,
                   OP_REMOTE_SET, OP_REMOTE_RESET, OP_MEM_CLEAR, OP_OPEN_ZONES):
            p = _oper_payload(op, 0, 1)
            assert p[0] == op
            assert len(p) == 60

    def test_cross_reference_tecnoctl(self):
        p = _oper_payload(3, 2, 1, (4, 5))
        assert p[:8] == b"\x03\x02\x00\x00\x01\x00\x0e\x20"
        assert p[10:14] == b"\x04\x00\x05\x00"


# ===================================================================
# Protocol-level function tests (with FakeConn)
# ===================================================================

class TestLogin:
    def test_successful_login(self):
        clock_payload = bytes(10)
        auth_payload = bytes([ACK, 0x01, 0x00])  # session=1
        conn = FakeConn()
        conn._enqueue(build_response(REC_CLOCK, 0, clock_payload))
        conn._enqueue(build_response(REC_AUTH, 0, auth_payload))
        session, clock = login(conn, appid=1, code="1234")
        assert session == 1
        assert clock == clock_payload

    def test_auth_denied(self):
        clock_payload = bytes(10)
        auth_payload = bytes([NAK, 0x00, 0x00])
        conn = FakeConn()
        conn._enqueue(build_response(REC_CLOCK, 0, clock_payload))
        conn._enqueue(build_response(REC_AUTH, 0, auth_payload))
        with pytest.raises(OSError, match="denied"):
            login(conn, appid=1, code="9999")

    def test_6digit_code(self):
        clock_payload = bytes(10)
        auth_payload = bytes([ACK, 0x02, 0x00])
        conn = FakeConn()
        conn._enqueue(build_response(REC_CLOCK, 0, clock_payload))
        conn._enqueue(build_response(REC_AUTH, 0, auth_payload))
        session, _ = login(conn, appid=1, code="536980")
        assert session == 2


class TestReadPanelInfo:
    def test_known_model(self):
        payload = bytes([38, 0]) + bytes(14)
        conn = fake_conn_rdy(REC_PANEL_INFO, 1, payload)
        info = read_panel_info(conn, session=1)
        assert info["model_id"] == 38
        assert info["model"] == "TP42"
        assert info["programs"] == 8
        assert info["zones"] == 42

    def test_unknown_model(self):
        payload = bytes([99, 0]) + bytes(14)
        conn = fake_conn_rdy(REC_PANEL_INFO, 1, payload)
        info = read_panel_info(conn, session=1)
        assert info["model"] == "model-99"
        assert info["programs"] == 8  # defaults


class TestReadPanelStatus:
    def test_all_clear(self):
        data = bytes(8) + bytes([0x00] * 7 + [0x00])
        data_with_ok = bytearray(data)
        data_with_ok[8 + 1] = 0x40  # system_ok bit
        conn = fake_conn_rdy(REC_PANEL_STATE, 1, bytes(data_with_ok))
        status = read_panel_status(conn, session=1)
        assert status["general"]["system_ok"] is True
        assert status["general"]["alarm"] is False

    def test_alarm_flags(self):
        data = bytearray(16)
        data[8 + 1] = 0x20  # alarm bit (bit 5 of byte 1)
        conn = fake_conn_rdy(REC_PANEL_STATE, 1, bytes(data))
        status = read_panel_status(conn, session=1)
        assert status["general"]["alarm"] is True

    def test_battery_convenience(self):
        data = bytearray(16)
        data[8 + 0] = 0x04  # battery_alarm (bit 2 of byte 0)
        conn = fake_conn_rdy(REC_PANEL_STATE, 1, bytes(data))
        status = read_panel_status(conn, session=1)
        assert status["general"]["battery_alarm"] is True
        assert status["general"]["battery"] is True

    def test_tamper_memory_convenience(self):
        data = bytearray(16)
        data[8 + 4] = 0x01  # tamper_memory (bit 0 of byte 4)
        conn = fake_conn_rdy(REC_PANEL_STATE, 1, bytes(data))
        status = read_panel_status(conn, session=1)
        assert status["general"]["tamper_memory"] is True
        assert status["general"]["tamper"] is True

    def test_voltages(self):
        data = bytearray(16)
        data[5] = 200  # supply
        data[6] = 130  # battery
        conn = fake_conn_rdy(REC_PANEL_STATE, 1, bytes(data))
        status = read_panel_status(conn, session=1)
        assert status["supply_voltage_raw"] == 200
        assert status["battery_voltage_raw"] == 130


class TestReadGroupStatus:
    def test_tp42_programs_and_remotes(self):
        mid = 38
        rec, length, *_ = group_layout(mid)
        data = bytearray(length)
        data[0] = 0x03  # remote 1 + 2 ON
        data[4] = 0x03  # program 1 = armed
        data[5] = 0x00  # program 2 = disarmed
        conn = fake_conn_rdy(rec, 1, bytes(data))
        group = read_group_status(conn, session=1, model_id=mid)
        assert len(group["programs"]) == 8
        assert group["programs"][0]["state"] == 3
        assert group["programs"][0]["armed"] is True
        assert group["programs"][1]["armed"] is False
        assert group["remotes"][0]["on"] is True
        assert group["remotes"][1]["on"] is True
        assert group["remotes"][2]["on"] is False

    def test_evolution_model(self):
        mid = 49  # EV50
        rec, length, *_ = group_layout(mid)
        data = bytearray(length)
        data[32] = 0x05  # program 1: state=5 (partial)
        conn = fake_conn_rdy(rec, 1, bytes(data))
        group = read_group_status(conn, session=1, model_id=mid)
        assert group["programs"][0]["state"] == 5
        assert group["programs"][0]["state_name"] == "partial"
        assert len(group["remotes"]) == 32

    def test_alarm_bits(self):
        mid = 38
        rec, length, *_ = group_layout(mid)
        data = bytearray(length)
        data[4] = 0x73  # state=3, prealarm=1, alarm=1, alarm_memory=1
        conn = fake_conn_rdy(rec, 1, bytes(data))
        group = read_group_status(conn, session=1, model_id=mid)
        p = group["programs"][0]
        assert p["state"] == 3
        assert p["prealarm"] is True
        assert p["alarm"] is True
        assert p["alarm_memory"] is True


class TestReadPermissions:
    def test_all_programs_authorized(self):
        mid = 38  # 8 programs
        data = bytearray(8)
        data[:4] = (0xFF).to_bytes(4, "little")  # all bits set
        conn = fake_conn_rdy(REC_PERMISSIONS, 1, bytes(data))
        perms = read_permissions(conn, session=1, model_id=mid)
        assert perms["programs"] == [1, 2, 3, 4, 5, 6, 7, 8]

    def test_single_program(self):
        mid = 38
        data = bytearray(8)
        data[0] = 0x04  # only program 3
        conn = fake_conn_rdy(REC_PERMISSIONS, 1, bytes(data))
        perms = read_permissions(conn, session=1, model_id=mid)
        assert perms["programs"] == [3]

    def test_remote_access_denied(self):
        mid = 38
        data = bytearray(8)
        data[6] = 0x02  # remote access denied
        conn = fake_conn_rdy(REC_PERMISSIONS, 1, bytes(data))
        perms = read_permissions(conn, session=1, model_id=mid)
        assert perms["remote_access"] is False

    def test_long_permissions_model(self):
        mid = 47  # TP312: 12-byte permissions
        data = bytearray(12)
        data[:4] = (0x0F).to_bytes(4, "little")
        conn = fake_conn_rdy(REC_PERMISSIONS, 1, bytes(data))
        perms = read_permissions(conn, session=1, model_id=mid)
        assert perms["programs"] == [1, 2, 3, 4]


class TestReadDescription:
    def test_normal_text(self):
        mid = 38
        rec, length = desc_params("zone", mid)
        data = bytearray(length)
        data[:7] = b"Kitchen"
        conn = fake_conn_rdy(rec, 1, bytes(data))
        name = read_description(conn, session=1, kind="zone", index=0,
                                model_id=mid)
        assert name == "Kitchen"

    def test_null_terminated(self):
        mid = 38
        rec, length = desc_params("zone", mid)
        data = bytearray(length)
        data[:4] = b"Lab\x00"
        conn = fake_conn_rdy(rec, 1, bytes(data))
        name = read_description(conn, session=1, kind="zone", index=5,
                                model_id=mid)
        assert name == "Lab"

    def test_empty_falls_back(self):
        mid = 38
        rec, length = desc_params("zone", mid)
        data = bytes(length)
        conn = fake_conn_rdy(rec, 1, data)
        name = read_description(conn, session=1, kind="zone", index=2,
                                model_id=mid)
        assert name == "Z3"

    def test_program_fallback(self):
        mid = 38
        rec, length = desc_params("program", mid)
        data = bytes(length)
        conn = fake_conn_rdy(rec, 1, data)
        name = read_description(conn, session=1, kind="program", index=0,
                                model_id=mid)
        assert name == "P1"

    def test_greek_encoding(self):
        mid = 38
        rec, length = desc_params("zone", mid)
        data = bytearray(length)
        data[0] = 0xC1  # capital Alpha in iso-8859-7
        conn = fake_conn_rdy(rec, 1, bytes(data))
        name = read_description(conn, session=1, kind="zone", index=0,
                                model_id=mid, nationality=5)
        assert name == "\u0391"  # Greek capital Alpha


class TestZoneBatch:
    def test_basic(self):
        data = bytearray(8)
        data[0] = 0x00  # zone 1: nothing
        data[4] = 0x01  # zone 2: isolated
        conn = fake_conn_rdy(REC_ZONE_STATUS, 1, bytes(data))
        zones = read_zone_batch(conn, session=1, start=0, count=2)
        assert len(zones) == 2
        assert zones[0]["zone"] == 1
        assert zones[0]["isolated"] is False
        assert zones[0]["open"] is False
        assert zones[1]["zone"] == 2
        assert zones[1]["isolated"] is True

    def test_open_bit_byte0(self):
        data = bytearray(4)
        data[0] = 0x02  # open via byte 0
        conn = fake_conn_rdy(REC_ZONE_STATUS, 1, bytes(data))
        zones = read_zone_batch(conn, session=1, start=0, count=1)
        assert zones[0]["open"] is True

    def test_open_bit_byte3(self):
        data = bytearray(4)
        data[3] = 0x02  # open via byte 3
        conn = fake_conn_rdy(REC_ZONE_STATUS, 1, bytes(data))
        zones = read_zone_batch(conn, session=1, start=0, count=1)
        assert zones[0]["open"] is True


class TestReadOpenZones:
    def test_no_open_zones(self):
        payload = bytearray(104)
        payload[0] = ACK
        payload[2:4] = (0).to_bytes(2, "little")
        conn = fake_conn_rdy(REC_OPER, 1, bytes(payload))
        zones = read_open_zones(conn, session=1, program=0)
        assert zones == []

    def test_some_open_zones(self):
        payload = bytearray(104)
        payload[0] = ACK
        payload[2:4] = (3).to_bytes(2, "little")
        struct.pack_into("<HHH", payload, 4, 5, 10, 20)
        conn = fake_conn_rdy(REC_OPER, 1, bytes(payload))
        zones = read_open_zones(conn, session=1, program=0)
        assert zones == [5, 10, 20]

    def test_query_rejected(self):
        payload = bytearray(104)
        payload[0] = NAK
        conn = fake_conn_rdy(REC_OPER, 1, bytes(payload))
        with pytest.raises(OSError, match="failed"):
            read_open_zones(conn, session=1, program=0)


class TestSendPriority:
    def test_sends_correctly(self):
        conn = fake_conn_ack()
        send_priority(conn, session=1)
        assert len(conn.sent) == 1


class TestMakeOper:
    def test_successful(self):
        payload = bytes([ACK])
        conn = fake_conn_rdy(REC_OPER, 1, payload)
        make_oper(conn, session=1, action=OP_DISARM, target=0)

    def test_rejected(self):
        payload = bytes([NAK])
        conn = fake_conn_rdy(REC_OPER, 1, payload)
        with pytest.raises(OSError, match="rejected"):
            make_oper(conn, session=1, action=OP_ARM, target=0)


class TestIsolateReintegrate:
    def test_isolate_sends_priority_first(self):
        conn = FakeConn()
        conn._enqueue(bytes((DLE, ACK)))  # priority ACK
        conn._enqueue(build_response(REC_ISOLATE, 1, bytes([ACK])))
        isolate_zone(conn, session=1, zone=5)
        assert len(conn.sent) == 2

    def test_reintegrate_sends_priority_first(self):
        conn = FakeConn()
        conn._enqueue(bytes((DLE, ACK)))  # priority ACK
        conn._enqueue(build_response(REC_REINTEGRATE, 1, bytes([ACK])))
        reintegrate_zone(conn, session=1, zone=5)
        assert len(conn.sent) == 2

    def test_isolate_rejected(self):
        conn = FakeConn()
        conn._enqueue(bytes((DLE, ACK)))
        conn._enqueue(build_response(REC_ISOLATE, 1, bytes([NAK])))
        with pytest.raises(OSError, match="isolate failed"):
            isolate_zone(conn, session=1, zone=0)


class TestDoArm:
    def _setup_arm_conn(self, mid, perms_mask, open_zones_count=0,
                        maintenance=False, open_zones_list=None):
        """Build a FakeConn with queued responses for do_arm flow."""
        conn = FakeConn()
        perm_len = 12 if mid in (35, 36, 47, 48) else 8
        perm_data = bytearray(perm_len)
        perm_data[:4] = perms_mask.to_bytes(4, "little")
        conn._enqueue(build_response(REC_PERMISSIONS, 1, bytes(perm_data)))

        status_data = bytearray(16)
        if maintenance:
            status_data[8 + 3] = 0x04  # maintenance bit
        conn._enqueue(build_response(REC_PANEL_STATE, 1, bytes(status_data)))

        oz_data = bytearray(104)
        oz_data[0] = ACK
        oz_data[2:4] = open_zones_count.to_bytes(2, "little")
        if open_zones_list:
            for i, z in enumerate(open_zones_list):
                struct.pack_into("<H", oz_data, 4 + i * 2, z)
        conn._enqueue(build_response(REC_OPER, 1, bytes(oz_data)))

        conn._enqueue(bytes((DLE, ACK)))  # priority
        conn._enqueue(build_response(REC_OPER, 1, bytes([ACK])))  # arm
        return conn

    def test_arm_no_open_zones(self):
        conn = self._setup_arm_conn(38, 0xFF)
        zones = do_arm(conn, session=1, model_id=38, program=0)
        assert zones == []

    def test_arm_unauthorized_program(self):
        conn = self._setup_arm_conn(38, 0x02)  # only program 2
        with pytest.raises(OSError, match="cannot control program 1"):
            do_arm(conn, session=1, model_id=38, program=0)

    def test_arm_maintenance_mode(self):
        conn = self._setup_arm_conn(38, 0xFF, maintenance=True)
        with pytest.raises(OSError, match="maintenance"):
            do_arm(conn, session=1, model_id=38, program=0)

    def test_arm_open_zones_no_exclude(self):
        conn = self._setup_arm_conn(38, 0xFF, open_zones_count=2,
                                     open_zones_list=[3, 7])
        with pytest.raises(OSError, match="open zones"):
            do_arm(conn, session=1, model_id=38, program=0, exclude_open=False)

    def test_arm_open_zones_with_exclude(self):
        conn = self._setup_arm_conn(38, 0xFF, open_zones_count=2,
                                     open_zones_list=[3, 7])
        zones = do_arm(conn, session=1, model_id=38, program=0, exclude_open=True)
        assert zones == [3, 7]


class TestDoDisarm:
    def test_basic(self):
        conn = FakeConn()
        perm_data = bytearray(8)
        perm_data[:4] = (0xFF).to_bytes(4, "little")
        conn._enqueue(build_response(REC_PERMISSIONS, 1, bytes(perm_data)))
        conn._enqueue(bytes((DLE, ACK)))  # priority
        conn._enqueue(build_response(REC_OPER, 1, bytes([ACK])))
        do_disarm(conn, session=1, model_id=38, program=0)

    def test_unauthorized(self):
        conn = FakeConn()
        perm_data = bytearray(8)
        perm_data[:4] = (0x02).to_bytes(4, "little")
        conn._enqueue(build_response(REC_PERMISSIONS, 1, bytes(perm_data)))
        with pytest.raises(OSError, match="cannot control"):
            do_disarm(conn, session=1, model_id=38, program=0)


class TestDoRemote:
    def test_remote_on(self):
        conn = FakeConn()
        perm_data = bytearray(8)
        perm_data[:4] = (0xFF).to_bytes(4, "little")
        conn._enqueue(build_response(REC_PERMISSIONS, 1, bytes(perm_data)))
        conn._enqueue(bytes((DLE, ACK)))  # priority
        conn._enqueue(build_response(REC_OPER, 1, bytes([ACK])))
        do_remote(conn, session=1, model_id=38, remote=0, turn_on=True)

    def test_remote_access_denied(self):
        conn = FakeConn()
        perm_data = bytearray(8)
        perm_data[6] = 0x02  # remote denied
        conn._enqueue(build_response(REC_PERMISSIONS, 1, bytes(perm_data)))
        with pytest.raises(OSError, match="cannot control remotes"):
            do_remote(conn, session=1, model_id=38, remote=0, turn_on=True)


class TestReadEvents:
    def test_reads_batch(self):
        conn = FakeConn()
        start_data = (5).to_bytes(2, "little")
        conn._enqueue(build_response(REC_LOG_START, 1, start_data))
        event_data = bytearray(24)  # 3 events × 8 bytes
        for i in range(3):
            struct.pack_into("<I", event_data, i * 8 + 4, i + 100)
        conn._enqueue(build_response(REC_LOG_READ, 1, bytes(event_data)))
        result = read_events(conn, session=1, model_id=38, limit=3)
        assert result["start_index"] == 5
        assert len(result["events"]) == 3
        assert result["events"][0]["index"] == 1

    def test_sentinel_stops_reading(self):
        conn = FakeConn()
        start_data = (1).to_bytes(2, "little")
        conn._enqueue(build_response(REC_LOG_START, 1, start_data))
        event_data = bytearray(16)  # 2 events
        struct.pack_into("<I", event_data, 4, 100)  # event 1: valid
        event_data[8:12] = b"\xff\xff\xff\xff"  # event 2: sentinel
        conn._enqueue(build_response(REC_LOG_READ, 1, bytes(event_data)))
        result = read_events(conn, session=1, model_id=38, limit=2)
        assert len(result["events"]) == 1


# ===================================================================
# CLI parser
# ===================================================================

class TestCLIParser:
    def test_all_commands_registered(self):
        from tecnoalarm.client import COMMANDS, build_parser
        parser = build_parser()
        for cmd in COMMANDS:
            args = parser.parse_args(["127.0.0.1", cmd] +
                                      (["1"] if cmd in ("arm", "disarm") else
                                       ["1"] if cmd in ("partial", "partial-end",
                                                         "remote-on", "remote-off",
                                                         "isolate", "reintegrate",
                                                         "open-zones") else []))
            assert args.command == cmd

    def test_watch_not_in_commands_dict(self):
        from tecnoalarm.client import COMMANDS
        assert "watch" not in COMMANDS

    def test_arm_programs_are_zero_based(self):
        from tecnoalarm.client import build_parser
        parser = build_parser()
        args = parser.parse_args(["127.0.0.1", "arm", "1", "3"])
        assert args.programs == [0, 2]

    def test_json_flag(self):
        from tecnoalarm.client import build_parser
        parser = build_parser()
        args = parser.parse_args(["127.0.0.1", "--json", "status"])
        assert args.json is True

    def test_defaults(self):
        from tecnoalarm.client import build_parser
        parser = build_parser()
        args = parser.parse_args(["192.168.1.1"])
        assert args.port == 10001
        assert args.timeout == 10.0
        assert args.appid == 1
        assert args.json is False
        assert args.command is None
