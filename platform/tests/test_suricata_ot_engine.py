# TechDetechtives OT rule engine test. Copyright (c) 2026 TechDetechtives. MIT licence.
"""Run with:  python3 -m unittest discover -s platform/tests -v

Loads every TechDetechtives Suricata rule into Suricata and replays generated
industrial conversations through it (Modbus/TCP, DNP3, EtherNet/IP and CIP,
S7comm, IEC 60870-5-104, MQTT and a SYN sweep), with the platform's industrial
decoders switched on. Each conversation must raise the rules listed for it,
and the look-alikes must not raise theirs. The requests are built here, byte by
byte, from the protocol specifications; no capture is stored in the repository.

"Outside the monitored network" is 203.0.113.50 and 198.51.100.7; Suricata's
default HOME_NET (the private ranges) holds the 10.0.0.0/8 addresses.

Needs Suricata (see test_suricata_engine.py); skipped otherwise.
"""
import json
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pcap import _checksum, _packet, http_bytes  # noqa: E402
from test_suricata_engine import _engine, run_suricata  # noqa: E402

OUTSIDE = bytes([203, 0, 113, 50])
BROKER = bytes([198, 51, 100, 7])
PLC = bytes([10, 0, 0, 5])
SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01


def _dnp3_crc(data: bytes) -> bytes:
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return struct.pack("<H", ~crc & 0xFFFF)


def dnp3(function: int, sequence: int = 0) -> bytes:
    """A DNP3 request with one control relay output block (group 12 variation 1)."""
    user = bytes([0xC0 | sequence, 0xC0 | sequence, function]) + bytes.fromhex("0c0128" "0100" "0000" "0101e8030000e803000000")
    header = bytes([0x05, 0x64, 5 + len(user), 0xC4]) + struct.pack("<HH", 10, 1)
    frame = header + _dnp3_crc(header)
    for start in range(0, len(user), 16):
        block = user[start:start + 16]
        frame += block + _dnp3_crc(block)
    return frame


ENIP_REGISTER = struct.pack("<HHII8sI", 0x65, 4, 0, 0, b"\x00" * 8, 0) + struct.pack("<HH", 1, 0)


def enip(cip: str) -> bytes:
    """SendRRData carrying one unconnected CIP request."""
    request = bytes.fromhex(cip)
    data = struct.pack("<IHH", 0, 10, 2) + struct.pack("<HH", 0, 0) + struct.pack("<HH", 0xB2, len(request)) + request
    return struct.pack("<HHII8sI", 0x6F, len(data), 0x11223344, 0, b"\x00" * 8, 0) + data


def modbus_write_coil(transaction: int) -> bytes:
    return struct.pack(">HHHBBHH", transaction, 0, 6, 1, 5, 1, 0xFF00)


S7_WRITE = bytes.fromhex("0300002402f080" "32010000" "0500" "000e" "0005" "05" "01120a10020001000184000000" "0004000801")
S7_READ = bytes.fromhex("0300001f02f080" "32010000" "0100" "000e" "0000" "04" "01120a10020001000084000000")
IEC_COMMAND = bytes.fromhex("680e" "00000000" "2d" "01" "0600" "0100" "010000" "01")        # C_SC_NA_1
IEC_INTERROGATION = bytes.fromhex("680e" "00000000" "64" "01" "0600" "0100" "000000" "14")   # C_IC_NA_1
IEC_MEASURED = bytes.fromhex("6812" "00000000" "0d" "01" "0300" "0100" "030000" "0000a040" "00")
MQTT_CONNECT = bytes.fromhex("101000044d5154540402003c0004746573745f")
MODBUS_READ = struct.pack(">HHHBBHH", 1, 0, 6, 1, 3, 0, 10)
SSH_HELLO = b"SSH-2.0-OpenSSH_9.6\r\n"


def basic(credentials: str) -> bytes:
    import base64
    return http_bytes({"uri": "/", "headers": {"Authorization": "Basic " + base64.b64encode(credentials.encode()).decode()}})

# name: (client, server, server port, requests, rules that must fire, rules that must not)
CONVERSATIONS = {
    "S7 write from outside": (OUTSIDE, PLC, 102, [S7_WRITE], {1900154}, set()),
    "S7 read from outside": (OUTSIDE, PLC, 102, [S7_READ], set(), {1900154}),
    "IEC 104 command from outside": (OUTSIDE, PLC, 2404, [IEC_COMMAND], {1900162}, set()),
    "IEC 104 measurement from outside": (OUTSIDE, PLC, 2404, [IEC_MEASURED], set(), {1900162, 1900163}),
    "DNP3 select from outside": (OUTSIDE, PLC, 20000, [dnp3(0x03)], {1900133}, set()),
    "DNP3 direct operate from outside": (OUTSIDE, PLC, 20000, [dnp3(0x05)], {1900134}, {1900133}),
    "DNP3 direct operate, no ack, from outside": (OUTSIDE, PLC, 20000, [dnp3(0x06)], {1900135}, set()),
    "DNP3 read from outside": (OUTSIDE, PLC, 20000, [dnp3(0x01)], {1900136}, {1900133, 1900134, 1900135}),
    "DNP3 read from inside": (bytes([10, 0, 0, 17]), PLC, 20000, [dnp3(0x01)], set(), {1900136}),
    "Modbus read from outside": (OUTSIDE, PLC, 502, [MODBUS_READ], {1900113}, {1900111}),
    "IEC 104 interrogation from outside": (OUTSIDE, PLC, 2404, [IEC_INTERROGATION], {1900163}, {1900162}),
    "SSH from outside": (OUTSIDE, PLC, 22, [SSH_HELLO], {1900176}, set()),
    "Default password on a device web page": (bytes([10, 0, 0, 18]), PLC, 80, [basic("admin:admin")], {1900178}, set()),
    "Other password on a device web page": (bytes([10, 0, 0, 19]), PLC, 80, [basic("admin:Pl4nt-2026!")], set(), {1900178}),
    "CIP write tag from outside": (OUTSIDE, PLC, 44818, [ENIP_REGISTER, enip("4d03910354616700c400010001000000")], {1900145}, set()),
    "CIP set attribute from outside": (OUTSIDE, PLC, 44818, [ENIP_REGISTER, enip("1003200124013007" "01")], {1900146}, {1900143}),
    "CIP network settings changed": (bytes([10, 0, 0, 9]), PLC, 44818, [ENIP_REGISTER, enip("100320f5240130050102030405")],
                                     {1900143}, {1900146}),
    "CIP reset": (bytes([10, 0, 0, 10]), PLC, 44818, [ENIP_REGISTER, enip("0502200124010000")], {1900141}, set()),
    "CIP stop": (bytes([10, 0, 0, 11]), PLC, 44818, [ENIP_REGISTER, enip("0702200124010000")], {1900142}, set()),
    "CIP tag list read": (bytes([10, 0, 0, 12]), PLC, 44818, [ENIP_REGISTER, enip("5502206b2400" "020001000200")], {1900147}, set()),
    "CIP identity read": (bytes([10, 0, 0, 13]), PLC, 44818, [ENIP_REGISTER, enip("0e03200124013001")], set(),
                          {1900141, 1900143, 1900147}),
    "Modbus writes in a burst": (bytes([10, 0, 0, 14]), PLC, 502, [modbus_write_coil(n) for n in range(150)], {1900112}, set()),
    "Modbus a few writes": (bytes([10, 0, 0, 15]), PLC, 502, [modbus_write_coil(n) for n in range(5)], set(), {1900112}),
    "MQTT to an outside broker": (bytes([10, 0, 0, 16]), BROKER, 1883, [MQTT_CONNECT], {1900174}, set()),
}


def _conversation(client, server, client_port, server_port, requests, banner=b""):
    c, s = 1000, 5000
    frames = [_packet(client, server, client_port, server_port, c, 0, SYN),
              _packet(server, client, server_port, client_port, s, c + 1, SYN | ACK),
              _packet(client, server, client_port, server_port, c + 1, s + 1, ACK)]
    c, s = c + 1, s + 1
    if banner:
        frames.append(_packet(server, client, server_port, client_port, s, c, PSH | ACK, banner))
        s += len(banner)
        frames.append(_packet(client, server, client_port, server_port, c, s, ACK))
    for request in requests:
        frames.append(_packet(client, server, client_port, server_port, c, s, PSH | ACK, request))
        c += len(request)
        frames.append(_packet(server, client, server_port, client_port, s, c, ACK))
    frames += [_packet(client, server, client_port, server_port, c, s, FIN | ACK),
               _packet(server, client, server_port, client_port, s, c + 1, FIN | ACK),
               _packet(client, server, client_port, server_port, c + 1, s + 1, ACK)]
    return frames


def _udp(client, server, client_port, server_port, payload):
    datagram = struct.pack("!HHHH", client_port, server_port, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(datagram), 1, 0, 64, 17, 0, client, server)
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    return bytes.fromhex("ffffffffffff020000000001") + b"\x08\x00" + ip + datagram


def write_pcap(path: Path) -> dict:
    """Write the conversations, a List Identity broadcast and a SYN sweep; return {client port: name}."""
    frames, ports = [], {}
    for index, (name, (client, server, server_port, requests, _, _)) in enumerate(CONVERSATIONS.items()):
        port = 41000 + index
        ports[port] = name
        frames += [(index * 2.0, frame) for frame in _conversation(client, server, port, server_port, requests)]
    ports[42100] = "VNC served to outside"
    frames += [(90.0, frame) for frame in _conversation(OUTSIDE, bytes([10, 0, 0, 20]), 42100, 5901, [b"RFB 003.008\n"],
                                                       banner=b"RFB 003.008\n")]
    ports[42200] = "TFTP write"
    frames.append((95.0, _udp(bytes([10, 0, 0, 21]), PLC, 42200, 69, b"\x00\x02fw.bin\x00octet\x00")))
    ports[42300] = "Long DNS name"
    query = b"".join(bytes([len(label)]) + label for label in [b"a" * 60, b"b" * 60, b"c" * 20, b"example", b"org"]) + b"\x00"
    frames.append((97.0, _udp(bytes([10, 0, 0, 22]), bytes([10, 0, 0, 53]), 42300, 53,
                              struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + query + b"\x00\x01\x00\x01")))
    ports[42000] = "List Identity broadcast"
    frames.append((100.0, _udp(PLC, bytes([255, 255, 255, 255]), 42000, 44818,
                               struct.pack("<HHII8sI", 0x63, 0, 0, 0, b"\x00" * 8, 0))))
    scanner = bytes([10, 0, 0, 99])
    for host in range(60):
        ports[50000 + host] = "SYN sweep"
        frames.append((110.0 + host * 0.05, _packet(scanner, bytes([10, 0, 1, host + 1]), 50000 + host, 502, 1, 0, SYN)))
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for number, (offset, frame) in enumerate(frames):
            moment = 1_760_000_000 + offset + number * 0.0001
            out.write(struct.pack("<IIII", int(moment), int((moment % 1) * 1_000_000), len(frame), len(frame)) + frame)
    return ports


@unittest.skipUnless(_engine(), "Suricata is not available (install it, or set TD_SURICATA_IMAGE and have Docker)")
class SuricataOtEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = Path(tempfile.mkdtemp())
        ports = write_pcap(cls.folder / "traffic.pcap")
        cls.raised = {}
        for event in run_suricata(cls.folder):
            for port in (event.get("src_port"), event.get("dest_port")):
                if port in ports:
                    cls.raised.setdefault(ports[port], set()).add(int(event["alert"]["signature_id"]))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_conversations_raise_their_rules_and_not_the_lookalikes(self):
        for name, (_, _, _, _, expected, absent) in CONVERSATIONS.items():
            raised = self.raised.get(name, set())
            self.assertLessEqual(expected, raised, f"{name}: raised {sorted(raised)}")
            self.assertFalse(absent & raised, f"{name}: should not raise {sorted(absent & raised)}")

    def test_list_identity_and_sweep(self):
        self.assertIn(1900148, self.raised.get("List Identity broadcast", set()))
        self.assertIn(1900175, self.raised.get("SYN sweep", set()))

    def test_remote_access_tftp_and_dns(self):
        self.assertIn(1900177, self.raised.get("VNC served to outside", set()))
        self.assertIn(1900179, self.raised.get("TFTP write", set()))
        self.assertIn(1900180, self.raised.get("Long DNS name", set()))


if __name__ == "__main__":
    unittest.main()
