import json
import os
import struct
import tempfile
import unittest

from security.network_detector import (
    ingest_suricata_eve_with_stats,
    parse_pcap_bytes_with_stats,
)


def _pcap_header():
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def _pcap_pkt():
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    ip_hdr = bytes([0x45, 0x00, 0x00, 0x18, 0, 1, 0, 0, 64, 6, 0, 0]) + bytes([10, 0, 0, 5]) + bytes([192, 168, 56, 99])
    tcp_ports = struct.pack("!HH", 51234, 443)
    pkt = eth + ip_hdr + tcp_ports
    return struct.pack("<IIII", 1700000000, 0, len(pkt), len(pkt)) + pkt


class TestResilienceBounds(unittest.TestCase):
    def test_pcap_truncation_and_partial_trailing_header_signaled(self):
        raw_two = _pcap_header() + _pcap_pkt() + _pcap_pkt()
        events, stats = parse_pcap_bytes_with_stats(raw_two, max_packets=1)
        self.assertEqual(len(events), 1)
        self.assertTrue(stats["truncated"])
        self.assertFalse(stats["partial_trailing_header"])

        raw_partial = _pcap_header() + _pcap_pkt() + b"\x01\x02\x03\x04\x05"
        events2, stats2 = parse_pcap_bytes_with_stats(raw_partial)
        self.assertEqual(len(events2), 1)
        self.assertTrue(stats2["partial_trailing_header"])
        self.assertEqual(stats2["trailing_bytes"], 5)

    def test_eve_truncation_and_oversized_line_signaled(self):
        with tempfile.TemporaryDirectory() as tmp:
            eve_path = os.path.join(tmp, "eve.json")
            good = json.dumps({
                "timestamp": "2026-12-23T12:00:00+00:00",
                "event_type": "flow",
                "src_ip": "10.0.0.5",
                "src_port": 5000,
                "dest_ip": "1.1.1.1",
                "dest_port": 443,
                "proto": "TCP",
            })
            huge = json.dumps({"event_type": "flow", "pad": "A" * 500})
            with open(eve_path, "w", encoding="utf-8") as f:
                f.write(good + "\n" + huge + "\n" + good + "\n")

            events, stats = ingest_suricata_eve_with_stats(eve_path, max_lines=2, max_line_bytes=300)
            self.assertEqual(len(events), 1)
            self.assertEqual(stats["oversized_lines"], 1)
            self.assertEqual(stats["malformed_count"], 1)
            self.assertTrue(stats["truncated"])


if __name__ == "__main__":
    unittest.main()
