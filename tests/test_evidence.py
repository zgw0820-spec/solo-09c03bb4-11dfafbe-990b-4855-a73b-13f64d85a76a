"""Unit tests for per-packet review evidence (逐包复核).

Evidence is captured only when a datagram enters strict ordered decoding;
the template layout used for each Data FlowSet is frozen at decode time so
later template reversion cannot rewrite old-packet proof; each lane keeps
only the newest N decoded packets.
"""

import json
import unittest

from app import netflow9 as nf
from app import simulator
from app.lanes import LaneConfig, LaneManager


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def make_manager(clock: FakeClock | None = None, **cfg) -> LaneManager:
    return LaneManager(LaneConfig(**cfg), clock=clock or FakeClock())


def tpl_packet(seq: int, sid: int = 1, fields=None, template_id=nf.DEFAULT_TEMPLATE_ID):
    return nf.build_template_packet(
        seq=seq, source_id=sid, template_id=template_id,
        fields=fields or nf.DEFAULT_TEMPLATE_FIELDS,
    )


def data_packet(seq: int, sid: int = 1, byte_size: int = 1000, if_index: int = 10,
                fields=None, template_id=nf.DEFAULT_TEMPLATE_ID, records=None):
    recs = records if records is not None else [
        {nf.FIELD_INPUT_SNMP: if_index, nf.FIELD_IN_BYTES: byte_size}
    ]
    return nf.build_data_packet(
        seq=seq, source_id=sid, records=recs,
        template_id=template_id, fields=fields or nf.DEFAULT_TEMPLATE_FIELDS,
    )


class EvidenceCaptureTests(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.mgr = make_manager(self.clk, gap_timeout_seconds=2.0,
                                evidence_keep_packets=100)
        self.ip = "127.0.0.1"
        self.sid = 1

    def ingest(self, raw: bytes):
        return self.mgr.ingest_datagram(self.ip, raw)

    def lane(self):
        return self.mgr.get_lane(self.ip, self.sid)

    def test_ordered_packet_evidence_has_offsets_raw_and_frozen_template(self):
        self.ingest(tpl_packet(1))
        raw2 = data_packet(2, byte_size=1000)
        self.ingest(raw2)

        ev = self.lane().get_evidence(2)
        self.assertIsNotNone(ev)
        # The evidence dict must be plain JSON-serializable.
        json.dumps(ev)

        self.assertEqual(ev["schema"], "netflow-evidence/v1")
        self.assertEqual(ev["seq"], 2)
        self.assertEqual(ev["disposition"], "metered")
        self.assertEqual(ev["counted_bytes_total"], 1000)
        self.assertEqual(ev["raw_hex"], raw2.hex())
        self.assertEqual(ev["packet"]["udp_payload_length"], len(raw2))

        self.assertEqual(len(ev["flowsets"]), 1)
        fs_ev = ev["flowsets"][0]
        self.assertEqual(fs_ev["status"], "metered")
        self.assertIsNone(fs_ev["reason_code"])
        # Data Flowset starts right after the 20-byte v9 header.
        self.assertEqual(fs_ev["offset"], 20)
        self.assertEqual(fs_ev["length"], 16)
        self.assertEqual(fs_ev["body_offset"], 24)
        # Template identity used: id 256, born in packet seq=1, v1 layout.
        self.assertEqual(fs_ev["template"]["template_id"], 256)
        self.assertEqual(fs_ev["template"]["birth_seq"], 1)
        self.assertEqual(
            [(f["type"], f["name"], f["length"]) for f in fs_ev["template"]["fields"]],
            [(10, "INPUT_SNMP", 4), (0, "IN_BYTES", 8)],
        )
        # One record at UDP-payload offset 24, 12 bytes.
        self.assertEqual(len(fs_ev["records"]), 1)
        rec = fs_ev["records"][0]
        self.assertEqual(rec["index"], 0)
        self.assertEqual(rec["offset"], 24)
        self.assertEqual(rec["length"], 12)
        self.assertEqual(rec["raw_hex"], "0000000a00000000000003e8")
        # The recorded raw bytes must match the advertised payload slice.
        payload = bytes.fromhex(ev["raw_hex"])
        self.assertEqual(
            payload[rec["offset"]:rec["offset"] + rec["length"]].hex(),
            rec["raw_hex"],
        )
        self.assertEqual(rec["input_interface"], 10)
        self.assertEqual(rec["in_bytes"], 1000)
        self.assertEqual(rec["counted_bytes"], 1000)
        # Accounting really happened through the same path.
        self.assertEqual(self.lane().interfaces[10].confirmed_bytes, 1000)

    def test_template_revision_freezes_old_packet_evidence(self):
        plan = simulator.build_scenario("template_revision", source_id=900101)
        lane = self.mgr.configure_lane(self.ip, 900101, **plan.config)
        for step in plan.steps:
            self.mgr.ingest_datagram(self.ip, step.packet)

        old = lane.get_evidence(2)
        new = lane.get_evidence(4)
        self.assertIsNotNone(old)
        self.assertIsNotNone(new)

        old_fs = old["flowsets"][0]
        new_fs = new["flowsets"][0]

        # Old packet still attests the v1 layout and its template packet seq.
        self.assertEqual(
            [(f["type"], f["length"]) for f in old_fs["template"]["fields"]],
            [(10, 4), (0, 8)],
        )
        self.assertEqual(old_fs["template"]["birth_seq"], 1)
        self.assertEqual(old_fs["records"][0]["raw_hex"],
                         "0000000a00000000000003e8")
        self.assertEqual(old_fs["records"][0]["counted_bytes"], 1000)

        # New packet uses the reversion v2 born in seq=3.
        self.assertEqual(
            [(f["type"], f["length"]) for f in new_fs["template"]["fields"]],
            [(10, 4), (0, 4), (1, 4)],
        )
        self.assertEqual(new_fs["template"]["birth_seq"], 3)
        self.assertEqual(
            [r["offset"] for r in new_fs["records"]], [24, 36]
        )
        self.assertEqual(
            [r["raw_hex"] for r in new_fs["records"]],
            ["0000000a000007d000000032", "0000001400000bb800000046"],
        )
        self.assertEqual(
            [r["counted_bytes"] for r in new_fs["records"]], [2000, 3000]
        )

        # The live registry now holds v2, but the old evidence dict was not
        # mutated by the redefinition.
        current = lane.templates[256]
        self.assertEqual([(f.type, f.length) for f in current.fields],
                         [(10, 4), (0, 4), (1, 4)])
        self.assertEqual(current.birth_seq, 3)
        self.assertEqual(
            [(f["type"], f["length"]) for f in old_fs["template"]["fields"]],
            [(10, 4), (0, 8)],
        )
        self.assertEqual(
            {a.if_index: a.confirmed_bytes for a in lane.interfaces.values()},
            {10: 3000, 20: 3000},
        )

    def test_same_packet_partial_accounting_lists_each_flowset_reason(self):
        plan = simulator.build_scenario("partial_packet", source_id=900102)
        lane = self.mgr.configure_lane(self.ip, 900102, **plan.config)
        for step in plan.steps:
            self.mgr.ingest_datagram(self.ip, step.packet)

        ev = lane.get_evidence(2)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["disposition"], "partially_metered")
        self.assertEqual(ev["metered_flowset_count"], 1)
        self.assertEqual(ev["unmetered_flowset_count"], 2)
        self.assertEqual(ev["counted_bytes_total"], 1000)

        statuses = [f["status"] for f in ev["flowsets"]]
        reasons = [f["reason_code"] for f in ev["flowsets"]]
        self.assertEqual(statuses, ["metered", "unmetered", "unmetered"])
        self.assertEqual(
            reasons,
            [None, "template_missing_input_if_or_in_bytes", "no_template_for_id_257"],
        )

        metered = ev["flowsets"][0]
        self.assertEqual(metered["offset"], 20)
        self.assertEqual(metered["records"][0]["offset"], 24)
        self.assertEqual(metered["records"][0]["input_interface"], 10)
        self.assertEqual(metered["records"][0]["counted_bytes"], 1000)

        proto_fs = ev["flowsets"][1]
        self.assertEqual(proto_fs["template"]["template_id"], 258)
        self.assertEqual(
            [(f["type"], f["length"]) for f in proto_fs["template"]["fields"]],
            [(4, 1)],
        )
        self.assertEqual(proto_fs["records"], [])
        self.assertTrue(proto_fs["raw_hex"])

        unknown_fs = ev["flowsets"][2]
        self.assertIsNone(unknown_fs["template"])
        self.assertEqual(unknown_fs["offset"], 44)
        self.assertEqual(unknown_fs["length"], 16)

        # Only the metered FlowSet contributed bytes.
        self.assertEqual(lane.interfaces[10].confirmed_bytes, 1000)
        # The seq is also flagged on the lane-level unmetered bucket, while
        # the evidence keeps the per-FlowSet distinction.
        self.assertIn(2, lane.unmetered_sequences)

    def test_retention_keeps_only_newest_n_in_decode_order(self):
        mgr = make_manager(FakeClock(), gap_timeout_seconds=2.0,
                           evidence_keep_packets=3)
        lane = mgr.configure_lane(self.ip, 1)
        mgr.ingest_datagram(self.ip, tpl_packet(1))
        for seq in range(2, 7):
            mgr.ingest_datagram(self.ip, data_packet(seq))

        self.assertEqual(lane.evidence_index()["sequences"], [4, 5, 6])
        self.assertIsNone(lane.get_evidence(1))
        self.assertIsNone(lane.get_evidence(2))
        self.assertIsNone(lane.get_evidence(3))
        self.assertIsNotNone(lane.get_evidence(6))

        # Shrinking N via config trims immediately.
        lane.config.update(evidence_keep_packets=1)
        lane.trim_evidence()
        self.assertEqual(lane.evidence_index()["sequences"], [6])

    def test_duplicate_dropped_buffered_and_late_packets_have_no_evidence(self):
        clk = FakeClock()
        mgr = make_manager(clk, gap_timeout_seconds=1.0, max_buffer_packets=1,
                            on_buffer_full="drop_excess", evidence_keep_packets=100)
        lane = mgr.configure_lane(self.ip, 7)

        mgr.ingest_datagram(self.ip, tpl_packet(1, sid=7))
        mgr.ingest_datagram(self.ip, data_packet(2, sid=7))
        # Exact duplicate of seq 2: deduped before ordered decoding.
        mgr.ingest_datagram(self.ip, data_packet(2, sid=7))

        # seq 4 arrives while seq 3 is missing -> staged, not decoded yet.
        r4 = mgr.ingest_datagram(self.ip, data_packet(4, sid=7))
        self.assertEqual(r4["disposition"], "buffered")
        # Buffer cap is 1: seq 5 is actively dropped.
        r5 = mgr.ingest_datagram(self.ip, data_packet(5, sid=7))
        self.assertEqual(r5["disposition"], "dropped")

        self.assertEqual(lane.evidence_index()["sequences"], [1, 2])
        self.assertIsNone(lane.get_evidence(4))
        self.assertIsNone(lane.get_evidence(5))
        # The duplicate produced no second evidence record for seq 2.
        self.assertEqual([e["decode_order"] for e in lane.evidence], [1, 2])

        # Timeout seals missing seq 3 and releases the buffered seq 4 in
        # order; seq 4 now enters ordered decoding and DOES get evidence
        # (adjudicated unmetered under the stale-template-after-gap rule).
        clk.advance(1.1)
        events = mgr.tick()
        self.assertEqual(len(events), 1)
        self.assertEqual(lane.sealed_sequences, [3])
        self.assertEqual(lane.evidence_index()["sequences"], [1, 2, 4])
        ev4 = lane.get_evidence(4)
        self.assertIsNotNone(ev4)
        self.assertEqual(ev4["disposition"], "unmetered")
        fs4 = ev4["flowsets"][0]
        self.assertEqual(fs4["reason_code"], "template_before_sealed_gap")
        self.assertEqual(fs4["template"]["birth_seq"], 1)
        self.assertEqual(fs4["seal_boundary"], 3)

        # The sealed seq 3 arrives late: never ordered-decoded, no evidence.
        late = mgr.ingest_datagram(self.ip, data_packet(3, sid=7))
        self.assertEqual(late["disposition"], "late_after_seal")
        self.assertIsNone(lane.get_evidence(3))
        self.assertEqual(lane.evidence_index()["sequences"], [1, 2, 4])

    def test_template_only_packet_is_evidenced_with_empty_flowsets(self):
        self.ingest(tpl_packet(1, sid=self.sid))
        lane = self.lane()
        ev = lane.get_evidence(1)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["disposition"], "no_data_flowset")
        self.assertEqual(ev["flowsets"], [])
        self.assertEqual(ev["metered_flowset_count"], 0)
        self.assertEqual(ev["unmetered_flowset_count"], 0)


if __name__ == "__main__":
    unittest.main()
