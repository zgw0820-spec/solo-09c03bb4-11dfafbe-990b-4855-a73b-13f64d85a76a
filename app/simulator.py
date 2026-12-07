"""Real NetFlow v9 sample generator and scenario sender.

Every scenario builds genuine NetFlow v9 UDP payloads with
:mod:`app.netflow9` and sends them over a normal UDP socket, so the
receiver exercises the same parse/order/seal path as production
exporters. Scenarios deliberately produce out-of-order delivery, exact
duplicates and packet loss.
"""

from __future__ import annotations

import random
import socket
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import netflow9 as nf

DEFAULT_IF_INDEX = 10
DEFAULT_BYTE_SIZE = 1000
DEFAULT_TEMPLATE_ID = nf.DEFAULT_TEMPLATE_ID


@dataclass
class Step:
    seq: int
    label: str
    packet: bytes
    delay_before: float = 0.0


@dataclass
class ScenarioPlan:
    name: str
    title: str
    description: str
    source_id: int
    config: Dict[str, Any]
    steps: List[Step] = field(default_factory=list)
    settle: Dict[str, Any] = field(default_factory=dict)
    expectations: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "source_id": self.source_id,
            "config": self.config,
            "settle": self.settle,
            "expectations": self.expectations,
            "steps": [
                {"index": i, "seq": s.seq, "label": s.label,
                 "delay_before": s.delay_before, "bytes": len(s.packet)}
                for i, s in enumerate(self.steps)
            ],
        }


def detect_source_ip(target_host: str, target_port: int) -> str:
    """Best-effort local source IP used to reach the target."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        try:
            sock.connect((target_host, target_port))
            return sock.getsockname()[0]
        except OSError:
            return "127.0.0.1"
    finally:
        sock.close()


def send_plan(plan: ScenarioPlan, target_host: str, target_port: int) -> Dict[str, Any]:
    """Send every step over UDP with the planned inter-step delays."""
    import time

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
    sent: List[Dict[str, Any]] = []
    try:
        for i, step in enumerate(plan.steps):
            if step.delay_before:
                time.sleep(step.delay_before)
            sock.sendto(step.packet, (target_host, target_port))
            sent.append({
                "index": i,
                "seq": step.seq,
                "label": step.label,
                "bytes": len(step.packet),
                "delay_before": step.delay_before,
            })
    finally:
        sock.close()
    return {"target": f"{target_host}:{target_port}", "datagrams_sent": len(sent), "steps": sent}


def plan_is_settled(plan: ScenarioPlan, snap: Dict[str, Any]) -> bool:
    """Polling predicate used by the API to wait for the expected outcome."""
    kind = plan.settle.get("kind", "drained")
    if kind == "drained":
        return snap.get("buffer_size", 0) == 0 and not snap.get("gap_active", False)
    if kind == "sealed_seq":
        wanted = plan.settle.get("sequences", [])
        sealed = set(snap.get("sealed_sequences", []))
        return all(seq in sealed for seq in wanted) and not snap.get("gap_active", False)
    if kind == "dropped_count":
        return len(snap.get("dropped_sequences", [])) >= int(plan.settle.get("count", 0))
    if kind == "unmetered_seq":
        wanted = plan.settle.get("sequences", [])
        unm = set(snap.get("unmetered_sequences", []))
        return all(seq in unm for seq in wanted)
    return True


# ---------------------------------------------------------------------------
# Scenario builders
# ---------------------------------------------------------------------------

def _template_step(seq: int, source_id: int, template_id: int,
                   fields, label: str = "template", delay: float = 0.0) -> Step:
    pkt = nf.build_template_packet(
        seq=seq, source_id=source_id, template_id=template_id, fields=fields
    )
    return Step(seq=seq, label=label, packet=pkt, delay_before=delay)


def _data_step(seq: int, source_id: int, if_index: int, byte_size: int,
               template_id: int, fields, label: str = "data", delay: float = 0.0,
               records: Optional[List[Dict[int, int]]] = None) -> Step:
    recs = records if records is not None else [
        {nf.FIELD_INPUT_SNMP: if_index, nf.FIELD_IN_BYTES: byte_size}
    ]
    pkt = nf.build_data_packet(
        seq=seq, source_id=source_id, records=recs,
        template_id=template_id, fields=fields,
    )
    return Step(seq=seq, label=label, packet=pkt, delay_before=delay)


def _new_source_id(source_id: Optional[int]) -> int:
    if source_id is not None:
        return int(source_id) & 0xFFFFFFFF
    return random.randint(10_000, 999_999)


def build_ordered(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
                  byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [_template_step(1, sid, DEFAULT_TEMPLATE_ID, fields, delay=0.0)]
    for seq in range(2, 7):  # data seqs 2..6, five packets
        steps.append(_data_step(seq, sid, if_index, byte_size,
                                DEFAULT_TEMPLATE_ID, fields, delay=0.03))
    return ScenarioPlan(
        name="ordered",
        title="正常顺序上报",
        description="模板包 seq=1，随后 5 个顺序数据包含入接口与入站字节。",
        source_id=sid,
        config={"gap_timeout_seconds": 2.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "drained"},
        expectations={
            "confirmed_bytes": 5 * byte_size,
            "sealed_sequences": [], "dropped_sequences": [],
            "unmetered_sequences": [], "duplicate_sequences": [],
        },
    )


def build_duplicate(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
                    byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    d2 = _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05)
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        d2,
        Step(seq=2, label="duplicate-of-seq2", packet=d2.packet, delay_before=0.08),
        _data_step(3, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(4, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(5, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
    ]
    return ScenarioPlan(
        name="duplicate",
        title="重复报文去重",
        description="seq=2 的数据报原样重发一次；接收方按包序去重，字节只计一次。",
        source_id=sid,
        config={"gap_timeout_seconds": 2.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "drained"},
        expectations={
            "confirmed_bytes": 4 * byte_size,
            "duplicate_sequences": [2],
            "sealed_sequences": [], "dropped_sequences": [], "unmetered_sequences": [],
        },
    )


def build_reorder(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
                  byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [_template_step(1, sid, DEFAULT_TEMPLATE_ID, fields)]
    # Send the future packets first, then the missing-in-order seq 2.
    for seq in range(3, 7):
        steps.append(_data_step(seq, sid, if_index, byte_size,
                                DEFAULT_TEMPLATE_ID, fields, delay=0.03))
    steps.append(_data_step(2, sid, if_index, byte_size,
                           DEFAULT_TEMPLATE_ID, fields, delay=0.8))
    return ScenarioPlan(
        name="reorder",
        title="乱序到达后按序释放",
        description="发送顺序为 1,3,4,5,6，等待 0.8s 后补发 seq=2；在补包时限内齐套，全部计量。",
        source_id=sid,
        config={"gap_timeout_seconds": 3.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "drained", "timeout_seconds": 6.0},
        expectations={
            "confirmed_bytes": 5 * byte_size,
            "pending_sequences": [], "sealed_sequences": [],
            "dropped_sequences": [], "unmetered_sequences": [],
        },
    )


def build_loss(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
               byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        # seq=3 is deliberately never sent (packet loss).
        _data_step(4, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        _data_step(5, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(6, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
    ]
    return ScenarioPlan(
        name="loss",
        title="丢包超时封存（旧模板）",
        description=(
            "seq=3 丢失，后续 4/5/6 使用缺口之前的模板。时限到后封存 3；"
            "按规则缺口之后只认排在缺口之后的模板，因此 4/5/6 记入因缺模板未计量，"
            "只有 seq=2 的字节被确认。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 0.7, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "sealed_seq", "sequences": [3], "timeout_seconds": 8.0},
        expectations={
            "confirmed_bytes": byte_size,
            "sealed_sequences": [3],
            "unmetered_sequences": [4, 5, 6],
            "dropped_sequences": [],
        },
    )


def build_loss_refresh(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
                       byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        # seq=3 lost; seq=4 re-advertises the same template AFTER the gap.
        _template_step(4, sid, DEFAULT_TEMPLATE_ID, fields,
                       label="template-refresh-after-gap", delay=0.05),
        _data_step(5, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(6, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
    ]
    return ScenarioPlan(
        name="loss_refresh",
        title="丢包后重发模板并恢复计量",
        description=(
            "seq=3 丢失；缺口之后的 seq=4 重新下发模板，seq=5/6 因而可被计量。"
            "封存 [3]，确认字节为 seq=2/5/6 之和。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 0.7, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "sealed_seq", "sequences": [3], "timeout_seconds": 8.0},
        expectations={
            "confirmed_bytes": 3 * byte_size,
            "sealed_sequences": [3],
            "unmetered_sequences": [], "dropped_sequences": [],
        },
    )


def build_missing_template(source_id: Optional[int] = None, *,
                           if_index: int = DEFAULT_IF_INDEX,
                           byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [
        # First packet is data referencing template 256 which was never seen.
        _data_step(1, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields,
                   label="data-before-template", delay=0.05),
        _template_step(2, sid, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        _data_step(3, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
    ]
    return ScenarioPlan(
        name="missing_template",
        title="模板到达前的数据未计量",
        description="lane 的第一个包就是数据且无模板，seq=1 记入因缺模板未计量；模板在 seq=2 到达后 seq=3 正常计量。",
        source_id=sid,
        config={"gap_timeout_seconds": 2.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "drained"},
        expectations={
            "confirmed_bytes": byte_size,
            "unmetered_sequences": [1],
            "sealed_sequences": [], "dropped_sequences": [],
        },
    )


def build_buffer_full_drop(source_id: Optional[int] = None, *,
                           if_index: int = DEFAULT_IF_INDEX,
                           byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        # seq=3 missing; 4/5/6 fill the cap of 3 staged packets.
        _data_step(4, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(5, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(6, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        # Buffer full: excess arrivals are dropped and their seqs recorded.
        _data_step(7, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(8, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
    ]
    return ScenarioPlan(
        name="buffer_full_drop",
        title="缓存满后丢弃超额包并记序号",
        description=(
            "暂存上限设为 3、策略 drop_excess：seq=4/5/6 占满缓存，seq=7/8 被主动丢弃并记录；"
            "缺口 seq=3 仍在待补。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 30.0, "max_buffer_packets": 3,
                "on_buffer_full": "drop_excess"},
        steps=steps,
        settle={"kind": "dropped_count", "count": 2, "timeout_seconds": 8.0},
        expectations={
            "confirmed_bytes": byte_size,
            "pending_sequences": [3],
            "dropped_sequences": [7, 8],
            "sealed_sequences": [],
        },
    )


def build_buffer_full_seal(source_id: Optional[int] = None, *,
                           if_index: int = DEFAULT_IF_INDEX,
                           byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        # seq=3 missing; 4/5/6 fill the cap of 3; seq=7 triggers early seal.
        _data_step(4, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(5, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(6, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(7, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
    ]
    return ScenarioPlan(
        name="buffer_full_seal",
        title="缓存满提前封存",
        description=(
            "暂存上限设为 3、策略 seal_early：seq=7 到达时缓存已满，立即封存缺口 seq=3 并释放 "
            "4/5/6/7。因这些包只持有缺口之前的模板，按规则计入因缺模板未计量。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 30.0, "max_buffer_packets": 3,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "sealed_seq", "sequences": [3], "timeout_seconds": 8.0},
        expectations={
            "confirmed_bytes": byte_size,
            "sealed_sequences": [3],
            "unmetered_sequences": [4, 5, 6, 7],
            "dropped_sequences": [],
        },
    )


def build_mixed(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
                byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    d2 = _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05)
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        d2,
        Step(seq=2, label="duplicate-of-seq2", packet=d2.packet, delay_before=0.08),
        # seq=3 lost.
        _data_step(4, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        _template_step(5, sid, DEFAULT_TEMPLATE_ID, fields,
                       label="template-refresh-after-gap", delay=0.05),
        _data_step(6, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(7, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
    ]
    return ScenarioPlan(
        name="mixed",
        title="混合样例：去重+丢包+封存+模板恢复",
        description=(
            "seq=2 重复一次；seq=3 丢失后超时封存；seq=4 使用旧模板未计量；"
            "seq=5 在缺口后重发模板；seq=6/7 恢复计量。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 0.7, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "sealed_seq", "sequences": [3], "timeout_seconds": 8.0},
        expectations={
            "confirmed_bytes": 3 * byte_size,
            "duplicate_sequences": [2],
            "sealed_sequences": [3],
            "unmetered_sequences": [4],
            "dropped_sequences": [],
        },
    )


# ---------------------------------------------------------------------------
# Evidence / 逐包复核 demos
# ---------------------------------------------------------------------------

#: Template 256 version 1: INPUT_SNMP(4) + 64-bit IN_BYTES(8) -> record 12 B.
REVISION_V1_FIELDS = [
    (nf.FIELD_INPUT_SNMP, 4),
    (nf.FIELD_IN_BYTES, 8),
]

#: Template 256 version 2: SAME template id redefined after the old data.
#: IN_BYTES is now 4 bytes and IN_PKTS(4) is appended; the record is still
#: 12 bytes but the counter's offset/width/meaning layout has changed.
REVISION_V2_FIELDS = [
    (nf.FIELD_INPUT_SNMP, 4),
    (nf.FIELD_IN_BYTES, 4),
    (nf.FIELD_IN_PKTS, 4),
]

#: A template that only carries PROTOCOL: it can be parsed but cannot meter
#: interface bytes because it lacks INPUT_SNMP(10) and IN_BYTES(0).
PROTO_ONLY_FIELDS = [(nf.FIELD_PROTOCOL, 1)]

UNKNOWN_TEMPLATE_ID = 257
UNKNOWN_TEMPLATE_FIELDS = [(nf.FIELD_IPV4_SRC_ADDR, 4), (nf.FIELD_IN_BYTES, 8)]


def _raw_step(seq: int, packet: bytes, label: str, delay: float = 0.0) -> Step:
    return Step(seq=seq, label=label, packet=packet, delay_before=delay)


def build_template_revision(source_id: Optional[int] = None, *,
                            if_index: int = DEFAULT_IF_INDEX,
                            byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    """Template id 256 is re-versioned mid-stream; old packet keeps old proof."""
    sid = _new_source_id(source_id)

    t1 = nf.build_template_packet(
        seq=1, source_id=sid,
        template_id=DEFAULT_TEMPLATE_ID, fields=REVISION_V1_FIELDS,
    )
    d2 = nf.build_data_packet(
        seq=2, source_id=sid,
        records=[{nf.FIELD_INPUT_SNMP: if_index, nf.FIELD_IN_BYTES: byte_size}],
        template_id=DEFAULT_TEMPLATE_ID, fields=REVISION_V1_FIELDS,
    )
    # Same template id, new field layout, advertised in packet seq=3.
    t3 = nf.build_template_packet(
        seq=3, source_id=sid,
        template_id=DEFAULT_TEMPLATE_ID, fields=REVISION_V2_FIELDS,
    )
    d4 = nf.build_data_packet(
        seq=4, source_id=sid,
        records=[
            {nf.FIELD_INPUT_SNMP: if_index,
             nf.FIELD_IN_BYTES: byte_size * 2, nf.FIELD_IN_PKTS: 50},
            {nf.FIELD_INPUT_SNMP: if_index + 10,
             nf.FIELD_IN_BYTES: byte_size * 3, nf.FIELD_IN_PKTS: 70},
        ],
        template_id=DEFAULT_TEMPLATE_ID, fields=REVISION_V2_FIELDS,
    )

    return ScenarioPlan(
        name="template_revision",
        title="模板换版后查旧包（旧证据冻结当时字段定义）",
        description=(
            "seq=1 下发模板 256 v1（INPUT_SNMP 4B + IN_BYTES 8B）；seq=2 按 v1 计 "
            f"{byte_size} 字节；seq=3 同一 Template ID 256 换版为 v2"
            "（IN_BYTES 4B + IN_PKTS 4B）；seq=4 按 v2 上报两条记录（if "
            f"{if_index}={2 * byte_size}、if {if_index + 10}={3 * byte_size}）。"
            "查 seq=2 的证据必须仍是 v1 字段定义、模板所在包号 seq=1；"
            "查 seq=4 则是 v2、模板包号 seq=3。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 2.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early",
                "evidence_keep_packets": 50},
        steps=[
            _raw_step(1, t1, "template-256-v1-birth", 0.0),
            _raw_step(2, d2, "data-under-template-v1-OLD-PACKET", 0.05),
            _raw_step(3, t3, "template-256-v2-revision-same-id", 0.05),
            _raw_step(4, d4, "data-under-template-v2-two-records", 0.05),
        ],
        settle={"kind": "drained", "timeout_seconds": 6.0},
        expectations={
            "confirmed_bytes_by_if": {
                str(if_index): byte_size + 2 * byte_size,
                str(if_index + 10): 3 * byte_size,
            },
            "confirmed_bytes_total": 6 * byte_size,
            "old_packet_seq": 2,
            "old_template_fields": [(10, 4), (0, 8)],
            "old_template_birth_seq": 1,
            "new_packet_seq": 4,
            "new_template_fields": [(10, 4), (0, 4), (1, 4)],
            "new_template_birth_seq": 3,
            "sealed_sequences": [],
            "unmetered_sequences": [],
        },
    )


def build_partial_packet(source_id: Optional[int] = None, *,
                         if_index: int = DEFAULT_IF_INDEX,
                         byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    """One datagram carries three Data FlowSets: one metered, two unmetered."""
    sid = _new_source_id(source_id)

    # seq=1: a single Template FlowSet containing two template records.
    tfs = nf.encode_template_flowset([
        (DEFAULT_TEMPLATE_ID, nf.DEFAULT_TEMPLATE_FIELDS),
        (258, PROTO_ONLY_FIELDS),
    ])
    t1 = nf.build_packet(seq=1, source_id=sid, flowsets=[tfs], count=2)

    # seq=2: ONE UDP payload with three independent Data FlowSets.
    dfs_metered = nf.encode_data_flowset(
        DEFAULT_TEMPLATE_ID,
        [{nf.FIELD_INPUT_SNMP: if_index, nf.FIELD_IN_BYTES: byte_size}],
        nf.DEFAULT_TEMPLATE_FIELDS,
    )
    dfs_proto = nf.encode_data_flowset(
        258, [{nf.FIELD_PROTOCOL: 6}], PROTO_ONLY_FIELDS,
    )
    dfs_unknown = nf.encode_data_flowset(
        UNKNOWN_TEMPLATE_ID,
        [{nf.FIELD_IPV4_SRC_ADDR: 0x0A000001, nf.FIELD_IN_BYTES: byte_size * 9 + 99}],
        UNKNOWN_TEMPLATE_FIELDS,
    )
    d2 = nf.build_packet(
        seq=2, source_id=sid,
        flowsets=[dfs_metered, dfs_proto, dfs_unknown],
        count=3,
    )

    return ScenarioPlan(
        name="partial_packet",
        title="同包部分入账（同一包内三个 Data FlowSet，两种未计量原因）",
        description=(
            "seq=2 同一个 UDP 载荷内含三个 Data FlowSet：模板 256 的记录正常计量 "
            f"{byte_size} 字节（入接口 {if_index}）；模板 258 只有 PROTOCOL 字段，"
            "因缺 INPUT_SNMP/IN_BYTES 未计量；模板 257 从未下发，因 "
            "no_template_for_id_257 未计量。同包可以部分入账，证据按 FlowSet "
            "分别列出偏移、原始字节与原因。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 2.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early",
                "evidence_keep_packets": 50},
        steps=[
            _raw_step(1, t1, "templates-256+258-in-one-flowset", 0.0),
            _raw_step(2, d2, "ONE-packet-3-data-flowsets-partial-accounting", 0.08),
        ],
        settle={"kind": "drained", "timeout_seconds": 6.0},
        expectations={
            "confirmed_bytes": byte_size,
            "packet_seq": 2,
            "flowset_statuses": ["metered", "unmetered", "unmetered"],
            "flowset_reasons": [
                None,
                "template_missing_input_if_or_in_bytes",
                f"no_template_for_id_{UNKNOWN_TEMPLATE_ID}",
            ],
            "unmetered_sequences": [2],
            "sealed_sequences": [],
        },
    )


def build_evidence_retention(source_id: Optional[int] = None, *,
                             if_index: int = DEFAULT_IF_INDEX,
                             byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    """N=4 retention: six ordered decoded packets -> only newest four kept."""
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [_template_step(1, sid, DEFAULT_TEMPLATE_ID, fields)]
    for seq in range(2, 7):  # five data packets seq=2..6
        steps.append(_data_step(
            seq, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.02
        ))
    return ScenarioPlan(
        name="evidence_retention",
        title="逐包证据只留最近 N 个包（N=4），查旧包提示未留证",
        description=(
            "每路按解码顺序只保留最近 N 个进入按序解码的数据包证据。本场景 N=4，"
            "共解码 seq=1..6 六个包（1 模板包 + 5 数据包），最终保留 seq=3,4,5,6；"
            "查询 seq=2 返回 evidence_not_retained。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 2.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early",
                "evidence_keep_packets": 4},
        steps=steps,
        settle={"kind": "drained", "timeout_seconds": 6.0},
        expectations={
            "evidence_keep_packets": 4,
            "retained_sequences": [3, 4, 5, 6],
            "missing_query_seq": 2,
            "confirmed_bytes": 5 * byte_size,
        },
    )


def build_evidence_live(source_id: Optional[int] = None, *,
                       if_index: int = DEFAULT_IF_INDEX,
                       byte_size: int = DEFAULT_BYTE_SIZE,
                       packet_count: int = 40, **_: Any) -> ScenarioPlan:
    """A slow-ish ordered stream used to query evidence while ingestion runs.

    Template seq=1 then ``packet_count`` data packets seq=2..N+1 with a
    50 ms inter-packet delay (~2 s of real UDP traffic). Evidence N=8 means
    the retained window keeps moving; a concurrent query loop can observe
    hits, evictions and uninterrupted accounting.
    """
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [_template_step(1, sid, DEFAULT_TEMPLATE_ID, fields)]
    last_seq = 1 + packet_count
    for seq in range(2, last_seq + 1):
        steps.append(_data_step(
            seq, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05
        ))
    return ScenarioPlan(
        name="evidence_live",
        title="查询期间持续收包入账（并发复核完整性）",
        description=(
            f"seq=1 模板后顺序发送 {packet_count} 个数据包（seq=2..{last_seq}，"
            "每包间隔 50ms），证据 N=8。演示脚本在发送进行中并发查询证据："
            "命中的证据必须结构完整、偏移/原始字节自洽，且字节持续入账。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 2.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early",
                "evidence_keep_packets": 8},
        steps=steps,
        settle={"kind": "drained", "timeout_seconds": 12.0},
        expectations={
            "evidence_keep_packets": 8,
            "data_packet_count": packet_count,
            "last_seq": last_seq,
            "retained_sequences": list(range(last_seq - 7, last_seq + 1)),
            "confirmed_bytes": packet_count * byte_size,
        },
    )


SCENARIO_BUILDERS: Dict[str, Any] = {
    "ordered": build_ordered,
    "duplicate": build_duplicate,
    "reorder": build_reorder,
    "loss": build_loss,
    "loss_refresh": build_loss_refresh,
    "missing_template": build_missing_template,
    "buffer_full_drop": build_buffer_full_drop,
    "buffer_full_seal": build_buffer_full_seal,
    "mixed": build_mixed,
    "template_revision": build_template_revision,
    "partial_packet": build_partial_packet,
    "evidence_retention": build_evidence_retention,
    "evidence_live": build_evidence_live,
}

SCENARIO_CHOICES = tuple(SCENARIO_BUILDERS.keys())


def build_scenario(name: str, source_id: Optional[int] = None, **kwargs: Any) -> ScenarioPlan:
    if name not in SCENARIO_BUILDERS:
        raise KeyError(f"unknown scenario {name!r}; choose from {SCENARIO_CHOICES}")
    return SCENARIO_BUILDERS[name](source_id, **kwargs)


def catalog() -> List[Dict[str, Any]]:
    out = []
    for name, builder in SCENARIO_BUILDERS.items():
        plan = builder(source_id=1)
        out.append({
            "name": name,
            "title": plan.title,
            "description": plan.description,
            "default_config": plan.config,
            "expectations": plan.expectations,
            "step_count": len(plan.steps),
        })
    return out
