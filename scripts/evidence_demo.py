#!/usr/bin/env python3
"""NetFlow v9 逐包复核 —— 端到端演示与自检脚本。

通过 HTTP API 触发内置场景，由采集器进程**实发真实 NetFlow v9 UDP 报文**到
本机 UDP 监听，然后调用逐包复核 API 验证两件需求规定的情况：

  1. ``template_revision``：模板 256 换版（同一 Template ID 改变字段布局）后，
     查旧包 seq=2 —— 证据仍按当时的 v1 字段定义、模板所在包号 seq=1 出证；
     查新包 seq=4 —— 证据使用 v2、模板包号 seq=3。
  2. ``partial_packet``：同一个 UDP 包（seq=2）内含三个 Data FlowSet，
     一个计量、两个分别因 ``template_missing_input_if_or_in_bytes`` 与
     ``no_template_for_id_257`` 未计量 —— 同包部分入账，证据逐条给出偏移、
     原始字节、入接口与计入字节数。

另外演示 ``evidence_retention``（N=4，查已淘汰的 seq=2 返回
``evidence_not_retained``）与 ``evidence_live``（发送进行中并发查询，
校验已命中证据完整自洽、收包入账不中断）。

用法（本机先启动 python -m app.main，或 docker compose up -d --build）：

  python scripts/evidence_demo.py
  python scripts/evidence_demo.py --api-base http://localhost:8000 --full-json

Docker Compose 一次性演示容器：

  docker compose --profile evidence run --rm evidence-demo
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Fixed demo source ids make the printed queries reproducible.
SID_REVISION = 900_201
SID_PARTIAL = 900_202
SID_RETENTION = 900_203
SID_LIVE = 900_204

checks: List[Tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> bool:
    checks.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    return bool(cond)


def http_call(method: str, url: str, body: Optional[Dict[str, Any]] = None,
              timeout: float = 20.0) -> Tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8")) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


def wait_health(base: str, deadline_s: float = 30.0) -> bool:
    start = time.monotonic()
    while time.monotonic() - start < deadline_s:
        try:
            status, payload = http_call("GET", f"{base}/api/health", timeout=3)
            if status == 200 and payload.get("status") == "ok":
                return True
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.4)
    return False


def delete_lane(base: str, sender_ip: str, sid: int) -> None:
    status, _ = http_call("DELETE", f"{base}/api/lanes/{sender_ip}/{sid}", timeout=5)
    print(f"[cleanup] DELETE lane {sender_ip}:{sid} -> HTTP {status}")


def trigger_scenario(base: str, name: str, sid: int,
                     target_host: str, target_port: int,
                     settle_timeout: float = 20.0) -> Dict[str, Any]:
    body = {
        "scenario": name,
        "source_id": sid,
        "target_host": target_host,
        "target_port": target_port,
        "settle": True,
        "settle_timeout_seconds": settle_timeout,
    }
    status, resp = http_call(
        "POST", f"{base}/api/simulate/scenario", body,
        timeout=settle_timeout + 20,
    )
    if status != 200:
        raise RuntimeError(f"scenario {name} failed: HTTP {status} {resp}")
    return resp


def fetch_evidence(base: str, ip: str, sid: int, seq: int) -> Tuple[int, Dict[str, Any]]:
    return http_call("GET", f"{base}/api/evidence/{ip}/{sid}/{seq}", timeout=10)


def fetch_index(base: str, ip: str, sid: int) -> Tuple[int, Dict[str, Any]]:
    return http_call("GET", f"{base}/api/evidence/{ip}/{sid}", timeout=10)


def fetch_lane(base: str, ip: str, sid: int) -> Tuple[int, Dict[str, Any]]:
    return http_call("GET", f"{base}/api/lanes/{ip}/{sid}", timeout=10)


def validate_evidence(ev: Dict[str, Any]) -> List[str]:
    """Deep self-consistency check for one returned evidence document."""
    problems: List[str] = []
    try:
        raw = bytes.fromhex(ev.get("raw_hex", ""))
    except ValueError:
        return ["raw_hex is not valid hex"]
    packet = ev.get("packet", {})
    if len(raw) != packet.get("udp_payload_length"):
        problems.append("udp_payload_length does not match raw_hex")
    if ev.get("seq") != packet.get("seq"):
        problems.append("top-level seq != packet.seq")

    metered_fs = 0
    counted_sum = 0
    for i, fs in enumerate(ev.get("flowsets", [])):
        off, ln = fs.get("offset", -1), fs.get("length", -1)
        if not (isinstance(off, int) and isinstance(ln, int)) or off < 20 or off + ln > len(raw):
            problems.append(f"flowset#{i} span offset={off} length={ln} out of payload")
            continue
        if raw[off:off + ln].hex() != fs.get("raw_hex"):
            problems.append(f"flowset#{i} raw_hex does not match payload slice")

        if fs.get("status") == "metered":
            metered_fs += 1
            tpl = fs.get("template")
            if not tpl or not tpl.get("fields") or tpl.get("birth_seq") is None:
                problems.append(f"flowset#{i} metered but frozen template missing")
            fs_sum = 0
            for rec in fs.get("records", []):
                roff, rlen = rec.get("offset", -1), rec.get("length", -1)
                if (not isinstance(roff, int) or not isinstance(rlen, int)
                        or roff < fs.get("body_offset", 0)
                        or roff + rlen > off + ln):
                    problems.append(
                        f"flowset#{i} record#{rec.get('index')} span out of flowset")
                    continue
                if raw[roff:roff + rlen].hex() != rec.get("raw_hex"):
                    problems.append(
                        f"flowset#{i} record#{rec.get('index')} raw slice mismatch")
                if rec.get("counted_bytes") != rec.get("in_bytes"):
                    problems.append(
                        f"flowset#{i} record#{rec.get('index')} counted_bytes != in_bytes")
                fs_sum += int(rec.get("counted_bytes", 0))
            if fs_sum != fs.get("counted_bytes"):
                problems.append(f"flowset#{i} record byte sum != flowset counted_bytes")
            counted_sum += int(fs.get("counted_bytes", 0))
        elif not fs.get("reason_code"):
            problems.append(f"flowset#{i} unmetered without reason_code")

    if counted_sum != ev.get("counted_bytes_total"):
        problems.append("sum of flowset counted bytes != packet counted_bytes_total")
    if metered_fs != ev.get("metered_flowset_count"):
        problems.append("metered_flowset_count inconsistent with flowset statuses")
    return problems


def render_evidence(ev: Dict[str, Any], indent: str = "  ") -> str:
    p = ev.get("packet", {})
    out = [
        f"{indent}包号 seq={ev.get('seq')} 解码次序=#{ev.get('decode_order')} "
        f"UDP载荷={p.get('udp_payload_length')}B v9.count={p.get('v9_count')} "
        f"设备时间unix={p.get('unix_seconds')} 判定={ev.get('disposition')} "
        f"计入字节合计={ev.get('counted_bytes_total')} 入接口={ev.get('input_interfaces')}",
    ]
    for fs in ev.get("flowsets", []):
        tpl = fs.get("template")
        if tpl:
            fields = ",".join(
                f"{f.get('name')}(type={f.get('type')})={f.get('length')}B"
                for f in tpl.get("fields", [])
            )
            tdesc = (f"模板ID={tpl.get('template_id')} 模板所在包号 birth_seq="
                     f"{tpl.get('birth_seq')} 字段=[{fields}]")
        else:
            tdesc = "无已注册模板（template=null）"
        out.append(
            f"{indent}  Data FlowSet 序号={fs.get('index_in_packet')} "
            f"TemplateID={fs.get('template_id')} UDP载荷起始偏移={fs.get('offset')} "
            f"长度={fs.get('length')}B 状态={fs.get('status')}"
        )
        out.append(f"{indent}    所用模板: {tdesc}")
        if fs.get("status") == "unmetered":
            out.append(
                f"{indent}    未计量原因[{fs.get('reason_code')}]: "
                f"{fs.get('reason_message')}"
            )
            if fs.get("reason_detail"):
                out.append(f"{indent}    原因详情: {json.dumps(fs['reason_detail'], ensure_ascii=False)}")
            out.append(f"{indent}    Flowset 原始字节(hex): {fs.get('raw_hex')}")
        for rec in fs.get("records", []):
            fvals = " ".join(
                f"{f.get('name')}={f.get('value')}" for f in rec.get("fields", [])
            )
            out.append(
                f"{indent}    记录#{rec.get('index')} 起始字节偏移="
                f"{rec.get('offset')} 长度={rec.get('length')}B "
                f"原始字节={rec.get('raw_hex')}"
            )
            out.append(f"{indent}      解码字段: {fvals}")
            out.append(
                f"{indent}      -> 入接口 INPUT_SNMP={rec.get('input_interface')} "
                f"计入字节 IN_BYTES={rec.get('counted_bytes')}"
            )
    return "\n".join(out)


def section_title(title: str) -> None:
    print("\n" + "=" * 92)
    print(title)
    print("=" * 92)


def run_revision(base: str, target_host: str, target_port: int, full_json: bool) -> Optional[str]:
    section_title("情况一：模板换版后查旧包（template_revision）")
    delete_lane(base, "127.0.0.1", SID_REVISION)
    r = trigger_scenario(base, "template_revision", SID_REVISION, target_host, target_port)
    ip = r["lane_key"]["sender_ip"]
    sid = r["lane_key"]["source_id"]
    print(f"[scenario] settled={r['settled']} elapsed={r.get('settle_elapsed_seconds')}s "
          f"lane={ip}:{sid}")
    print(f"[scenario] {r['description']}")
    check("revision 场景已结局(settled)", r["settled"], str(r.get("settle_elapsed_seconds")))
    lane_bytes = {a["if_index"]: a["confirmed_bytes"] for a in r["lane"]["interfaces"]}
    check("revision 记账 if10=3000(旧包1000+新包2000) if20=3000",
          lane_bytes == {10: 3000, 20: 3000}, str(lane_bytes))

    status, old_resp = fetch_evidence(base, ip, sid, 2)
    check("GET evidence seq=2 -> 200 found", status == 200 and old_resp.get("found") is True,
          f"status={status} body={str(old_resp)[:300]}")
    old_ev = old_resp.get("evidence", {})
    print("\n--- 旧包 seq=2 的逐包复核证据（换版后再次查询）---")
    print(render_evidence(old_ev))
    if full_json:
        print(json.dumps(old_resp, ensure_ascii=False, indent=2))

    old_fs = old_ev.get("flowsets", [{}])[0]
    check("旧包 seq=2 判定 metered", old_ev.get("disposition") == "metered",
          old_ev.get("disposition"))
    check("旧包使用 v1 字段 [(10,4),(0,8)]",
          [(f["type"], f["length"]) for f in old_fs.get("template", {}).get("fields", [])]
          == [(10, 4), (0, 8)],
          str(old_fs.get("template", {}).get("fields")))
    check("旧包模板所在包号 birth_seq=1",
          old_fs.get("template", {}).get("birth_seq") == 1,
          str(old_fs.get("template")))
    rec0 = old_fs.get("records", [{}])[0]
    check("旧包记录偏移=24 原始字节=0000000a00000000000003e8 入接口=10 计入=1000",
          rec0.get("offset") == 24
          and rec0.get("raw_hex") == "0000000a00000000000003e8"
          and rec0.get("input_interface") == 10
          and rec0.get("counted_bytes") == 1000,
          str(rec0))
    check("旧包证据字节切片与整包 raw_hex 自洽", validate_evidence(old_ev) == [],
          ";".join(validate_evidence(old_ev)))

    status, new_resp = fetch_evidence(base, ip, sid, 4)
    check("GET evidence seq=4 -> 200 found", status == 200 and new_resp.get("found") is True,
          f"status={status}")
    new_ev = new_resp.get("evidence", {})
    print("\n--- 新包 seq=4 的逐包复核证据（换版后的 v2 布局）---")
    print(render_evidence(new_ev))
    if full_json:
        print(json.dumps(new_resp, ensure_ascii=False, indent=2))
    new_fs = new_ev.get("flowsets", [{}])[0]
    check("新包使用 v2 字段 [(10,4),(0,4),(1,4)]",
          [(f["type"], f["length"]) for f in new_fs.get("template", {}).get("fields", [])]
          == [(10, 4), (0, 4), (1, 4)],
          str(new_fs.get("template", {}).get("fields")))
    check("新包模板所在包号 birth_seq=3",
          new_fs.get("template", {}).get("birth_seq") == 3)
    check("新包两条记录偏移 24/36、计入 2000/3000",
          [r["offset"] for r in new_fs.get("records", [])] == [24, 36]
          and [r["counted_bytes"] for r in new_fs.get("records", [])] == [2000, 3000],
          str(new_fs.get("records")))
    check("新包证据自洽", validate_evidence(new_ev) == [],
          ";".join(validate_evidence(new_ev)))

    # The live registry has moved to v2; re-fetching the old packet must still
    # return the frozen v1 proof (compare the key attestations).
    status, lane_resp = fetch_lane(base, ip, sid)
    current_tpl = next((t for t in lane_resp.get("templates", [])
                         if t["template_id"] == 256), None)
    check("当前车道模板 256 已是 v2(birth_seq=3, 长度4/4/4)",
          current_tpl is not None
          and [f["length"] for f in current_tpl["fields"]] == [4, 4, 4]
          and current_tpl["birth_seq"] == 3,
          str(current_tpl))
    status, old_again = fetch_evidence(base, ip, sid, 2)
    old_again_ev = old_again.get("evidence", {})
    check("换版后再次查询旧包 seq=2 仍出 v1 当时证据",
          status == 200
          and [(f["type"], f["length"]) for f in
               old_again_ev.get("flowsets", [{}])[0].get("template", {}).get("fields", [])]
          == [(10, 4), (0, 8)]
          and old_again_ev.get("raw_hex") == old_ev.get("raw_hex"),
          "old evidence changed after template reversion")
    return f"{base}/api/evidence/{ip}/{sid}/2"


def run_partial(base: str, target_host: str, target_port: int, full_json: bool) -> Optional[str]:
    section_title("情况二：同包部分入账（partial_packet，一包三 FlowSet）")
    delete_lane(base, "127.0.0.1", SID_PARTIAL)
    r = trigger_scenario(base, "partial_packet", SID_PARTIAL, target_host, target_port)
    ip = r["lane_key"]["sender_ip"]
    sid = r["lane_key"]["source_id"]
    print(f"[scenario] settled={r['settled']} lane={ip}:{sid}")
    print(f"[scenario] {r['description']}")
    check("partial 场景已结局", r["settled"], str(r.get("settle_elapsed_seconds")))
    lane_bytes = {a["if_index"]: a["confirmed_bytes"] for a in r["lane"]["interfaces"]}
    check("同包仅第一个 FlowSet 入账 if10=1000", lane_bytes == {10: 1000}, str(lane_bytes))

    status, resp = fetch_evidence(base, ip, sid, 2)
    check("GET evidence seq=2 -> 200", status == 200 and resp.get("found") is True,
          f"status={status} body={str(resp)[:300]}")
    ev = resp.get("evidence", {})
    print("\n--- 同包 seq=2 的逐包复核证据（三个 Data FlowSet 分别裁决）---")
    print(render_evidence(ev))
    if full_json:
        print(json.dumps(resp, ensure_ascii=False, indent=2))

    fs_list = ev.get("flowsets", [])
    check("包判定 partially_metered", ev.get("disposition") == "partially_metered",
          ev.get("disposition"))
    check("恰有 3 个 Data FlowSet 证据", len(fs_list) == 3, f"n={len(fs_list)}")
    check("三 FlowSet 状态 [metered, unmetered, unmetered]",
          [f["status"] for f in fs_list] == ["metered", "unmetered", "unmetered"],
          str([f["status"] for f in fs_list]))
    check("未计量原因分别为缺字段模板与无模板ID",
          [f["reason_code"] for f in fs_list]
          == [None, "template_missing_input_if_or_in_bytes", "no_template_for_id_257"],
          str([f["reason_code"] for f in fs_list]))
    metered = fs_list[0]
    rec = metered.get("records", [{}])[0]
    check("已计量 FlowSet: 偏移20/记录偏移24/原始字节/if10/计入1000/模板生于seq1",
          metered.get("offset") == 20 and metered.get("length") == 16
          and rec.get("offset") == 24
          and rec.get("raw_hex") == "0000000a00000000000003e8"
          and rec.get("input_interface") == 10 and rec.get("counted_bytes") == 1000
          and metered.get("template", {}).get("birth_seq") == 1,
          str(metered)[:500])
    check("protocol-only FlowSet 冻结了 258 模板字段 [(4,1)] 且无记录",
          fs_list[1].get("template", {}).get("template_id") == 258
          and [(f["type"], f["length"]) for f in fs_list[1]["template"]["fields"]] == [(4, 1)]
          and fs_list[1].get("records") == [])
    check("未知 257 FlowSet template=null 且保留原始字节与偏移44",
          fs_list[2].get("template") is None and fs_list[2].get("offset") == 44
          and fs_list[2].get("length") == 16 and bool(fs_list[2].get("raw_hex")))
    check("同包证据整体自洽", validate_evidence(ev) == [],
          ";".join(validate_evidence(ev)))
    return f"{base}/api/evidence/{ip}/{sid}/2"


def run_retention(base: str, target_host: str, target_port: int) -> None:
    section_title("附加演示：N=4 留存窗口与“未留证”提示（evidence_retention）")
    delete_lane(base, "127.0.0.1", SID_RETENTION)
    r = trigger_scenario(base, "evidence_retention", SID_RETENTION,
                        target_host, target_port)
    ip = r["lane_key"]["sender_ip"]
    sid = r["lane_key"]["source_id"]
    check("retention 场景已结局", r["settled"])
    status, index = fetch_index(base, ip, sid)
    seqs = index.get("sequences", [])
    print(f"[index] N={index.get('evidence_keep_packets')} "
          f"retained={index.get('retained_count')} sequences={seqs}")
    check("N=4 且按解码顺序只留 seq=[3,4,5,6]",
          status == 200 and index.get("evidence_keep_packets") == 4 and seqs == [3, 4, 5, 6],
          str(index)[:300])

    status, miss = fetch_evidence(base, ip, sid, 2)
    print(f"[query] GET .../{sid}/2 -> HTTP {status}")
    print(json.dumps(miss, ensure_ascii=False, indent=2))
    check("查已淘汰的 seq=2 返回 404 且 reason=evidence_not_retained",
          status == 404 and miss.get("found") is False
          and miss.get("reason") == "evidence_not_retained"
          and miss.get("retention", {}).get("retained_sequences") == [3, 4, 5, 6],
          f"status={status} body={str(miss)[:300]}")

    status, hit = fetch_evidence(base, ip, sid, 6)
    check("查窗口内 seq=6 返回 200 完整证据",
          status == 200 and hit.get("found") is True
          and validate_evidence(hit.get("evidence", {})) == [],
          f"status={status} problems={validate_evidence(hit.get('evidence', {}))}")

    status, lane_missing = http_call(
        "GET", f"{base}/api/evidence/10.255.255.1/{SID_RETENTION}/999", timeout=10)
    check("查不存在的车道返回 404 reason=lane_not_found",
          status == 404 and lane_missing.get("reason") == "lane_not_found",
          f"status={status} body={str(lane_missing)[:200]}")


def run_live_concurrency(base: str, target_host: str, target_port: int) -> None:
    section_title("附加验证：查询期间照常收包入账，命中证据完整返回（evidence_live）")
    delete_lane(base, "127.0.0.1", SID_LIVE)

    post_result: Dict[str, Any] = {}
    post_error: List[BaseException] = []

    def poster() -> None:
        try:
            post_result["resp"] = trigger_scenario(
                base, "evidence_live", SID_LIVE, target_host, target_port,
                settle_timeout=15.0,
            )
        except BaseException as exc:  # noqa: BLE001
            post_error.append(exc)

    thread = threading.Thread(target=poster, name="evidence-live-sender", daemon=True)
    thread.start()

    evidence_hits = 0
    evidence_misses = 0
    index_ok = 0
    violations: List[str] = []
    max_seq = 0
    hits_during_send = 0

    def poll_once() -> None:
        nonlocal evidence_hits, evidence_misses, index_ok, max_seq, hits_during_send
        status, index = fetch_index(base, "127.0.0.1", SID_LIVE)
        if status != 200:
            return  # lane not created yet, or transient; the loop keeps polling
        index_ok += 1
        for packet_meta in index.get("packets", []):
            seq = packet_meta["seq"]
            max_seq = max(max_seq, seq)
            estatus, eresp = fetch_evidence(base, "127.0.0.1", SID_LIVE, seq)
            if estatus == 200 and eresp.get("found"):
                evidence_hits += 1
                if thread.is_alive():
                    hits_during_send += 1
                problems = validate_evidence(eresp.get("evidence", {}))
                violations.extend(f"seq={seq}: {p}" for p in problems)
            elif estatus == 404:
                # Window moved between index and evidence fetch: expected.
                evidence_misses += 1

    # Poll throughout the ~2 s server-side UDP send and for a short tail.
    poll_started = time.monotonic()
    while time.monotonic() - poll_started < 12.0:
        poll_once()
        if not thread.is_alive():
            poll_once()  # final window after the POST completed
            break
        time.sleep(0.05)

    thread.join(timeout=20)
    check("live 场景 POST 成功返回", not post_error and "resp" in post_result,
          str(post_error))
    resp = post_result.get("resp", {})
    check("live 场景 settled", resp.get("settled") is True,
          str(resp.get("settle_elapsed_seconds")))
    lane = resp.get("lane", {})
    bytes_by_if = {a["if_index"]: a["confirmed_bytes"] for a in lane.get("interfaces", [])}
    check("查询并发期间 40 个数据包全部入账 if10=40000",
          bytes_by_if.get(10) == 40_000, str(bytes_by_if))
    final_index = lane.get("evidence", {})
    check("live 终态证据窗口为最近 8 包 seq=[34..41]",
          final_index.get("sequences") == list(range(34, 42)),
          str(final_index.get("sequences")))
    print(f"[concurrency] index 查询成功 {index_ok} 次；证据命中 {evidence_hits} 次"
          f"（其中发送进行中 {hits_during_send} 次）；窗口移动导致 404 {evidence_misses} 次；"
          f"观察到最大 seq={max_seq}")
    check("并发查询期间有证据命中（查询未被收包阻塞）",
          evidence_hits > 0 and hits_during_send > 0,
          f"hits={evidence_hits} during={hits_during_send}")
    check("所有命中证据均通过偏移/原始字节/计数字节完整性校验",
          not violations, ";".join(violations[:5]))


def main() -> int:
    parser = argparse.ArgumentParser(description="NetFlow v9 逐包复核 API 端到端演示")
    parser.add_argument("--api-base", default=os.environ.get("EVIDENCE_API_BASE",
                                                             "http://127.0.0.1:8000"))
    parser.add_argument("--target-host", default="127.0.0.1",
                        help="目标 UDP 主机（由采集器进程在场景请求内发送；默认采集器本机回环）")
    parser.add_argument("--target-port", type=int, default=9995)
    parser.add_argument("--full-json", action="store_true",
                        help="打印两个规定情况关键证据的完整 JSON")
    parser.add_argument("--skip-live", action="store_true",
                        help="跳过查询期间并发收包的附加验证")
    args = parser.parse_args()
    base = args.api_base.rstrip("/")

    print(f"NetFlow v9 逐包复核演示 -> API {base} | 场景 UDP 目标 {args.target_host}:{args.target_port}")
    if not wait_health(base):
        print(f"ERROR: 采集器 API 未在 {base}/api/health 就绪；请先 "
              "`docker compose up -d --build` 或 `python -m app.main`。")
        return 2

    run_revision(base, args.target_host, args.target_port, args.full_json)
    run_partial(base, args.target_host, args.target_port, args.full_json)
    run_retention(base, args.target_host, args.target_port)
    if not args.skip_live:
        run_live_concurrency(base, args.target_host, args.target_port)

    print("\n" + "#" * 92)
    passed = sum(1 for _, ok, _ in checks if ok)
    failed = [c for c in checks if not c[1]]
    print(f"证据演示自检：{passed}/{len(checks)} 项通过")
    if failed:
        print("失败项：")
        for name, _, detail in failed:
            print(f"  - {name} {('-- ' + detail) if detail else ''}")
        print("EVIDENCE DEMO FAILED")
        return 1
    print("两种规定情况（模板换版查旧包、同包部分入账）均已实测通过，"
          "留存淘汰提示与并发完整性验证通过。")
    print("EVIDENCE DEMO PASSED")
    print("\n可复现查询示例：")
    print(f"  curl -s {base}/api/evidence/127.0.0.1/{SID_REVISION}/2 | python3 -m json.tool")
    print(f"  curl -s {base}/api/evidence/127.0.0.1/{SID_PARTIAL}/2 | python3 -m json.tool")
    print(f"  curl -s {base}/api/evidence/127.0.0.1/{SID_RETENTION}/2   # 404 未留证")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
