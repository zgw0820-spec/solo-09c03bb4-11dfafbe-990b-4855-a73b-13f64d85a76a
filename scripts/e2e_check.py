#!/usr/bin/env python3
"""End-to-end self-check: boot the real server, drive it over HTTP + real UDP.

This script:
  1. starts ``python -m app.main`` on test ports (HTTP + UDP in one process);
  2. calls every built-in scenario through ``POST /api/simulate/scenario``
     (which emits genuine NetFlow v9 UDP datagrams);
  3. asserts confirmed bytes and the four sequence lists;
  4. exercises the query/config/reset endpoints and the CLI sender.

Run with the project venv Python that has fastapi/uvicorn installed:
  /tmp/nfvenv/bin/python scripts/e2e_check.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
HTTP_PORT = int(os.getenv("E2E_HTTP_PORT", "18080"))
UDP_PORT = int(os.getenv("E2E_UDP_PORT", "19995"))
BASE = f"http://127.0.0.1:{HTTP_PORT}"

failures: List[str] = []
checks = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global checks
    checks += 1
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(f"{name}: {detail}")


def http(method: str, path: str, body: Dict[str, Any] | None = None,
         timeout: float = 15.0) -> Tuple[int, Any]:
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode()) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


def wait_health(deadline_s: float = 25.0) -> bool:
    start = time.monotonic()
    while time.monotonic() - start < deadline_s:
        try:
            status, payload = http("GET", "/api/health", timeout=2)
            if status == 200 and payload.get("status") == "ok":
                return True
        except Exception:
            pass
        time.sleep(0.4)
    return False


def run_scenario(name: str, **overrides: Any) -> Dict[str, Any]:
    payload = {"scenario": name, "target_host": "127.0.0.1", "target_port": UDP_PORT}
    payload.update(overrides)
    status, response = http("POST", "/api/simulate/scenario", payload, timeout=30)
    if status != 200:
        raise RuntimeError(f"scenario {name} HTTP {status}: {response}")
    return response


def seq_list(lane: Dict[str, Any], key: str) -> List[int]:
    return list(lane.get(key, []))


def main() -> int:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["HTTP_PORT"] = str(HTTP_PORT)
    env["UDP_PORT"] = str(UDP_PORT)
    env["HTTP_HOST"] = "127.0.0.1"
    env["UDP_HOST"] = "127.0.0.1"
    env["GAP_TIMEOUT_SECONDS"] = "2"

    proc = subprocess.Popen(
        [sys.executable, "-m", "app.main"],
        cwd=str(ROOT), env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True,
    )
    server_log: List[str] = []

    def drain_log() -> None:
        if proc.poll() is None and proc.stdout is not None:
            import select
            ready, _, _ = select.select([proc.stdout], [], [], 0)
            if ready:
                line = proc.stdout.readline()
                if line:
                    server_log.append(line.rstrip())

    try:
        if not wait_health():
            time.sleep(1)
            print("".join(server_log[-80:]))
            print("FAIL: server did not become healthy")
            return 2
        print(f"server healthy at {BASE} (udp {UDP_PORT})\n")

        status, catalog = http("GET", "/api/simulate/scenarios")
        check("scenario catalog lists 13 scenarios",
              status == 200 and len(catalog.get("scenarios", [])) == 13,
              str(catalog)[:300])

        # 1) ordered -------------------------------------------------------
        r = run_scenario("ordered")
        lane = r["lane"]
        accts = {a["if_index"]: a for a in lane["interfaces"]}
        check("ordered settled", r["settled"], f"settle={r.get('settle_elapsed_seconds')}")
        check("ordered bytes = 5*1000", accts.get(10, {}).get("confirmed_bytes") == 5000,
              str(accts.get(10)))
        check("ordered no lists", not seq_list(lane, "sealed_sequences")
              and not seq_list(lane, "dropped_sequences")
              and not seq_list(lane, "unmetered_sequences")
              and not seq_list(lane, "duplicate_sequences"), str({k: lane.get(k) for k in
              ('sealed_sequences','dropped_sequences','unmetered_sequences','duplicate_sequences')}))

        # 2) duplicate ------------------------------------------------------
        r = run_scenario("duplicate")
        lane = r["lane"]
        accts = {a["if_index"]: a for a in lane["interfaces"]}
        check("duplicate settled", r["settled"])
        check("duplicate bytes counted once = 4000",
              accts.get(10, {}).get("confirmed_bytes") == 4000, str(accts.get(10)))
        check("duplicate seq recorded [2]", seq_list(lane, "duplicate_sequences") == [2],
              str(seq_list(lane, "duplicate_sequences")))
        check("duplicate datagrams received 6 (template + 4 data + 1 dup)",
              lane["counters"]["datagrams"] == 6, str(lane["counters"]))

        # 3) reorder --------------------------------------------------------
        r = run_scenario("reorder")
        lane = r["lane"]
        accts = {a["if_index"]: a for a in lane["interfaces"]}
        check("reorder settled within timeout", r["settled"],
              f"elapsed={r.get('settle_elapsed_seconds')}")
        check("reorder bytes = 5000 after in-order release",
              accts.get(10, {}).get("confirmed_bytes") == 5000, str(accts.get(10)))
        check("reorder no sealed/pending",
              seq_list(lane, "sealed_sequences") == [] and seq_list(lane, "pending_sequences") == [],
              f"sealed={seq_list(lane,'sealed_sequences')} pending={seq_list(lane,'pending_sequences')}")

        # 4) loss (stale template rule) ------------------------------------
        r = run_scenario("loss")
        lane = r["lane"]
        accts = {a["if_index"]: a for a in lane["interfaces"]}
        check("loss settled (gap sealed)", r["settled"],
              f"settled={r.get('settle_elapsed_seconds')} lane={lane.get('last_seal')}")
        check("loss sealed seq [3]", seq_list(lane, "sealed_sequences") == [3],
              str(seq_list(lane, "sealed_sequences")))
        check("loss unmetered [4,5,6] under post-gap template rule",
              seq_list(lane, "unmetered_sequences") == [4, 5, 6],
              f"{seq_list(lane,'unmetered_sequences')} reasons={lane.get('unmetered_reasons')}")
        check("loss only seq2 bytes confirmed = 1000",
              accts.get(10, {}).get("confirmed_bytes") == 1000, str(accts.get(10)))
        check("loss seal boundary = 3", lane.get("seal_boundary") == 3,
              str(lane.get("seal_boundary")))

        # 5) loss + template refresh after gap ------------------------------
        r = run_scenario("loss_refresh")
        lane = r["lane"]
        accts = {a["if_index"]: a for a in lane["interfaces"]}
        check("loss_refresh settled", r["settled"])
        check("loss_refresh sealed [3]", seq_list(lane, "sealed_sequences") == [3])
        check("loss_refresh no unmetered", seq_list(lane, "unmetered_sequences") == [],
              str(lane.get("unmetered_reasons")))
        check("loss_refresh bytes = 3000 (seq2/5/6)",
              accts.get(10, {}).get("confirmed_bytes") == 3000, str(accts.get(10)))
        tpl256 = next((t for t in lane["templates"] if t["template_id"] == 256), None)
        check("refreshed template birth_seq = 4", tpl256 is not None and tpl256["birth_seq"] == 4,
              str(tpl256))

        # 6) data before template ------------------------------------------
        r = run_scenario("missing_template")
        lane = r["lane"]
        accts = {a["if_index"]: a for a in lane["interfaces"]}
        check("missing_template unmetered [1]",
              seq_list(lane, "unmetered_sequences") == [1],
              f"{seq_list(lane,'unmetered_sequences')} {lane.get('unmetered_reasons')}")
        check("missing_template bytes = 1000 from seq3",
              accts.get(10, {}).get("confirmed_bytes") == 1000, str(accts.get(10)))

        # 7) buffer full -> drop excess -------------------------------------
        r = run_scenario("buffer_full_drop")
        lane = r["lane"]
        accts = {a["if_index"]: a for a in lane["interfaces"]}
        check("buffer_drop settled (2 drops)", r["settled"], str(lane.get("counters")))
        check("buffer_drop dropped [7,8]", seq_list(lane, "dropped_sequences") == [7, 8],
              str(seq_list(lane, "dropped_sequences")))
        check("buffer_drop pending [3]", seq_list(lane, "pending_sequences") == [3],
              str(seq_list(lane, "pending_sequences")))
        check("buffer_drop buffer size 3", lane.get("buffer_size") == 3, str(lane.get("buffer_size")))
        check("buffer_drop bytes = 1000 only",
              accts.get(10, {}).get("confirmed_bytes") == 1000, str(accts.get(10)))

        # 8) buffer full -> early seal -------------------------------------
        r = run_scenario("buffer_full_seal")
        lane = r["lane"]
        accts = {a["if_index"]: a for a in lane["interfaces"]}
        check("buffer_seal settled", r["settled"])
        check("buffer_seal sealed [3]", seq_list(lane, "sealed_sequences") == [3],
              str(seq_list(lane, "sealed_sequences")))
        check("buffer_seal unmetered [4,5,6,7]",
              seq_list(lane, "unmetered_sequences") == [4, 5, 6, 7],
              str(seq_list(lane, "unmetered_sequences")))
        check("buffer_seal bytes = 1000",
              accts.get(10, {}).get("confirmed_bytes") == 1000, str(accts.get(10)))

        # 9) mixed ----------------------------------------------------------
        r = run_scenario("mixed")
        lane = r["lane"]
        accts = {a["if_index"]: a for a in lane["interfaces"]}
        check("mixed settled", r["settled"])
        check("mixed duplicate [2]", seq_list(lane, "duplicate_sequences") == [2],
              str(seq_list(lane, "duplicate_sequences")))
        check("mixed sealed [3]", seq_list(lane, "sealed_sequences") == [3])
        check("mixed unmetered [4]", seq_list(lane, "unmetered_sequences") == [4],
              str(lane.get("unmetered_reasons")))
        check("mixed bytes = 3000", accts.get(10, {}).get("confirmed_bytes") == 3000,
              str(accts.get(10)))

        # 9b) per-packet review evidence: template revision ---------------
        r = run_scenario("template_revision", source_id=880101)
        check("evidence revision settled", r["settled"],
              f"elapsed={r.get('settle_elapsed_seconds')}")
        status, ev_old_resp = http("GET", "/api/evidence/127.0.0.1/880101/2")
        check("evidence revision old seq2 200", status == 200 and ev_old_resp.get("found"),
              str(ev_old_resp)[:300])
        ev_old = ev_old_resp.get("evidence", {})
        old_fs = ev_old.get("flowsets", [{}])[0]
        check("evidence old packet frozen v1 fields + birth_seq=1",
              ev_old.get("disposition") == "metered"
              and [(f["type"], f["length"]) for f in
                   old_fs.get("template", {}).get("fields", [])] == [(10, 4), (0, 8)]
              and old_fs.get("template", {}).get("birth_seq") == 1,
              str(old_fs.get("template")))
        old_rec = old_fs.get("records", [{}])[0]
        check("evidence old record offset/raw/if/bytes",
              old_rec.get("offset") == 24
              and old_rec.get("raw_hex") == "0000000a00000000000003e8"
              and old_rec.get("input_interface") == 10
              and old_rec.get("counted_bytes") == 1000, str(old_rec))
        status, ev_new_resp = http("GET", "/api/evidence/127.0.0.1/880101/4")
        ev_new = ev_new_resp.get("evidence", {})
        new_fs = ev_new.get("flowsets", [{}])[0]
        check("evidence new packet v2 fields + birth_seq=3 + two records",
              status == 200
              and [(f["type"], f["length"]) for f in
                   new_fs.get("template", {}).get("fields", [])] == [(10, 4), (0, 4), (1, 4)]
              and new_fs.get("template", {}).get("birth_seq") == 3
              and [r["offset"] for r in new_fs.get("records", [])] == [24, 36]
              and [r["counted_bytes"] for r in new_fs.get("records", [])] == [2000, 3000],
              str(new_fs)[:400])
        status, lane_rev = http("GET", "/api/lanes/127.0.0.1/880101")
        tpl_now = next((t for t in lane_rev.get("templates", []) if t["template_id"] == 256), {})
        check("live template registry reverted to v2 while old evidence frozen",
              [f["length"] for f in tpl_now.get("fields", [])] == [4, 4, 4]
              and tpl_now.get("birth_seq") == 3, str(tpl_now))

        # 9c) same-packet partial accounting -------------------------------
        r = run_scenario("partial_packet", source_id=880102)
        check("evidence partial scenario settled", r["settled"])
        status, ev_part_resp = http("GET", "/api/evidence/127.0.0.1/880102/2")
        ev_part = ev_part_resp.get("evidence", {})
        pfs = ev_part.get("flowsets", [])
        check("evidence partial packet partially_metered with 3 flowsets",
              status == 200 and ev_part.get("disposition") == "partially_metered"
              and len(pfs) == 3, str(ev_part)[:300])
        check("evidence partial per-flowset statuses/reasons",
              [f["status"] for f in pfs] == ["metered", "unmetered", "unmetered"]
              and [f["reason_code"] for f in pfs]
              == [None, "template_missing_input_if_or_in_bytes", "no_template_for_id_257"],
              str([(f["status"], f["reason_code"]) for f in pfs]))
        check("evidence partial metered record details",
              pfs[0].get("offset") == 20
              and pfs[0]["records"][0].get("offset") == 24
              and pfs[0]["records"][0].get("raw_hex") == "0000000a00000000000003e8"
              and pfs[0]["records"][0].get("counted_bytes") == 1000
              and pfs[1].get("template", {}).get("template_id") == 258
              and pfs[2].get("template") is None
              and pfs[2].get("offset") == 44,
              str(pfs)[:500])
        check("partial packet accounting only 1000",
              {a["if_index"]: a["confirmed_bytes"] for a in r["lane"]["interfaces"]} == {10: 1000},
              str(r["lane"]["interfaces"]))

        # 9d) evidence retention N and not-retained response ----------------
        r = run_scenario("evidence_retention", source_id=880103)
        check("evidence retention scenario settled", r["settled"])
        status, idx_resp = http("GET", "/api/evidence/127.0.0.1/880103")
        check("evidence index keeps newest 4 seqs [3,4,5,6]",
              status == 200 and idx_resp.get("evidence_keep_packets") == 4
              and idx_resp.get("sequences") == [3, 4, 5, 6], str(idx_resp)[:300])
        status, miss = http("GET", "/api/evidence/127.0.0.1/880103/2")
        check("evicted seq query -> 404 evidence_not_retained",
              status == 404 and miss.get("found") is False
              and miss.get("reason") == "evidence_not_retained", f"status={status}")
        status, hit6 = http("GET", "/api/evidence/127.0.0.1/880103/6")
        check("retained seq query -> 200", status == 200 and hit6.get("found") is True)
        status, miss_lane = http("GET", "/api/evidence/10.255.255.1/880103/1")
        check("unknown lane evidence -> 404 lane_not_found",
              status == 404 and miss_lane.get("reason") == "lane_not_found",
              f"status={status} {str(miss_lane)[:200]}")
        status, cfg_ev = http("PUT", "/api/lanes/config", {
            "sender_ip": "10.7.7.7", "source_id": 555, "evidence_keep_packets": 2})
        check("PUT lane config accepts evidence_keep_packets=2 and index reflects N",
              status == 200
              and cfg_ev["lane"]["config"]["evidence_keep_packets"] == 2
              and cfg_ev["lane"]["evidence"]["evidence_keep_packets"] == 2,
              str(cfg_ev)[:300])
        status, _ = http("PUT", "/api/lanes/config", {
            "sender_ip": "10.7.7.7", "source_id": 555, "evidence_keep_packets": 0})
        check("evidence_keep_packets=0 rejected 422/400", status in (400, 422),
              f"status={status}")

        # 9e) live traffic while querying evidence --------------------------
        r = run_scenario("evidence_live", source_id=880104)
        check("evidence live scenario settled", r["settled"],
              f"elapsed={r.get('settle_elapsed_seconds')}")
        check("evidence live 40 packets -> 40000 bytes",
              {a["if_index"]: a["confirmed_bytes"] for a in r["lane"]["interfaces"]}
              .get(10) == 40000, str(r["lane"]["interfaces"]))
        check("evidence live window last 8 seqs [34..41]",
              r["lane"]["evidence"]["sequences"] == list(range(34, 42)),
              str(r["lane"]["evidence"]["sequences"]))
        status, live_ev = http("GET", "/api/evidence/127.0.0.1/880104/41")
        check("evidence live last packet seq41 proof counts 1000",
              status == 200 and live_ev.get("found") is True
              and live_ev["evidence"]["flowsets"][0]["records"][0]["counted_bytes"] == 1000,
              str(live_ev)[:300])

        # 9f) template arrives late ("模板补到"): the earlier data packet's
        #     evidence must keep its at-the-time unmetered verdict ----------
        r = run_scenario("missing_template", source_id=880105)
        check("evidence late-template scenario settled", r["settled"])
        status, late_tpl_old = http("GET", "/api/evidence/127.0.0.1/880105/1")
        old1 = late_tpl_old.get("evidence", {})
        check("late-template old data seq1 stays unmetered with no_template reason",
              status == 200 and old1.get("disposition") == "unmetered"
              and len(old1.get("flowsets", [])) == 1
              and old1["flowsets"][0]["status"] == "unmetered"
              and old1["flowsets"][0]["reason_code"] == "no_template_for_id_256"
              and old1["flowsets"][0]["template"] is None,
              str(late_tpl_old)[:300])
        status, late_tpl_new = http("GET", "/api/evidence/127.0.0.1/880105/3")
        new3 = late_tpl_new.get("evidence", {})
        check("late-template later data seq3 metered with template birth_seq=2",
              status == 200 and new3.get("disposition") == "metered"
              and new3["flowsets"][0]["template"]["birth_seq"] == 2
              and new3["flowsets"][0]["records"][0]["counted_bytes"] == 1000,
              str(late_tpl_new)[:300])

        # 10) query endpoints ------------------------------------------------
        status, iface = http("GET", "/api/interfaces")
        check("GET /api/interfaces 200 with totals",
              status == 200 and "10" in iface.get("total_confirmed_bytes_by_if_index", {}),
              str(iface)[:300])
        status, iface10 = http("GET", "/api/interfaces/10")
        check("GET /api/interfaces/10 aggregated total > 0",
              status == 200 and iface10.get("confirmed_bytes_total", 0) > 0
              and len(iface10.get("per_lane", [])) >= 9,
              str(iface10)[:300])
        status, _missing_if = http("GET", "/api/interfaces/999999")
        check("GET /api/interfaces/unknown returns 404", status == 404, f"status={status}")
        status, lists = http("GET", "/api/lists")
        check("GET /api/lists exposes four buckets",
              status == 200 and all(k in lists.get("merged", {}) for k in
              ("pending_sequences", "sealed_sequences", "dropped_sequences", "unmetered_sequences")),
              str(lists)[:300])
        status, state = http("GET", "/api/state")
        check("GET /api/state aggregates lanes", status == 200 and state["global"]["lane_count"] >= 9,
              str(state.get("global")))

        # 11) per-lane config + lookup + reset ------------------------------
        status, cfg = http("PUT", "/api/lanes/config", {
            "sender_ip": "10.9.9.9", "source_id": 4242,
            "gap_timeout_seconds": 1.25, "max_buffer_packets": 7,
            "on_buffer_full": "drop_excess"})
        check("PUT lane config accepted", status == 200 and cfg["lane"]["config"]["gap_timeout_seconds"] == 1.25,
              str(cfg)[:300])
        status, lane_one = http("GET", "/api/lanes/10.9.9.9/4242")
        check("GET lane by key", status == 200 and lane_one["source_id"] == 4242)
        status, removed_payload = http("DELETE", "/api/lanes/10.9.9.9/4242")
        check("DELETE lane", status == 200 and removed_payload.get("removed") is True)
        status, _ = http("PUT", "/api/lanes/config", {
            "sender_ip": "x", "source_id": 1, "gap_timeout_seconds": 0.001})
        check("invalid config rejected 400", status == 400, f"status={status}")

        # 12) CLI sender path (real subprocess -> real UDP) -----------------
        cli = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "send_samples.py"),
             "--scenario", "ordered", "--source-id", "777001",
             "--target-host", "127.0.0.1", "--target-port", str(UDP_PORT),
             "--api-base", BASE],
            cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=40,
        )
        check("CLI sender exits 0", cli.returncode == 0, cli.stderr[-500:] + cli.stdout[-500:])
        # Poll the CLI lane for the expected 5000 bytes.
        cli_ok = False
        for _ in range(40):
            status, lane_cli = http("GET", "/api/lanes/127.0.0.1/777001")
            if status == 200:
                accts = {a["if_index"]: a for a in lane_cli.get("interfaces", [])}
                if accts.get(10, {}).get("confirmed_bytes") == 5000:
                    cli_ok = True
                    break
            time.sleep(0.25)
        check("CLI-sent ordered flow confirmed 5000 bytes over real UDP", cli_ok)

        print(f"\n{checks - len(failures)}/{checks} checks passed")
        if failures:
            print("FAILURES:")
            for f in failures:
                print("  -", f)
            return 1
        print("ALL E2E CHECKS PASSED")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        drain_log()
        if server_log:
            print("\n--- server log (last 25 lines) ---")
            print("\n".join(server_log[-25:]))


if __name__ == "__main__":
    raise SystemExit(main())
