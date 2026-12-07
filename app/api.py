"""FastAPI application: interface byte queries, gap lists, sample sender."""

from __future__ import annotations

import asyncio
import logging
import random
import time
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import simulator
from .config import settings
from .lanes import LaneConfig, LaneManager
from .receiver import start_udp, sweep_loop

log = logging.getLogger("netflow.api")


class LaneConfigRequest(BaseModel):
    sender_ip: str = Field(..., min_length=1, max_length=128)
    source_id: int = Field(..., ge=0, le=0xFFFFFFFF)
    gap_timeout_seconds: Optional[float] = Field(default=None, gt=0.0, le=86_400)
    max_buffer_packets: Optional[int] = Field(default=None, ge=1, le=100_000)
    on_buffer_full: Optional[str] = Field(default=None)
    evidence_keep_packets: Optional[int] = Field(default=None, ge=1, le=100_000)


class ResetRequest(BaseModel):
    sender_ip: Optional[str] = None
    source_id: Optional[int] = Field(default=None, ge=0, le=0xFFFFFFFF)


class ScenarioRequest(BaseModel):
    scenario: str = "loss"
    target_host: str = "127.0.0.1"
    target_port: int = Field(default=9995, ge=1, le=65535)
    source_id: Optional[int] = Field(default=None, ge=0, le=0xFFFFFFFF)
    if_index: int = Field(default=10, ge=0, le=0xFFFFFFFF)
    byte_size: int = Field(default=1000, ge=0, le=(1 << 64) - 1)
    gap_timeout_seconds: Optional[float] = Field(default=None, gt=0.05, le=86_400)
    max_buffer_packets: Optional[int] = Field(default=None, ge=1, le=100_000)
    on_buffer_full: Optional[str] = Field(default=None)
    evidence_keep_packets: Optional[int] = Field(default=None, ge=1, le=100_000)
    settle: bool = True
    settle_timeout_seconds: float = Field(default=8.0, gt=0.0, le=60.0)


def create_app(manager: Optional[LaneManager] = None) -> FastAPI:
    mgr = manager or LaneManager(default_config=settings.default_lane_config(),
                                list_cap=settings.list_cap)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.manager = mgr
        transport = await start_udp(mgr, settings.udp_host, settings.udp_port)
        sweep_task = asyncio.create_task(
            sweep_loop(mgr, settings.sweep_interval_seconds),
            name="gap-sweep",
        )
        log.info(
            "NetFlow v9 reconciler ready: HTTP %s:%s, UDP %s:%s",
            settings.http_host, settings.http_port, settings.udp_host, settings.udp_port,
        )
        try:
            yield
        finally:
            sweep_task.cancel()
            try:
                await sweep_task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
            transport.close()

    app = FastAPI(
        title="NetFlow v9 接口流量核对",
        description=(
            "接收真实 NetFlow v9 UDP 报文，按发送方 IP + Source ID 分路，"
            "按包序去重解码、缺号限时封存、缓存上限策略、接口确认字节查询与样例发送。"
        ),
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.manager = mgr

    # ------------------------------------------------------------------
    # basic
    # ------------------------------------------------------------------
    @app.get("/", tags=["meta"])
    async def root() -> Dict[str, Any]:
        return {
            "service": "netflow-v9-interface-reconciler",
            "docs": "/docs",
            "health": "/api/health",
            "interfaces": "/api/interfaces",
            "lists": "/api/lists",
            "state": "/api/state",
            "evidence": "/api/evidence/{sender_ip}/{source_id}/{seq}",
            "evidence_index": "/api/evidence/{sender_ip}/{source_id}",
            "scenarios": "/api/simulate/scenarios",
            "send_scenario": "POST /api/simulate/scenario",
        }

    @app.get("/api/health", tags=["meta"])
    async def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "udp_listen": f"{settings.udp_host}:{settings.udp_port}",
            "http_listen": f"{settings.http_host}:{settings.http_port}",
            "lane_count": len(mgr.lanes),
            "datagrams_total": mgr.datagrams_total,
            "parse_errors_total": mgr.parse_errors_total,
        }

    @app.get("/api/config", tags=["config"])
    async def get_config() -> Dict[str, Any]:
        return {
            "defaults": settings.default_lane_config().as_dict(),
            "sweep_interval_seconds": settings.sweep_interval_seconds,
            "list_cap": settings.list_cap,
            "evidence_keep_packets": settings.evidence_keep_packets,
        }

    # ------------------------------------------------------------------
    # lane configuration / inspection
    # ------------------------------------------------------------------
    @app.put("/api/lanes/config", tags=["lanes"])
    async def put_lane_config(req: LaneConfigRequest) -> Dict[str, Any]:
        changes: Dict[str, Any] = {}
        if req.gap_timeout_seconds is not None:
            changes["gap_timeout_seconds"] = req.gap_timeout_seconds
        if req.max_buffer_packets is not None:
            changes["max_buffer_packets"] = req.max_buffer_packets
        if req.on_buffer_full is not None:
            if req.on_buffer_full not in ("seal_early", "drop_excess"):
                raise HTTPException(400, "on_buffer_full must be 'seal_early' or 'drop_excess'")
            changes["on_buffer_full"] = req.on_buffer_full
        if req.evidence_keep_packets is not None:
            changes["evidence_keep_packets"] = req.evidence_keep_packets
        try:
            lane = mgr.configure_lane(req.sender_ip, req.source_id, **changes)
            lane.config.validate()
            lane.trim_evidence()
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True, "lane": lane.snapshot()}

    @app.get("/api/lanes", tags=["lanes"])
    async def list_lanes() -> Dict[str, Any]:
        return {"lanes": mgr.all_snapshots(), "global": {
            "datagrams_total": mgr.datagrams_total,
            "parse_errors_total": mgr.parse_errors_total,
            "lane_count": len(mgr.lanes),
        }}

    @app.get("/api/lanes/{sender_ip}/{source_id}", tags=["lanes"])
    async def get_lane(sender_ip: str, source_id: int) -> Dict[str, Any]:
        lane = mgr.get_lane(sender_ip, source_id)
        if lane is None:
            raise HTTPException(404, f"lane {sender_ip}:{source_id} not found")
        return lane.snapshot()

    @app.delete("/api/lanes/{sender_ip}/{source_id}", tags=["lanes"])
    async def delete_lane(sender_ip: str, source_id: int) -> Dict[str, Any]:
        removed = mgr.remove_lane(sender_ip, source_id)
        return {"ok": removed, "removed": removed}

    @app.post("/api/reset", tags=["lanes"])
    async def reset(req: Optional[ResetRequest] = None) -> Dict[str, Any]:
        if req is not None and req.sender_ip is not None and req.source_id is not None:
            count = mgr.reset(req.sender_ip, req.source_id)
        else:
            count = mgr.reset()
        return {"ok": True, "lanes_reset": count}

    # ------------------------------------------------------------------
    # accounting views
    # ------------------------------------------------------------------
    @app.get("/api/interfaces", tags=["accounting"])
    async def interfaces() -> Dict[str, Any]:
        return mgr.interfaces_snapshot()

    @app.get("/api/interfaces/{if_index}", tags=["accounting"])
    async def interface_by_index(if_index: int) -> Dict[str, Any]:
        snap = mgr.interfaces_snapshot()
        per_lane = [d for d in snap["interfaces"] if d["if_index"] == if_index]
        if not per_lane:
            raise HTTPException(404, f"no confirmed bytes for interface index {if_index}")
        return {
            "if_index": if_index,
            "confirmed_bytes_total": snap["total_confirmed_bytes_by_if_index"].get(if_index, 0),
            "per_lane": per_lane,
        }

    @app.get("/api/lists", tags=["accounting"])
    async def lists() -> Dict[str, Any]:
        return mgr.lists_snapshot()

    @app.get("/api/state", tags=["accounting"])
    async def state() -> Dict[str, Any]:
        return mgr.state_snapshot()

    # ------------------------------------------------------------------
    # per-packet review evidence (逐包复核)
    # ------------------------------------------------------------------
    def _evidence_miss(payload: Dict[str, Any], status: int = 404) -> JSONResponse:
        return JSONResponse(status_code=status, content=payload)

    @app.get("/api/evidence/{sender_ip}/{source_id}", tags=["evidence"])
    async def evidence_index(sender_ip: str, source_id: int) -> Dict[str, Any]:
        """Index of the packets whose review evidence is still retained."""
        index = mgr.evidence_index(sender_ip, source_id)
        if index is None:
            raise HTTPException(
                404,
                f"lane {sender_ip}:{source_id} not found; no evidence was retained",
            )
        return {
            "sender_ip": sender_ip,
            "source_id": source_id,
            "query": {"sender_ip": sender_ip, "source_id": source_id},
            **index,
        }

    @app.get(
        "/api/evidence/{sender_ip}/{source_id}/{seq}",
        tags=["evidence"],
        summary="按发送方 IP + Source ID + 包号(NetFlow v9 Sequence)查逐包复核证据",
    )
    async def evidence_by_seq(sender_ip: str, source_id: int, seq: int) -> Any:
        """Return the complete frozen adjudication of one decoded packet.

        The response includes, per Data FlowSet: the exact template field
        definitions and the packet seq where that template version lived
        (frozen at decode time, so later template reversion does not change
        old evidence), and per record its UDP-payload start offset, raw
        bytes, ingress interface and counted bytes. Unmetered Data FlowSets
        carry their own machine-readable reason; one packet may contain both
        metered and unmetered FlowSets.
        """
        lane, evidence = mgr.get_evidence(sender_ip, source_id, seq)
        query = {"sender_ip": sender_ip, "source_id": source_id, "seq": seq}
        if lane is None:
            return _evidence_miss({
                "found": False,
                "reason": "lane_not_found",
                "query": query,
                "hint": (
                    "该 (发送方 IP, Source ID) 车道不存在：可能从未收到报文，"
                    "或已被 DELETE /api/lanes 或 /api/reset 清除。"
                ),
            })
        if evidence is None:
            index = lane.evidence_index()
            return _evidence_miss({
                "found": False,
                "reason": "evidence_not_retained",
                "query": query,
                "retention": {
                    "evidence_keep_packets": index["evidence_keep_packets"],
                    "retained_count": index["retained_count"],
                    "retained_sequences": index["sequences"],
                },
                "hint": (
                    "未留证：每路只按解码顺序保留最近 N 个进入按序解码的数据包证据"
                    f"（当前 N={index['evidence_keep_packets']}）。该包可能已被淘汰，"
                    "或属于重复/迟到/主动丢弃/仍在乱序暂存而从未进入按序解码。"
                    "可在 PUT /api/lanes/config 设置 evidence_keep_packets 调大 N。"
                ),
            })
        # ``evidence`` is a fully materialised, immutable-at-capture dict;
        # returning it directly hands the complete hit to the caller even
        # while newer packets keep arriving and trimming the deque.
        return {"found": True, "query": query, "evidence": evidence}

    # ------------------------------------------------------------------
    # real-UDP sample scenarios
    # ------------------------------------------------------------------
    @app.get("/api/simulate/scenarios", tags=["simulate"])
    async def list_scenarios() -> Dict[str, Any]:
        return {"scenarios": simulator.catalog(), "choices": list(simulator.SCENARIO_CHOICES)}

    @app.post("/api/simulate/scenario", tags=["simulate"])
    async def run_scenario(req: ScenarioRequest) -> Dict[str, Any]:
        if req.scenario not in simulator.SCENARIO_BUILDERS:
            raise HTTPException(
                400,
                f"unknown scenario {req.scenario!r}; choices: {list(simulator.SCENARIO_CHOICES)}",
            )
        if req.on_buffer_full is not None and req.on_buffer_full not in ("seal_early", "drop_excess"):
            raise HTTPException(400, "on_buffer_full must be 'seal_early' or 'drop_excess'")

        sid = req.source_id if req.source_id is not None else random.randint(10_000, 999_999)
        try:
            plan = simulator.build_scenario(
                req.scenario,
                source_id=sid,
                if_index=req.if_index,
                byte_size=req.byte_size,
            )
        except (ValueError, KeyError) as exc:
            raise HTTPException(400, str(exc)) from exc

        # Scenario-specific lane config, overridden by explicit request.
        config_changes: Dict[str, Any] = dict(plan.config)
        for field_name in (
            "gap_timeout_seconds",
            "max_buffer_packets",
            "on_buffer_full",
            "evidence_keep_packets",
        ):
            value = getattr(req, field_name)
            if value is not None:
                config_changes[field_name] = value
        try:
            LaneConfig(**config_changes).validate()
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

        # The receiver keys lanes by the UDP peer address. The sender runs
        # in this same process, so discover the source IP the kernel will
        # use for the target and pre-create the lane with the scenario config.
        sender_ip = await asyncio.to_thread(
            simulator.detect_source_ip, req.target_host, req.target_port
        )
        lane = mgr.configure_lane(sender_ip, sid, **config_changes)

        # Send real datagrams from a worker thread (scenarios include sleeps).
        send_report = await asyncio.to_thread(
            simulator.send_plan, plan, req.target_host, req.target_port
        )

        settled = False
        settle_elapsed: Optional[float] = None
        if req.settle:
            timeout = float(plan.settle.get("timeout_seconds", req.settle_timeout_seconds))
            started = time.monotonic()
            deadline = started + timeout
            while time.monotonic() < deadline:
                snap = lane.snapshot()
                if simulator.plan_is_settled(plan, snap):
                    settled = True
                    settle_elapsed = round(time.monotonic() - started, 3)
                    break
                await asyncio.sleep(0.05)
            if settle_elapsed is None:
                settle_elapsed = round(time.monotonic() - started, 3)
        final_snap = lane.snapshot()

        # Give the sweep/processing a tiny extra moment if not settled so
        # the returned snapshot is as fresh as possible.
        if not settled:
            await asyncio.sleep(0.1)
            final_snap = lane.snapshot()

        return {
            "ok": True,
            "scenario": plan.name,
            "title": plan.title,
            "description": plan.description,
            "lane_key": {"sender_ip": sender_ip, "source_id": sid},
            "config": config_changes,
            "sent": send_report,
            "settled": settled,
            "settle_elapsed_seconds": settle_elapsed,
            "expectations": plan.expectations,
            "plan": plan.to_dict(),
            "lane": final_snap,
        }

    return app


app = create_app()
