# NetFlow v9 接口流量核对（缺数 vs 低负载）

网管把交换机上报的 NetFlow v9 记录用来核对接口流量。扩容前需要区分两件事：

- **负载真的低**：序号连续、模板可用、字节如实累计；
- **采集在缺数**：UDP 丢包/乱序、模板未到或缺口封存后旧模板不可信，导致部分包**未计量**。

本项目用 Python 接收**真实 NetFlow v9 UDP 报文**，按 `(发送方 IP, NetFlow v9 Source ID)` 分路，按包序去重/重排/解码，维护每路的补包时限、暂存上限、缺口封存与四类包号清单，并通过 FastAPI 输出各接口**已确认字节数**和待补/已封存/主动丢弃/缺模板未计量的包号；同时内置可通过 HTTP API 触发的**真实 UDP 乱序、重复、丢包样例发送器**和 CLI。

在上述记账基础上，本次新增**NetFlow v9 逐包复核 API**（`GET /api/evidence/{sender_ip}/{source_id}/{seq}`）：按发送方 IP + Source ID + v9 包号（Sequence）查询某一笔流量的完整出证——每个已计量 Data FlowSet 冻结当时所用模板的字段定义与模板所在包号，逐条列出记录在 UDP 载荷中的起始字节偏移、原始字节、入接口与计入字节数；未计量 Data FlowSet 各自给出原因，同一包可部分入账；模板补到/换版后旧包仍按当时结果出证。每路按解码顺序只留最近 N 个数据包证据（`EVIDENCE_KEEP_PACKETS` / 车道配置可设），查不到返回明确的“未留证”提示。`scripts/evidence_demo.py` 经 API 实发本地 UDP 报文，自动演示**模板换版后查旧包**与**同包部分入账**两种规定情况并自检。

## 1. 语义契约（实现与之一致）

每一路 `(sender_ip, source_id)` 独立维护序号账本：

1. **分路**：UDP 对端 IP + v9 头 `Source ID`（偏移 16 的 u32）。不同交换机/不同 Source ID 互不影响。
2. **先等模板**：每路第一个可解码的模板用于解码数据；模板从**所在包**起生效——同一包内先吸收 Template Flowset，再解码 Data Flowset。普通模板支持 `INPUT_SNMP`(type=10，入接口) 与 `IN_BYTES`(type=0，入站字节)，字段宽度任意（2/4/8 字节均可），模板中附带其他字段也能解析。
3. **去重**：同一序号的后续数据报视为重复，只计一次，重复序号记入 `duplicate_sequences`。
4. **按序解码**：只有 `next_seq` 对应的包才解码入账；超前到达的包进入有界暂存缓存，序号连续后按序释放。
5. **缺号等待与封存**：发现缺口后启动该路 `gap_timeout_seconds` 时限；到期把窗口内从未到达的序号记入 `sealed_sequences`（**封存**），随后释放整段缓存。封存是终态：
   - 封存后才到达的该序号包记入 `late_sequences`，**不补算**字节；
   - 封存后的数据只接受**出生包序号排在封存边界之后**的模板（`template.birth_seq > seal_boundary`）。仍引用缺口前模板的数据包记入 `unmetered_sequences`，原因 `template_before_sealed_gap`；
   - 完全找不到模板 ID 的包记 `no_template_for_id_<id>`；模板缺 10/0 字段、解码失败等也进同一清单并带原因。
6. **缓存上限两种策略**（每路可配 `max_buffer_packets` 与 `on_buffer_full`）：
   - `seal_early`（默认）：缓存满时立即封存当前缺口并释放积压，触发包随后入序；
   - `drop_excess`：缓存满时把新到的超额包直接丢弃，序号记入 `dropped_sequences`。
7. **不处理**设备重启（序号基线取该路首个收到的序号）与 32 位序号回绕。

> 为什么有“缺口后只认缺口之后的模板”这条保守规则：NetFlow v9 模板会周期重发且 Template ID 可能被重定义；丢包恰好可能丢掉携带新模板的包。若沿用缺口前的旧模板解码缺口后数据，可能把字段布局对不上的记录误算成字节。因此封存后要求看到缺口之后的模板才继续计量，其余包明确列入“因缺模板未计量”，让“低负载”和“缺数”在 API 里可分开核对。样例 `loss`（旧模板）与 `loss_refresh`（缺口后重发模板）对照演示这一点。

## 2. 目录结构

```
/workspace
├── app/
│   ├── netflow9.py    # NetFlow v9 编解码（真实报文解析 + 样例编码）
│   ├── lanes.py       # 分路状态机：去重/重排/超时封存/缓存策略/记账
│   ├── receiver.py    # asyncio UDP 监听 + 缺口超时扫描任务
│   ├── simulator.py    # 9 种乱序/重复/丢包场景的真实 UDP 发送器
│   ├── api.py         # FastAPI：查询、配置、场景触发
│   ├── config.py      # 环境变量配置
│   └── main.py        # 入口 python -m app.main（HTTP+UDP 同进程）
├── scripts/
│   ├── send_samples.py  # CLI 样例发送（可指向任意采集器）
│   ├── e2e_check.py     # 启动真实服务 + HTTP/真实 UDP 的 73 项自检
│   └── evidence_demo.py# 逐包复核演示：API 实发 UDP，验证换版查旧包/同包部分入账/留存/并发
├── tests/
│   ├── test_netflow9.py  # 编解码单测（5）
│   ├── test_lanes.py     # 状态机单测（10，假时钟）
│   └── test_evidence.py  # 逐包证据单测（6：偏移/冻结/部分入账/留存/未解码不留证）
├── Dockerfile
├── docker-compose.yml   # 含 netflow-collector、sample-sender、evidence-demo 三个服务
├── requirements.txt
└── README.md
```

## 3. 快速启动

### 方式 A：Docker Compose（交付方式）

```bash
docker compose up -d --build
# 查看状态/日志
docker compose ps
docker compose logs -f netflow-collector
```

- HTTP/FastAPI：`http://localhost:8000`（交互式文档 `http://localhost:8000/docs`）
- NetFlow v9 UDP：`localhost:9995/udp`（compose 已发布 `9995:9995/udp`）

容器内 API 触发样例时默认向 `127.0.0.1:9995` 发包，即发给同进程的 UDP 监听，因此一条命令即可端到端演示：

```bash
curl -s -X POST http://localhost:8000/api/simulate/scenario \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"loss_refresh"}' | python3 -m json.tool
```

也可以用一次性 `sample-sender` profile 在同一 compose 网络里发样例：

```bash
docker compose --profile samples up sample-sender
# 或在采集器容器内执行 CLI（可换场景/目标）
docker compose exec netflow-collector \
  python scripts/send_samples.py --scenario mixed \
  --target-host 127.0.0.1 --target-port 9995 --api-base http://127.0.0.1:8000
```

**逐包复核两种规定情况的一键演示**（API 触发采集器实发本地 UDP，脚本自动查询并断言）：

```bash
# 方式一：compose 一次性 evidence-demo 容器（与采集器同一镜像/网络）
docker compose --profile evidence run --rm evidence-demo

# 方式二：服务已在本机 8000 端口运行时，直接在宿主机跑演示脚本
python scripts/evidence_demo.py --api-base http://127.0.0.1:8000
# 加 --full-json 可打印两个关键证据的完整 JSON；--skip-live 跳过并发附加验证
```

演示脚本固定使用 Source ID `900201`（模板换版）、`900202`（同包部分入账）、`900203`（留存 N=4）、`900204`（并发收包），每次运行先 DELETE 对应车道再重放，可重复执行；本机实测 `37/37 checks passed / EVIDENCE DEMO PASSED`。

真实交换机接入：把交换机的 NetFlow v9 导出目标指向运行本服务的主机 UDP `9995`（Docker 部署时即宿主机映射端口），模板包含 `INPUT_SNMP` 与 `IN_BYTES` 即可；无需任何额外配置，服务会按源 IP + Source ID 自动建路。

### 方式 B：本机直接运行（无 Docker 时）

需要 Python 3.11+：

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m app.main
# 默认监听 0.0.0.0:8000 (HTTP) 与 0.0.0.0:9995 (UDP)
```

## 4. HTTP API

所有响应均为 JSON。核心查询：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | 健康检查、监听地址、路数、报文/解析错误计数 |
| GET | `/api/config` | 默认补包时限/缓存上限/策略 |
| PUT | `/api/lanes/config` | 按 `{sender_ip, source_id}` 设置每路参数（路不存在会预建） |
| GET | `/api/lanes` | 全部车道完整快照（序号账本、四类清单、模板、接口账、事件） |
| GET | `/api/lanes/{sender_ip}/{source_id}` | 单路快照 |
| DELETE | `/api/lanes/{sender_ip}/{source_id}` | 删除/重置一路 |
| POST | `/api/reset` | 清空全部路（body 可指定单路） |
| GET | `/api/interfaces` | 各车道各接口 `confirmed_bytes` 及按 if_index 汇总 |
| GET | `/api/interfaces/{if_index}` | 某接口跨车道汇总与明细 |
| GET | `/api/lists` | 待补/已封存/主动丢弃/缺模板未计量（另含重复、迟到）包号，带车道归属 |
| GET | `/api/state` | 上述全部状态的聚合 |
| GET | `/api/evidence/{sender_ip}/{source_id}` | 该路仍留存的逐包证据索引（包号、判定、FlowSet 数、计入字节、N） |
| GET | `/api/evidence/{sender_ip}/{source_id}/{seq}` | **逐包复核证据**：按发送方 IP + Source ID + v9 包号查完整出证（见 4.5）；未留证返回 404 + `evidence_not_retained`/`lane_not_found` |
| GET | `/api/simulate/scenarios` | 场景目录与预期（13 个场景，含 3 个逐包复核专用 + 1 个并发场景） |
| POST | `/api/simulate/scenario` | **实发真实 UDP 样例**并等待结局，返回发送清单 + 车道快照 |

### 4.1 设置某一路的补包时限与暂存上限

```bash
curl -s -X PUT http://localhost:8000/api/lanes/config \
  -H 'Content-Type: application/json' \
  -d '{
    "sender_ip": "10.0.0.1",
    "source_id": 1001,
    "gap_timeout_seconds": 1.5,
    "max_buffer_packets": 32,
    "on_buffer_full": "seal_early",
    "evidence_keep_packets": 200
  }'
```

- `gap_timeout_seconds`：发现缺号后等待补包的时限（秒，0.05–86400）。
- `max_buffer_packets`：乱序暂存包数上限（1–100000）。
- `on_buffer_full`：`seal_early`（提前封存）或 `drop_excess`（丢超额包并记序号）。
- `evidence_keep_packets`：**逐包证据每路保留的最近解码数据包数 N（1–100000，默认取环境变量 `EVIDENCE_KEEP_PACKETS=100`）**；调小立即裁剪旧证据，调大后新包按新 N 留存。

### 4.2 查询各接口已确认字节数

```bash
curl -s http://localhost:8000/api/interfaces | python3 -m json.tool
```

实测（连续跑过 loss / loss_refresh / duplicate / buffer_full_drop 四个场景后的全局汇总）：

```json
{
  "interfaces": [
    {"sender_ip": "127.0.0.1", "source_id": 334681, "if_index": 10,
     "confirmed_bytes": 1000, "record_count": 1, "packet_count": 1},
    {"sender_ip": "127.0.0.1", "source_id": 138093, "if_index": 10,
     "confirmed_bytes": 3000, "record_count": 3, "packet_count": 3},
    {"sender_ip": "127.0.0.1", "source_id": 434647, "if_index": 10,
     "confirmed_bytes": 4000, "record_count": 4, "packet_count": 4},
    {"sender_ip": "127.0.0.1", "source_id": 60624, "if_index": 10,
     "confirmed_bytes": 1000, "record_count": 1, "packet_count": 1}
  ],
  "total_confirmed_bytes_by_if_index": {"10": 9000}
}
```

### 4.3 四类包号清单

```bash
curl -s http://localhost:8000/api/lists | python3 -m json.tool
```

实测合并视图（每个条目带 `sender_ip/source_id/seq` 归属）：

```json
{
  "merged": {
    "pending_sequences":        [{"sender_ip": "127.0.0.1", "source_id": 60624, "seq": 3}],
    "sealed_sequences":         [{"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 3},
                                 {"sender_ip": "127.0.0.1", "source_id": 138093, "seq": 3}],
    "dropped_sequences":        [{"sender_ip": "127.0.0.1", "source_id": 60624, "seq": 7},
                                 {"sender_ip": "127.0.0.1", "source_id": 60624, "seq": 8}],
    "unmetered_sequences":      [{"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 4},
                                 {"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 5},
                                 {"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 6}],
    "duplicate_sequences":     [{"sender_ip": "127.0.0.1", "source_id": 434647, "seq": 2}],
    "late_sequences": []
  }
}
```

单路快照里还带有 `unmetered_reasons`、`sealed_ranges`、`seal_boundary`、`templates[].birth_seq`、`counters` 与最近事件，便于核对判定依据。

### 4.4 通过 API 实发乱序 / 重复 / 丢包样例

`POST /api/simulate/scenario` 请求体：

```json
{
  "scenario": "loss",
  "target_host": "127.0.0.1",
  "target_port": 9995,
  "source_id": null,
  "if_index": 10,
  "byte_size": 1000,
  "gap_timeout_seconds": 0.7,
  "max_buffer_packets": 64,
  "on_buffer_full": "seal_early",
  "settle": true,
  "settle_timeout_seconds": 8
}
```

- `source_id` 缺省随机，保证每次演示是隔离的新车道；想复现同一车道可固定。
- `evidence_keep_packets` 可在请求体里覆盖该场景车道的证据留存 N（新证据场景的 plan 已自带 4/8/50）。
- 接口会先用场景配置（或请求覆盖值）预建车道，再在工作线程里用标准 UDP socket 发送**合法 NetFlow v9 报文**（含 20 字节 v9 头、Template/Data Flowset、4 字节对齐），最后轮询车道状态直到结局并返回 `settled`、`settle_elapsed_seconds`、发送步清单、预期值与最终车道快照（快照内含 `evidence` 索引）。

场景目录（`GET /api/simulate/scenarios`）：

| scenario | 发送序列要点 | 实测结局（byte_size=1000, if=10） |
| --- | --- | --- |
| `ordered` | T1 + 数据 2–6 顺序 | 确认 5000；四个清单全空 |
| `duplicate` | T1、D2 发两次、D3–D5 | 确认 4000（D2 只计一次）；`duplicate=[2]` |
| `reorder` | 发送 1,3,4,5,6，0.8s 后补发 2（时限 3s） | 确认 5000；无封存/待补 |
| `loss` | T1、D2，**丢 3**，D4–D6 用旧模板；时限 0.7s | `sealed=[3]`；`unmetered=[4,5,6]`（`template_before_sealed_gap`）；确认 **1000** |
| `loss_refresh` | 丢 3；seq=4 缺口后重发同一模板；D5/D6 | `sealed=[3]`；无未计量；确认 **3000**（seq2/5/6）；模板 `birth_seq=4` |
| `missing_template` | 首包 D1 无模板，T2 后 D3 | `unmetered=[1]`（`no_template_for_id_256`）；确认 1000 |
| `buffer_full_drop` | 上限 3 + `drop_excess`：4/5/6 占缓存，7/8 超额 | `dropped=[7,8]`；`pending=[3]`；缓存 3；确认 1000 |
| `buffer_full_seal` | 上限 3 + `seal_early`：D7 触发提前封存 | `sealed=[3]`；`unmetered=[4,5,6,7]`；确认 1000 |
| `mixed` | D2 重复、丢 3、D4 旧模板、T5 刷新、D6/D7 | `duplicate=[2]`、`sealed=[3]`、`unmetered=[4]`；确认 **3000** |
| `template_revision` | T1=模板256 v1、D2 旧布局、**T3 同 ID 换版 v2**、D4 两条 v2 记录 | 确认 `{10:3000, 20:3000}`；证据 seq2 冻结 v1/birth=1，seq4 为 v2/birth=3（逐包复核主演示） |
| `partial_packet` | T1 同包带模板 256+258；**D2 一个 UDP 包含 3 个 Data FlowSet**（256 计量 / 258 缺字段 / 257 无模板） | 包判定 `partially_metered`；仅确认 **1000**；三 FlowSet 原因分别为 `None`/`template_missing_input_if_or_in_bytes`/`no_template_for_id_257`（同包部分入账主演示） |
| `evidence_retention` | T1 + D2–D6，车道 `evidence_keep_packets=4` | 证据仅留 `[3,4,5,6]`；查 seq2 返回 404 `evidence_not_retained`；确认 5000 |
| `evidence_live` | T1 + D2–D41（40 包，50ms 间隔），N=8 | 发送中并发查询 259 次命中全部完整自洽；确认 40000；终态窗口 `[34..41]` |

一次 `loss` 调用的真实返回摘要（本机实测，`settle_elapsed_seconds=0.706`）：

```json
{
  "scenario": "loss",
  "lane_key": {"sender_ip": "127.0.0.1", "source_id": 334681},
  "settled": true,
  "sent": {"datagrams_sent": 5},
  "expectations": {"confirmed_bytes": 1000, "sealed_sequences": [3],
                   "unmetered_sequences": [4, 5, 6], "dropped_sequences": []},
  "lane": {
    "sealed_sequences": [3],
    "unmetered_sequences": [4, 5, 6],
    "unmetered_reasons": {"4": "template_before_sealed_gap",
                          "5": "template_before_sealed_gap",
                          "6": "template_before_sealed_gap"},
    "interfaces": [{"if_index": 10, "confirmed_bytes": 1000, "record_count": 1}]
  }
}
```

CLI 用法（可从任意主机向采集器发真实报文）：

```bash
python scripts/send_samples.py --list
python scripts/send_samples.py --scenario loss_refresh \
  --target-host 127.0.0.1 --target-port 9995 \
  --api-base http://127.0.0.1:8000
```

### 4.5 逐包复核证据 API（本次新增）

接口账跳变时，网管可以用三元组从原始报文逐笔复盘“这笔流量到底怎么算出来的”：

```bash
# 按 发送方 IP + Source ID + NetFlow v9 包头 Sequence（包号）查询
curl -s http://localhost:8000/api/evidence/127.0.0.1/900201/2 | python3 -m json.tool

# 该路仍保留哪些包的证据（含每包判定与计入字节摘要）
curl -s http://localhost:8000/api/evidence/127.0.0.1/900201 | python3 -m json.tool
```

**留证时机与留存**

- 证据只在数据包**进入按序解码**（`Lane._process_in_order`，即首包、正常序包、乱序缓存/封存后按序释放的包）时生成；重复包、封存后迟到包、缓存满主动丢弃包、仍在乱序暂存尚未释放的包**不留证**。
- 每路按解码顺序保留最近 `N` 个已解码数据包的完整证据，`N` 由 `evidence_keep_packets` 配置（环境变量 `EVIDENCE_KEEP_PACKETS` 默认 100，`PUT /api/lanes/config` 可按路覆盖，范围 1–100000；调小立即裁剪）。
- 查询命中返回 `200 {"found": true, "query": ..., "evidence": {...}}`；包不在留存窗口返回 **404** `{"found": false, "reason": "evidence_not_retained", "retention": {"evidence_keep_packets": N, "retained_sequences": [...]}, "hint": "..."}`；车道不存在返回 404 `reason="lane_not_found"`。
- 证据在解码当时即为**冻结的纯 JSON 快照**（模板字段逐字段拷贝、原始字节转 hex），之后同一 Template ID 补到/换版只会覆盖车道当前模板注册表，不会改写旧证据。查询与收包同在 asyncio 事件循环，查询期间 UDP 照常收包入账；命中的证据是独立完整文档，淘汰只影响后续查询。

**证据文档结构**（以 `template_revision` 场景旧包 seq=2 的真实返回节选；该包 36 字节）：

```json
{
  "found": true,
  "query": {"sender_ip": "127.0.0.1", "source_id": 900201, "seq": 2},
  "evidence": {
    "schema": "netflow-evidence/v1",
    "sender_ip": "127.0.0.1",
    "source_id": 900201,
    "seq": 2,
    "decode_order": 2,
    "packet": {
      "version": 9, "v9_count": 1, "uptime_ms": 2802445533,
      "unix_seconds": 1796670491, "seq": 2, "source_id": 900201,
      "udp_payload_length": 36
    },
    "raw_hex": "00090001a709ecdd6b17041b00000002000dbc69010000100000000a00000000000003e8",
    "disposition": "metered",
    "metered_flowset_count": 1,
    "unmetered_flowset_count": 0,
    "counted_bytes_total": 1000,
    "input_interfaces": [10],
    "flowsets": [
      {
        "kind": "data",
        "index_in_packet": 0,
        "template_id": 256,
        "offset": 20,
        "length": 16,
        "header_length": 4,
        "body_offset": 24,
        "raw_hex": "010000100000000a00000000000003e8",
        "body_raw_hex": "0000000a00000000000003e8",
        "status": "metered",
        "reason_code": null,
        "reason_message": null,
        "reason_detail": null,
        "seal_boundary": null,
        "template": {
          "template_id": 256,
          "birth_seq": 1,
          "fields": [
            {"type": 10, "name": "INPUT_SNMP", "length": 4},
            {"type": 0, "name": "IN_BYTES", "length": 8}
          ]
        },
        "records": [
          {
            "index": 0,
            "offset": 24,
            "length": 12,
            "raw_hex": "0000000a00000000000003e8",
            "fields": [
              {"type": 10, "name": "INPUT_SNMP", "length": 4, "value": 10},
              {"type": 0, "name": "IN_BYTES", "length": 8, "value": 1000}
            ],
            "input_interface": 10,
            "in_bytes": 1000,
            "counted_bytes": 1000
          }
        ],
        "record_count": 1,
        "counted_bytes": 1000
      }
    ]
  }
}
```

字段要点：

- `offset` / `record.offset` 都是**相对 UDP 载荷（即整个 NetFlow v9 数据报）起始的 0 基字节偏移**；Data FlowSet 头固定 4 字节，记录偏移 = `flowset.offset + 4 + record.index * 模板记录长度`。`raw_hex` 是该段在 UDP 载荷中的逐字节原文；顶层 `raw_hex` 是整包原文，可直接按 NetFlow v9 结构离线复核。
- 已计量 FlowSet 的 `template` 是**当时所用模板版本的冻结副本**：`fields` 为字段定义（type/name/length），`birth_seq` 是该模板版本所在的包号（同一 Template ID 换版后，旧证据仍指向旧 `birth_seq` 与旧布局）。
- 每条记录给出 `raw_hex`、按模板解出的 `fields[].value`、`input_interface`（入接口）与 `counted_bytes`（实际计入该接口账的 IN_BYTES）；FlowSet 与包级分别汇总 `counted_bytes`。
- 包级 `disposition`：`metered`（全部 Data FlowSet 入账）、`unmetered`（全部未入账）、`partially_metered`（同包既有入账又有未入账 FlowSet）、`no_data_flowset`（模板/Options 包）。
- 未计量 FlowSet 的 `reason_code` 与车道清单原因一致且**逐 FlowSet 独立**：`no_template_for_id_<id>`（模板从未到）、`template_before_sealed_gap`（封存后引用缺口前模板，附 `birth_seq`/`seal_boundary`）、`template_missing_input_if_or_in_bytes`（模板缺 type 10/0，附 `field_types`）、`decode_error`（附解析错误）、`empty_data_flowset`、`no_accountable_record`。未计量 FlowSet 同样保留 `offset/length/raw_hex` 与（若模板存在）冻结模板，便于从原始报文定位。

**两种规定情况的实测演示**（`python scripts/evidence_demo.py`，本机 Linux + Python 3.11 + FastAPI 0.165.2，服务以容器同款入口 `python -m app.main` 运行在 8000/9995；脚本 37/37 断言通过）：

1. **模板换版后查旧包**（场景 `template_revision`，车道 `127.0.0.1:900201`）：seq=1 下发模板 256 v1 `[INPUT_SNMP(10)×4B, IN_BYTES(0)×8B]`；seq=2 旧布局记录 `0000000a 00000000000003e8`（偏移 24，入接口 10，计入 1000）；seq=3 同一 Template ID 256 换版为 v2 `[10×4B, 0×4B, IN_PKTS(1)×4B]`；seq=4 两条 v2 记录（偏移 24/36，原始字节 `0000000a000007d000000032`、`0000001400000bb800000046`，计入 2000/3000）。换版后查询：`GET .../900201/2` 仍返回 v1 字段与 `birth_seq=1` 的冻结证据；`.../900201/4` 返回 v2 与 `birth_seq=3`；车道当前模板已是 v2（birth=3），但再次查 seq=2 证据字节不变；接口账 `{10: 3000, 20: 3000}`。
2. **同包部分入账**（场景 `partial_packet`，车道 `127.0.0.1:900202`）：seq=2 是一个 60 字节 UDP 包，内含三个 Data FlowSet（偏移 20/36/44）：256（模板生于 seq=1）记录在偏移 24 的 `0000000a00000000000003e8` 正常计入 if10=1000；258（seq=1 同一 Template FlowSet 内附带的仅 PROTOCOL 模板）原因 `template_missing_input_if_or_in_bytes`；257 从未下发，原因 `no_template_for_id_257`。包判定 `partially_metered`，车道确认字节仅 1000，证据按 FlowSet 分别出因。
3. 留存与并发附加验证：`evidence_retention`（N=4）后索引为 `[3,4,5,6]`，查 seq=2 返回 404 `evidence_not_retained`；`evidence_live` 在 40 包（约 2 秒真实 UDP 流）发送期间并发轮询，共 259 次证据命中（243 次发生在发送进行中），全部通过偏移/原始字节切片/计数字节完整性校验，无一条违规；发送结束时 if10 确认 40000，证据窗口为 `[34..41]`。

## 5. 环境变量

| 变量 | 默认 | 作用 |
| --- | --- | --- |
| `HTTP_HOST` / `HTTP_PORT` | `0.0.0.0` / `8000` | FastAPI 监听 |
| `UDP_HOST` / `UDP_PORT` | `0.0.0.0` / `9995` | NetFlow v9 UDP 监听 |
| `GAP_TIMEOUT_SECONDS` | `2.0` | 新建车道的默认补包时限 |
| `MAX_BUFFER_PACKETS` | `64` | 新建车道的默认暂存上限 |
| `BUFFER_FULL_POLICY` | `seal_early` | 默认缓存满策略（`seal_early`/`drop_excess`） |
| `SWEEP_INTERVAL_MS` | `50` | 超时扫描周期 |
| `LIST_CAP` | `5000` | 各类清单单路最多保留的序号条数（超出置 `*_truncated`） |
| `EVIDENCE_KEEP_PACKETS` | `100` | 每路逐包复核证据按解码顺序保留的最近数据包数 N（车道级可用 `PUT /api/lanes/config` 的 `evidence_keep_packets` 覆盖） |

车道级参数优先于环境变量，通过 `PUT /api/lanes/config` 设置（含 `evidence_keep_packets`）。

## 6. 自测与实测结果

本仓库自带三层自动化自测/演示，均在本机（Linux 7.0 内核，Python 3.11.2，FastAPI 0.165.2 / uvicorn 0.55.0 / Pydantic 2.14.4）真实运行通过：

```bash
# 1) 编解码 + 状态机 + 逐包证据单元测试（假时钟，确定性覆盖超时/封存/策略/留存）
python -m unittest discover -s tests -v
# 结果：Ran 21 tests ... OK（5 codec + 10 lanes + 6 evidence）

# 2) 端到端：脚本自动拉起 python -m app.main（HTTP 18080 / UDP 19995），
#    通过 HTTP 触发全部 13 个真实 UDP 场景并逐项断言，再验证证据 API、
#    查询/配置/重置/CLI
python scripts/e2e_check.py
# 结果：73/73 checks passed / ALL E2E CHECKS PASSED

# 3) 逐包复核两种规定情况的专用演示（需先启动服务，默认连 127.0.0.1:8000）
python scripts/evidence_demo.py
# 结果：证据演示自检：37/37 项通过 / EVIDENCE DEMO PASSED
#   - 情况一 template_revision：旧包 seq=2 冻结 v1/birth_seq=1，换版后复查不变
#   - 情况二 partial_packet：同包 3 个 FlowSet，1 计量 2 未计量且原因各异
#   - 留存 N=4 查 seq=2 -> 404 evidence_not_retained；并发段 259 次证据命中
#     全部完整性自洽，期间 40 包照常入账 40000 字节
```

e2e 覆盖的关键流程包括：顺序累计与重复去重（字节不双计）、乱序在时限内齐套按序释放、超时封存 + 缺口前模板失效 + 迟到包不补算、缺口后模板刷新恢复计量、模板先于/晚于数据、缓存满两种策略、按 IP+Source ID 分路、`/api/interfaces`、`/api/lists`、`/api/state`、车道配置校验与删除、CLI 子进程发真实 UDP 并被服务确认；**本次新增**：模板换版后旧证据冻结 v1、新包证据 v2、同包三 FlowSet 部分入账与逐 FlowSet 原因/偏移/原始字节、N=4 留存窗口与 404 提示、`evidence_keep_packets` 配置校验（0 被拒）、模板补到后旧包保持当时未计量结论、`evidence_live` 终态窗口与计数。

另外手工在默认端口（8000/9995）启动服务，用 `scripts/evidence_demo.py` 连续两次运行（第二次走 DELETE 清理 + 固定 Source ID 重放）均 37/37（含并发段）与 31/31（`--skip-live`）通过；服务日志无 Traceback。早期基线场景（`loss`、`loss_refresh`、`duplicate`、`buffer_full_drop`、`mixed`）的数字与 4.4 节表格保持一致，原有 15 个单测与 48 项旧 e2e 断言全部继续通过（e2e 总数扩为 73）。

### 本次交付环境的限制（如实说明）

- 构建/试跑沙箱内**仍没有 Docker CLI / daemon，也没有 podman/nerdctl 等运行时与 `/var/run/docker.sock`**（本次会话已再次确认），因此 `docker compose up -d --build` 与 `docker compose --profile evidence run --rm evidence-demo` 未在本机实际执行；`docker-compose.yml` 已通过 PyYAML 解析与服务/命令结构核对，Dockerfile 仍为 python:3.12-slim + 非 root + healthcheck，且 `COPY scripts /app/scripts` 会带上新增的 `evidence_demo.py`。应用本体与演示脚本已用与容器完全相同的入口 `python -m app.main` 在本机实测（HTTP 8000 / UDP 9995），证据演示 37/37 通过；在有 Docker 的主机上按第 3 节命令即可复现容器化演示。
- 未做真实交换机联调（环境无设备）；编解码按 RFC 3954 实现并对字段宽度/ flowset 长度做了防御式解析，样例报文是标准 v9 结构，证据中的 `raw_hex` 可直接用 Wireshark 按 NetFlow v9 dissector 复核。

## 7. 设计边界与未完成项

- 按需求**不处理设备重启**（不识别 uptime 重置）和 **32 位序号回绕**；序号按单调递增处理，基线为每路首个收到的序号。
- 只针对“入接口 + 入站字节”的核对场景做计量；模板若不含 type 10/0，其数据包进入未计量清单并给出原因，不会猜测字段偏移。
- 单进程 asyncio（UDP 回调与 FastAPI 同事件循环），状态在内存；重启后清单与字节归零。若需持久化/多副本或长期留存，可在此状态机之外加存储与水平分片（按 `(sender_ip, source_id)` 粘滞）。
- API 无鉴权/限流，面向内网网管核对场景；暴露到不可信网络前应加反代认证与网络策略。
- 未实现 NetFlow v5/IPFIX、Options Template 解析（目前跳过）、模板撤销与模板字段的变长编码（长度 0/65535）。
- 清单序号在极端超大缺口时以 `sealed_ranges`/压缩区间表示，普通及样例规模均逐号列出。
- 逐包证据与账本一样**仅存内存、按路环形裁剪**：每路只保留最近 N 个进入按序解码的数据包（默认 N=100），服务重启或 `DELETE /api/lanes`、`/api/reset` 后证据消失；不做长期归档/导出。证据偏移按本解析器的 flowset 切分与定长记录计算；对带 4 字节对齐填充且记录长度使填充歧义的极端窄字段模板（如全 1 字节字段），记录切分沿用既有 `decode_data_body` 语义，本项目演示与计量模板均为 4/8 字节标准宽度且无填充歧义。
- 证据查询按 v9 头 Sequence（包号）在车道内定位；序号回绕/设备重启不在支持范围（与账本一致）。

## 8. 本次需求对照与试跑结论

| 需求（逐包复核） | 实现位置 | 核对/试跑证据 |
| --- | --- | --- |
| 按发送方 IP、Source ID、包号查询 | `GET /api/evidence/{sender_ip}/{source_id}/{seq}`（`app/api.py`）；车道键 `(sender_ip, source_id)`，包号 = v9 头 Sequence | e2e 9b–9f 共 25 项断言；`evidence_demo.py` 37/37 |
| 只在数据包进入按序解码时留证 | 证据仅在 `Lane._process_in_order` 生成（`app/lanes.py`）；重复/迟到/丢弃/暂存未释放无证据 | `tests/test_evidence.py::test_duplicate_dropped_buffered_and_late_packets_have_no_evidence`；e2e 留存/淘汰断言 |
| 已计量 Data FlowSet 给模板字段定义 + 模板所在包号 | 证据 `flowsets[].template` 为解码当时冻结副本（`fields` type/name/length + `birth_seq`） | 换版演示：seq2 冻结 v1/birth=1，seq4 v2/birth=3，换版后复查 seq2 不变 |
| 逐条列记录 UDP 载荷起始偏移、原始字节、入接口、计入字节数 | `records[].offset/raw_hex/input_interface/counted_bytes`（偏移含 flowset 头 4 字节基址），另有整包 `raw_hex` | 实测 seq2 记录 offset=24、`raw=0000000a00000000000003e8`、if=10、counted=1000；脚本校验字节切片自洽 |
| 未计量 Data FlowSet 分别说明原因；同包可部分入账 | 每个 FlowSet 独立 `status/reason_code/reason_message/reason_detail`；包级 `partially_metered` | `partial_packet`：一包三 FlowSet（偏移 20/36/44），原因 `None`/缺字段/`no_template_for_id_257`，仅计 1000 |
| 模板补到/换版后旧包按当时结果出证 | 证据在解码时深拷贝模板字段，不引用可变注册表；模板补到场景 seq1 保持 `no_template_for_id_256`，seq3 用 birth=2 | e2e 9f（missing_template 880105）；换版场景 9b |
| 每路按解码顺序只留最近 N 包，N 可配置，查不到提示未留证 | `LaneConfig.evidence_keep_packets`（env `EVIDENCE_KEEP_PACKETS`，PUT 按路覆盖，裁剪即时生效）；404 `evidence_not_retained`/`lane_not_found` | 单测留存/收缩；e2e N=4 → `[3,4,5,6]`、seq2 404、N=0 被拒；本机 PUT N=2 即时裁到 `[3,4]` |
| 查询期间照常收包入账，命中证据完整返回 | 冻结 JSON 快照 + 同循环同步状态；demo `evidence_live` 并发轮询 | 40 包发送中 243 次命中、共 259 次命中零完整性违规，结束确认 40000 字节、窗口 `[34..41]` |
| Docker Compose 启动 + API 实发本地 UDP 演示两种情况 | `docker-compose.yml` 新增 `EVIDENCE_KEEP_PACKETS` 与 `evidence-demo` profile 服务；4 个新场景由 API 触发采集器真实 UDP 发送 | compose YAML 校验通过；沙箱无 Docker 运行时未实际 `compose up`（见 6 节限制），容器同款入口本机实跑演示全绿 |

**试跑命令与结果（本次会话实测）**：`python -m unittest discover -s tests` → 21 tests OK；`python scripts/e2e_check.py` → 73/73 ALL E2E CHECKS PASSED；启动 `python -m app.main`（8000/9995）后 `python scripts/evidence_demo.py` → 37/37 EVIDENCE DEMO PASSED（第二次 `--skip-live` → 31/31）。两种规定情况的关键数字见 4.5 节。

**未完成/受限项**：本沙箱无法运行 Docker daemon，Compose 端到端（含 `evidence-demo` 容器）仅完成静态校验与等价本机实测，未在真实 Docker 主机执行；无真实交换机；证据为内存环形留存、无持久化与鉴权（与现有服务边界一致）。
