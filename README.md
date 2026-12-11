# EdgeHash — 一致性哈希分片的边缘配置包平台

面向「边缘配置包按一致性哈希分片存于多节点，在线扩缩容时并发条件更新不能双赢丢改、旧节点回读不能复活已删包」这一问题的完整可运行系统：

- **网关**：唯一客户端入口；持有一致性哈希环与分片归属，负责路由、扩缩容编排、写闸门、对账与网页托管。
- **三台独立卷存储节点**（`node-1` / `node-2` / `node-3`）：每个节点一个独立数据卷，提供按分片的条件写/删、请求号幂等日志、SHA-256 验包、栅栏与分片导出/导入。
- **并发压测端**（`loadgen`）：独立容器，持续并发执行建、条件改、条件删、删后重建、同号重提、读验，并暴露状态/审计/锚点重放 API。
- **分片环扩缩切流网页**：环图、节点包数/字节/耗时、包读写删、压测状态与回执、副本归属对账、集群事件流。
- **设备树 FDT（v17 / `0xd00dfeed`）**：`.dtb` / `.dtbo` 包检疫写入、以存活基底叠 `.dtbo` 建包或升版、跨分片互引叠加、完整校验（原因 + 偏移）与常驻请求记录。
- 纯 Python 标准库实现，镜像基于 `python:3.11-slim`，**无需 pip 安装任何依赖**；整套服务可用 Docker Compose 启动。

## 一分钟跑起来（Docker Compose）

```bash
# 默认启动：gateway + node-1 + node-2（初启两台节点）+ 持续压测 loadgen
docker compose up -d
# 打开网页
open http://localhost:8080/
```

默认拓扑只有两台环成员 `node-1,node-2`，压测端已开始持续并发流量。网页上按向导依次：

1. （可选）先不启动 node-3，点 **「扩容并入 node-3」** → 网关健康检查失败，返回 `TARGET_UNREACHABLE`，**不迁移任何分片、环不变（无损回退）**，页面展示回退说明。
2. 启动第三台独立节点容器：
   ```bash
   docker compose --profile third up -d node3
   ```
3. 网页点 **「扩容并入 node-3」**（或 `docker compose exec gateway python -m edgehash.ctl scale-out node-3`）：只迁移归属发生变化的分片（128 分片中约 49 个），迁移在压测进行中完成。
4. 网页点 **「摘流下线 node-1」**（或 `... ctl drain node-1`）：迁出 node-1 拥有的全部分片（约 41 个，落到 node-2/node-3），并清空源节点副本。
5. 停掉已下线节点容器：
   ```bash
   docker compose stop node1
   ```
6. 网页点 **「运行最终对账验证」**，或运行一次性验证容器：
   ```bash
   docker compose --profile verify run --rm verifier
   ```

一条命令自动完成上述 2–6（含回退演练、等待压测、停 node1、出验证报告）：

```bash
bash scripts/demo.sh            # 可调 SETTLE_BEFORE_SCALE / SETTLE_BETWEEN / SETTLE_AFTER_DRAIN
```

> 网关还挂载了 `/var/run/docker.sock`（仅用于 best-effort 启动「已创建但停止」的 `edge-node3` 容器；不可用时自动降级为纯健康检查+回退）。如不希望挂载，删除 `docker-compose.yml` 中 gateway 的 socket 卷即可，不影响主流程（用 `scripts/demo.sh` 或手动 `compose --profile third up -d node3` 启动第三节点）。

## 不使用 Docker 的本地全流程验证

本机有 Python 3.11 即可（本仓库开发与验证环境即如此）：

```bash
python3 -m unittest discover -s tests -v     # 环/存储 + FDT 解析/叠加/API 单测
python3 tools/api_smoke.py                   # 需先有运行中的栈，默认 :8080
bash scripts/local-e2e.sh                    # 自动 spawn 全部进程并跑完整个场景
```

`tools/local_e2e.py` 会在 `.runtime/e2e-<时间戳>/` 下为每个进程建立独立卷与日志，依次执行：API 语义冒烟 → 压测预热 → node-3 不可达回退 → 启动 node-3 扩容 → 压测继续 → drain node-1 → **SIGTERM 停止 node-1 进程** → 运行 `edgehash.verify` → 校验网页资源。结束时打印 `LOCAL E2E: PASS`。

## 数据与协议语义（与任务逐条对应）

### 分片环

- 包 ID → 固定分片：`shard = SHA256("edgehash|key-shard|" + pid) mod 128`。
- 分片 → 节点：经典一致性哈希环，每节点 160 个虚拟节点，分片 token 取顺时针后继节点。
- 成员列表是归属的纯函数；扩缩容时计算 `placement_delta(old, new)`，**只迁移归属变化的分片**。
- 实测分布（120 个 `cfg-000xx` + 6 个 life + 12 个 anchor）：
  - `{n1,n2}`：n1≈61 包 / n2≈65 包；
  - `{n1,n2,n3}`：n1≈39 / n2≈44 / n3≈43；
  - `{n2,n3}`：n2≈70 / n3≈56。
  因此每次重平衡结束，每个活动节点都持有非空存活包子集。

### 写删请求规则（节点侧原子执行）

所有写/删请求带请求号与预期版号：

| 头 | 含义 |
|---|---|
| `X-Request-Id` | 幂等请求号（必填） |
| `X-Expected-Version` | 预期版号；`0` = 仅新建或删后重建；`>0` = 必须等于当前存活版号 |
| `X-Sha256` | 二进制包的 SHA-256（PUT 必填；服务端对收到的字节重新计算并比对） |

- 摘要不符 / 非 64 位 hex → `422 BAD_SHA256`，**不写任何状态或请求日志**。
- 同 `X-Request-Id` + 同规范参数指纹 → 返回**原始回执**（`idempotent_replay:true`，版号/SHA/动作/原归属节点/分片均不变）。
- 同请求号但参数不同 → `409 REQUEST_ID_CONFLICT`，保原态。
- 版号不符 → `409 VERSION_MISMATCH`，错误体带 `current_version/current_status`；同版并发竞争在分片锁内 check-and-write，**恰好一个赢家**（32 线程同版竞争测试：1 个 v2，31 个 409）。
- 写入验包通过才推进版号：新建 v1；条件更新 `expected=v` → `v+1`。
- 删除只移除二进制载荷并保留**墓碑**（`status=deleted` + 末版号）；删后用 `expected=0` 重建得到 `末版号+1`（如 v2 删除 → 重建为 v3），版号永不退。
- 已删包的 blob 读取返回 `410 PACKAGE_DELETED`，不会复活。

### 在线迁移协议（零合法请求失败）

网关对每个待迁移分片串行执行：

1. 网关把该分片置 `migrating` 闸门；**写请求在网关侧等待闸门恢复**（读请求仍路由源节点）。
2. `POST /internal/shards/<s>/fence`：源节点获取分片锁（排空在途写）后置栅栏，之后新写一律 `503 SHARD_FENCED`。
3. `GET .../export`：栅栏下的一致快照，含 `packages.json`、`reqlog.json` 与全部存活 blob（base64）及 manifest。
4. `POST 目标 .../import`：目标写暂存目录、逐 blob 校验 SHA-256/大小/manifest，再原子换入。
5. 网关比对双方 manifest（记录数/存活/墓碑/请求数/字节数）。
6. **切换**：持久化新 placement 并释放闸门 → 排队写与后续读写全部路由目标节点，以客户端原预期版号做 CAS。
7. `POST 源 .../commit`：删除源分片目录（含请求日志），保证**唯一归属副本**。
8. 任一切换前失败：目标 `discard`、源 `unfence`、闸门恢复源归属（单分片无损回退）；扩容前目标不可达则在任何迁移前直接中止，整体无损回退。

请求号日志随分片一起迁移，所以 node-1 容器停掉后，它当年服务过的旧请求号在新归属节点上仍能重放出原始回执（压测预热时专门挑选了初始环归属 node-1 的 8 个 anchor 与 6 条 life 建/删/重建链，验证器会重放全部 30 个锚点请求）。

### HTTP API（均经网关，网页使用同一套）

```
GET    /                          控制台页面
GET    /app.js /styles.css        静态资源
GET    /api/health                网关健康/成员/节点摘要
GET    /api/ring                 环几何、节点指标(包数/字节/RTT)、placement、事件
GET    /api/events?limit=80     集群事件流
GET    /api/packages?prefix=&status=all|live|deleted&limit=   聚合各活动节点包元数据
GET    /api/packages/<pid>       包元数据 + owner_node + shard
GET    /api/packages/<pid>/blob  原始二进制（响应头 X-Pkg-Version/X-Sha256/X-Owner-Node/X-Shard）
PUT    /api/packages/<pid>        原始二进制 body + 三个 X-* 头 → 回执 JSON
DELETE /api/packages/<pid>       X-Request-Id + X-Expected-Version
POST   /api/cluster/scale-out    {"node_id":"node-3"}   扩容并入（含迁移报告）
POST   /api/cluster/drain        {"node_id":"node-1"}   摘流迁出
POST   /api/cluster/probe        {"node_id":"node-x"}   立即健康探测
GET    /api/reconcile            环归属↔节点实际副本↔压测审计三方对账
GET    /api/loadgen/status|summary|audit|receipts
POST   /api/loadgen/verify       压测自检（锚点重放/全量 SHA/版号连续/违规）
POST   /api/loadgen/verify-anchors
```

`python -m edgehash.ctl <wait-health|ring|reconcile|scale-out node-3|drain node-1>` 是上述 API 的命令行客户端（demo 脚本在 gateway 容器内调用，宿主机无需 curl）。

### 对账（对账单副本归属同压测回执一致）

`GET /api/reconcile` 对每个包交叉比对：

1. 环 placement 期望归属；
2. 各活动节点 `/internal/packages` 上报的实际副本（要求恰好 1 份且等于环主）；
3. loadgen `/audit` 中压测端经网关读到的 `owner/version/sha256`。

`edgehash.verify` 还会：调用 loadgen `/verify`（30 个旧请求号重放、138 个包全量 blob SHA 审计、每包提交版号集合为连续 `1..K` 且无重复=无双赢/无退版）、独立经网关全量读验每个存活包、检查每个活动节点存活包非空，并核验全部 FDT 包（合法包可解析、树/保留内存/符号齐全，非法包带原因+偏移；构建请求号可重放且异参 409）。

### 设备树 FDT v17（`0xd00dfeed`）

`.dtb` / `.dtbo` 包走与其它二进制包相同的条件写/幂等/迁移通道，但在**写入前做整包检疫**，并提供叠层建包：

- **检疫写入**：`PUT /api/packages/<id>.dtb|.dtbo` 先完整校验（不落任何状态）；通过后才按 `X-Request-Id` + `X-Expected-Version` + `X-Sha256` 走普通 CAS 写入。响应头 `X-Fdt-Quarantined: 1`。
- **解析严格性**：坏魔数、声明总长不符/截断、结构/字符串/保留内存块未对齐或重叠越界、未知标记、未闭合节点、缺 `FDT_END`、填充坏、重名节点/属性、非法或重复 phandle、坏字符串表，均返回原因码与**字节偏移**（`offset`）。声明大小不受信任：4 字节请求声明 4 GiB 结构块在常数时间内拒收，内存不随声明增长。
- **叠层建包**：`POST /api/fdt/build` 选一个**存活且已删除为否**的 `.dtb` 基底并锁定其版号，按顺序叠加一个或多个存活 `.dtbo`：
  - 基底与覆盖均为可解析包；覆盖可来自**任一存活 `.dtb` 包或跨分片包**（网关按包 ID 路由到归属节点读取，构建在网关完成）。相邻包互相引用叠加时按基底符号解析外部修复，产物可继续作为下一包的基底。
  - 叠加时把覆盖内部 phandle 上移到基底已用范围之上，并按基底 `__symbols__` / 覆盖 `__fixups__` 解析外部引用；缺失符号、缺失目标、修复越界、phandle 溢出或结果超 4 MiB 一律拒收（原因 + 偏移）。
  - 合入非零保留内存、目标子树与覆盖新增符号，并**剥除** `__fixups__` / `__local_fixups__` / `__overlay__` 元数据，产物是**可继续叠加**的合法 `.dtb`；同名等长属性就地覆写时总长不增长。
  - 指定 `output_package_id` 建新包（`expected=0`），或留空/与基底同名即**就地升版**（`expected=base_version` → `v+1`）。
  - 异参复用请求号、版号不符、基底已删（`BASE_DELETED`）或非 `.dtb`（`BASE_NOT_DTB`）均返回 `409`，保原态。
- **请求记录常驻**：通过或拒收的 FDT 请求（含原因与偏移）写入网关 `fdt-requests.json`，`GET /api/fdt/requests` 可查，网关重启后仍在。
- **网页与接口**：控制台「设备树 FDT」面板可上传文件检疫写入、选基底/覆盖叠层建包、查看包列表与**保留内存 / 节点树 / 符号**、查看请求记录；点击「载入示例包」写入合规与畸形示例。

```
GET    /api/fdt/packages              列出 FDT 包（含头校验）
GET    /api/fdt/packages/<pid>        头、摘要、保留内存、符号、节点树；坏包返回拒收原因+偏移
GET    /api/fdt/validate/<pid>?version=  仅校验
GET    /api/fdt/requests?limit=       常驻请求记录
POST   /api/fdt/build                 {"request_id","base_package_id","base_version","overlays":[...],"output_package_id"?,"output_expected_version"?}
POST   /api/fdt/seed                  写入示例包（含畸形样包）
```

示例包生成：`make fdt-samples`（或 `python -m edgehash.fdt.samples samples/fdt`）在 `samples/fdt/` 写出合规 `base.dtb` / `sensor.dtbo` 与 `bad_magic.dtb`、`truncated.dtb`、`overlap.dtb`、`dup_phandle.dtb`、`dup_property.dtb`、`huge_declared.dtb`、`bad_fixup.dtbo`、`phandle_overflow.dtbo` 等畸形样包。CLI 等价命令：`python -m edgehash.ctl fdt-seed | fdt-list | fdt-build ... | fdt-validate ...`。

## 容器与端口

| 服务 | 容器名 | 角色 | 端口/卷 |
|---|---|---|---|
| gateway | `edge-gateway` | 路由/编排/网页 | 宿主 `${GATEWAY_PORT:-8080}`→8080；卷 `gateway-state:/state`；可选 docker.sock |
| node1 | `edge-node1` | 初始节点 1 | 内网 8101；卷 `node1-data:/data` |
| node2 | `edge-node2` | 初始节点 2 | 内网 8102；卷 `node2-data:/data` |
| node3 | `edge-node3` | 第三节点（profile `third`，按需启动） | 内网 8103；卷 `node3-data:/data` |
| loadgen | `edge-loadgen` | 持续并发压测 + 状态 API | 内网 9090；卷 `loadgen-data:/data`；`WORKERS/POOL_SIZE/LOAD_DURATION_SECONDS` 可调 |
| verifier | `edge-verifier` | 一次性验证（profile `verify`） | 退出码即结论 |

所有服务在 `edge-net` 桥接网络内；只有网关端口发布到宿主。各节点容器可独立 `start/stop`，数据在各自命名卷中持久。

常用命令：

```bash
docker compose ps
docker compose logs -f gateway
docker compose exec gateway python -m edgehash.ctl ring
docker compose --profile third up -d node3
docker compose stop node1
docker compose --profile verify run --rm verifier
docker compose down          # 保留卷
docker compose down -v       # 清空全部数据重置
```

## 仓库结构

```
edgehash/
  ring.py            # 一致性哈希环 + 固定 128 分片 + delta/几何
  httputil.py        # stdlib HTTP 客户端/响应/Unix socket(Docker API)
  store.py           # 节点存储：CAS、幂等日志、墓碑、栅栏、导出/导入
  node_server.py     # 存储节点容器入口（HTTP）
  gateway.py         # 网关：路由、迁移编排、对账、网页托管、loadgen 代理
  fdt_service.py     # FDT 检疫写入 / 叠层建包 / 常驻请求记录（网关侧）
  fdt/
    model.py         # FDT v17 严格解析 + 规范化序列化（原因+偏移，限额不按声明分配）
    overlay.py       # .dtbo 叠加：phandle 上移、外部/本地修复、保留内存、符号、剥元数据
    samples.py       # 合规与畸形样包生成（确定性）
    errors.py        # 带偏移的 FdtError
  loadgen.py         # 并发压测端 + 状态/审计/锚点 API
  verify.py          # 端到端验证器（verifier 容器命令，含 FDT 检查）
  ctl.py             # 网关 CLI（ring/reconcile/scale/drain/fdt-*）
  web/               # index.html + app.js + styles.css（原生 JS，含纯 JS SHA-256 回退）
tools/
  api_smoke.py       # 公开 API 语义套件（可对任意已部署栈运行）
  local_e2e.py       # 无 Docker 全流程进程级场景驱动（含 FDT 检疫/跨分片叠加）
tests/
  test_store.py      # 环/存储单测（含 32 线程同版竞争、迁移往返、读写删并发一致性）
  test_fdt.py        # FDT 解析/叠加单测（合规往返、各类畸形原因+偏移、等长覆写不涨、可续叠）
  test_fdt_api.py    # 真实网关+节点上的 FDT HTTP 套件（检疫/建包/409/重启持久化）
samples/fdt/         # make fdt-samples 生成的样包
scripts/demo.sh      # Docker Compose 全场景演示 + 自动验证
scripts/local-e2e.sh # 本地原生 E2E 入口
Dockerfile           # 共享镜像（多角色 command 覆盖）
docker-compose.yml  # 整套服务
Makefile / README.md
```

## 设计要点与已验证不变量

- 合法请求（参数满足当前状态）在扩缩容全程不产生基础设施失败：网关写闸门把迁移窗口内的写排队到切换之后；网络 in-doubt 重发使用同一请求号，由幂等日志返回原回执。
- 同版竞争不双赢：分片锁内「请求号检查 → 版号 CAS → 落盘」原子完成。
- 版号不退：版本只在成功 PUT 时 +1；删除保留末版墓碑；重建 = 末版 + 1。
- 已删包不复活：墓碑随分片迁移；`expected=0` 遇存活包拒绝；删除态不提供 blob；环路由只认当前 placement。
- 每次重平衡成功后：placement 等于新成员环；每个活动节点有非空存活子集；每个包在唯一归属节点恰有一份副本（源已 purge）。
- node-1 容器停止后：其原分片数据早已在 node-2/node-3（含 blob、元数据、请求号日志），经网关全部可读且字节/SHA/版号一致，旧请求号重放返回原回执。

## 本地开发备注

- 全部代码仅依赖 Python 3.11 标准库；前端无构建步骤，`node --check edgehash/web/app.js` 可校验脚本语法。
- 在无 Docker 的沙箱中，本仓库通过 `bash scripts/local-e2e.sh` 以真实多进程方式完成了同一套生命周期与全部断言；Docker 路径使用完全相同的镜像与入口模块。
