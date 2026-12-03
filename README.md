# Edge HTTPS 换根 · 离线配链 API（Edge Chain Planner）

边缘 HTTPS 网关更换根证书期间，**旧终端与新终端必须同时能连上**。本服务是一个
**离线 FastAPI 配链器**：接收域名、启用时刻、叶证书、最多 12 张候选中间/交叉证书、
各终端组的信任根与整条链的 DER 字节上限，为网关选出**唯一一份从叶证书起的有序
PEM 链**——相邻证书逐级签发、链中不附自签根——要求它在限额内被**所有组**用
**OpenSSL** 核验通过，并返回其中 **DER 总字节最小**的链与大小；若不存在共同链，
则逐组说明在同一限额内能否单独配成。

- 运行时**不访问任何网络服务**，唯一的外部进程是本机 `openssl verify`。
- 交叉签名证书（同名同公钥、不同签发者/签名）按**不同证书节点**分别参与搜索。
- 组判定完全以 OpenSSL CLI 对“返回的同一份链 PEM”的核验结果为准，且只信任该组
  给定的根（显式关闭系统默认 CA）。

---

## 1. 快速开始（Docker Compose，推荐）

```bash
docker compose up --build
# API:  http://localhost:8080
# 文档: http://localhost:8080/docs   （Swagger UI 资源已内置，离线可用）
# 健康: http://localhost:8080/healthz
```

`docker-compose.yml` 把容器 8000 端口映射到宿主 **8080**。镜像基于
`python:3.12-slim`，安装 `openssl` CLI 与 `requirements.txt` 中的依赖，内置
健康检查与 `/tmp` 临时卷。

运行期可调环境变量：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `OPENSSL_BIN` | `openssl` | OpenSSL 可执行文件路径 |
| `CHAIN_PLANNER_VERIFY_WORKERS` | `4` | **同一服务进程内**允许同时运行的 `openssl verify` 子进程数上限（1–64）。所有试配请求共用该名额：已启动的核验直到子进程退出才释放名额，排队中的核验在结论已定后会被撤销 |

在 `/docs` 页面：找到 **POST /api/v1/chain/plan** → **Try it out** → 粘贴请求
JSON → **Execute**。

### 用自带 PKI 夹具试配（含交叉签名场景）

```bash
# 1) 用 OpenSSL 生成两套根、同名同公钥的交叉中间证、根名桥接交叉证和叶证书
bash scripts/make_fixtures.sh test-work/fixtures

# 2) 生成可直接粘贴进 /docs 的请求体（激活时刻取当前 UTC）
python3 scripts/payload_from_fixtures.py cross     test-work/fixtures --out test-work/cross.json
python3 scripts/payload_from_fixtures.py nocommon  test-work/fixtures --out test-work/nocommon.json

# 3) 在 /docs 中粘贴 test-work/cross.json ；或命令行：
curl -sS -X POST http://localhost:8080/api/v1/chain/plan \
  -H 'Content-Type: application/json' --data @test-work/cross.json | jq
```

> 也可以直接运行端到端自测（会自动重新生成夹具、起好的服务需已在运行）：
> `python3 scripts/selftest.py --base-url http://localhost:8080`

### 本地直接运行（无 Docker 时）

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt          # 需要本机存在 openssl CLI
uvicorn app.main:app --host 127.0.0.1 --port 8000
# 然后打开 http://127.0.0.1:8000/docs
```

---

## 2. API 契约

### `POST /api/v1/chain/plan`

请求体（JSON）：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `domain` | string | 叶证书必须覆盖的 DNS 名（小写、去尾点），传给 `openssl verify -verify_hostname` |
| `activation_time` | string \| number | 启用时刻：ISO-8601（`2026-12-02T15:30:00Z`、带偏移均可；无时区按 UTC）或 Unix 秒（数字/数字字符串）。传给 `-attime` |
| `max_chain_bytes` | int | **共享限额**：整条链（叶 + 选中中间证）DER 字节总和的上限，`>0` |
| `leaf_certificate` | string | 叶证书 PEM，必须恰为一张证书，始终是链的第一块 |
| `intermediate_certificates` | string[] | **0–12** 张候选中间/交叉证书 PEM，每个元素一张 |
| `groups` | object[] | 至少 1 个终端组：`name`、`trust_roots`（PEM 字符串数组，每个可含多块）、可选 `max_chain_bytes`（组级限额覆盖） |

校验失败：Pydantic 结构/长度错误返回 `422`；PEM 解析失败、时间/域名非法等语义
错误返回 `400`，体为 `{"error":{"code":"INVALID_PEM"|"INVALID_REQUEST", ...}}`。

### 响应一：存在共同链 `status = "common_chain_found"`

关键字段：

- `chain`：网关应部署的**有序 PEM 链**（叶在前，随后按签发顺序的中间/交叉证），
  也是 OpenSSL 实际核验的同一份字符串。
- `chain_der_bytes`：整条链 DER 总字节（= 各选中证书 `der_bytes` 之和），
  且 `≤ cap_bytes`（`cap_bytes = min(共享限额, 所有组级限额)`）。
- `selected_certificates[]`：每张选中证书的角色、链上位置、对应候选下标、
  Subject/Issuer/CN/序列号/有效期/DER 字节/SHA-256。
- `group_results[]`：每组对**同一条链**的 OpenSSL 核验结果，含 `ok`、
  `returncode`、完整 `command`（argv）、`output`、`openssl_version` 与该组信任根
  Subject。
- `group_standalone_minimums[]`：各组在自身限额下的单独最优链（便于对照）。
- `search`：探索序列数、OpenSSL 实际子进程调用数（其余命中缓存）、候选数、
  被排除的自签候选及原因。
- `notes[]`：口径说明。

### 响应二：配不出共同链 `status = "no_common_chain"`

- `group_plans[]`：逐组结论——
  - `individually_configurable`：该组在其有效限额（组级 `max_chain_bytes` 或共享
    限额）内是否能配成；为真时给出 `chain`、`chain_der_bytes`、
    `selected_certificates` 与该组 OpenSSL 核验明细；
  - `within_shared_limit`：该组最优链是否也满足**共享限额**（回答“同一限额内能否
    单独配成”）；
  - 失败时 `failure.code` 为 `CHAIN_EXCEEDS_LIMIT`（附无上限最小字节）、
    `NO_VERIFIABLE_CHAIN`（根不匹配/过期/域名或用途不符等）或
    `SEARCH_SPACE_TOO_LARGE`，并附 `diagnostic_verification`（最后探索链的
    OpenSSL 输出）与 `unconstrained_min_chain_bytes`。

---

## 3. 配链算法与 OpenSSL 核验

1. **解析与节点身份**：用 `cryptography` 解析全部 PEM/DER；每张证书以其
   DER 的 SHA-256 为唯一身份。同名同公钥的交叉证书 DER 不同 → 搜索图中是
   不同节点，可分别被选中。候选中的自签证书（Subject==Issuer 且自验签通过）
   一律排除并在 `search.ignored_certificates` 中说明——链中不附自签根。
2. **邻接签发边**：对“子证书 `c` → 父证书 `p`”要求
   `c.issuer` 与 `p.subject` 的 DER Name 精确相等，且 `p` 的公钥能验过 `c` 的
   签名（`verify_directly_issued_by`）。边结果按证书哈希缓存。
3. **链搜索（字节最优，并行核验）**：状态为候选下标序列（不重复使用证书），代价为
   `叶 DER + Σ 选中候选 DER`。用按字节数排序的 best-first（Dijkstra）枚举所有
   邻接合法的有序链；每个弹出的前缀本身就是一条可部署链，立即交给 OpenSSL
   判定。弹出顺序与串行版完全一致（弹出时按原顺序扩展堆），但**多条候选链的
   OpenSSL 核验并行进行**：
   - 所有核验跑在**进程级共享核验池**（大小即 `CHAIN_PLANNER_VERIFY_WORKERS`）上，
     即使只试一个终端组，只要还有空闲名额，多条可独立核验的候选链也会并行调用
     OpenSSL；多台网关同时试配（并发请求）共用同一名额上限；
   - 结论规则与串行版严格等价：取“弹出序号最小、且之前弹出的状态全部已判定失败”
     的通过链。因此**即使长链先核验通过，共同链与各组单配仍选最短链；等长时沿用
     原选择顺序**，与核验进程实际完成的先后无关；
   - 结论已定后，本次搜索已提交但**还没开始**的核验一律撤销（`Future.cancel()`），
     已启动的核验继续跑到退出、结果仍留在本次试配的缓存里供后续搜索复用。
4. **OpenSSL 终判（唯一验收标准）**：把返回的链字符串原样写入临时目录，拆出
   叶证书为目标、其余块为 `-untrusted`，各组根拼接为 `roots.pem`，执行：

   ```bash
   openssl verify \
     -no-CAfile -no-CApath [-no-CAstore] \
     -CAfile roots.pem \
     -attime <启用时刻 epoch 秒> \
     -purpose sslserver \
     -verify_hostname <domain> \
     -untrusted untrusted.pem \
     leaf.pem
   ```

   - 只信任该组给定根：显式禁用默认 CA 文件/目录/存储，并清理
     `SSL_CERT_FILE/DIR/PATH` 环境变量；
   - 启用时刻有效性由 `-attime` 判定（过期/未生效都会失败，输出含
     `certificate has expired`）；
   - TLS 服务端用途由 `-purpose sslserver` 判定（叶需 `serverAuth` EKU，
     CA 需 `CA:TRUE`/`keyCertSign`）；
   - 域名由 `-verify_hostname` 判定（不匹配输出 `hostname mismatch`）；
   - 命令、退出码、合并输出与 OpenSSL 版本都回传响应，可审计、可复算。
   - 核验结果按（链哈希、根哈希、时刻、域名）在**同一次试配内** memoize：共同链
     搜索与逐组搜索共享已得的核验结果（同一 key 的并发提交共享同一个 Future，
     不会重复调用 OpenSSL）；不同请求之间互不复用。
5. **无共同链的逐组评估**：对每组单独跑同一搜索（限额为其有效限额）；失败时
   再做一次不限字节搜索以区分“根本配不出”与“能配但超限”，并给出最小字节数。

> 说明：OpenSSL 的 `-untrusted` 是证书池而非强制顺序，链构造可能在某一前缀就
> 到达受信根（这正是交叉签名的价值：同一条 `叶→旧中间证→旧根名桥接交叉证`
> 链，旧组可在旧中间证处直接锚定旧根，新组可经桥接交叉证锚定新根）。我们的
> 顺序约束由第 2 步的邻接图保证，组接受性由 OpenSSL 对该链的真实核验决定。

---

## 4. 自测：交叉签名与“各组有解却无共同链”

### 夹具拓扑（`scripts/make_fixtures.sh`，全部用 OpenSSL 生成）

- `ROOT_OLD`（密钥 KO，CN=GSB Test Root Old）与 `ROOT_NEW`（KN，
  CN=GSB Test Root New）；
- 中间证 **A=`i_old.pem`**：Subject=`GSB Edge Intermediate`、公钥 KI，由
  ROOT_OLD 签发；
- 交叉证 **B=`i_newcross.pem`**：与 A **同名、同公钥 KI**，但由 ROOT_NEW 签发
  （A/B 的 DER/SHA-256 不同——脚本自测会断言这四点）；
- 桥接交叉证 **C=`x_oldroot_by_new.pem`**：Subject=ROOT_OLD 名、公钥 KO，
  由 ROOT_NEW 签发；**D=`x_newroot_by_old.pem`** 反向同理；
- 叶 `leaf.pem`：CN/SAN=`gsb-example.test`，`EKU=serverAuth`，由 KI 签发。

两套候选：

- **cross**（4 张 `[A,B,C,D]`）：存在共同链。最优为
  `L → A → C`（DER 911+863+859 = **2633 B**）：旧组经 A 直接信任 ROOT_OLD，
  新组经 C（KO 公钥、KN 签名）锚定 ROOT_NEW；`L→B→D` 等长（2633 B），
  搜索按确定性次序选中前者。
- **nocommon**（仅 `[A,B]`）：旧组单独最优 `L→A` = **1774 B**，新组单独最优
  `L→B` = **1774 B**；两者之间没有邻接桥接边，故**不存在**任何一条共同链。

### 端到端自测 `scripts/selftest.py`（仅标准库 + OpenSSL，打真实 HTTP）

它除调用 API 外，还内置一个**独立暴力预言机**：枚举候选的全部有序子集
（4 张时 65 条、2 张时 5 条），每条都用测试脚本自己拼的严格
`openssl verify` 命令逐组核验，算出真实的共同/逐组最小字节，再与 API 答案比对。

最近一次在本仓库环境的运行结果：

```
== RESULT: 55 passed, 0 failed, 55 total ==
```

覆盖要点：

- `/healthz`、`/docs`、内置 Swagger 资源（bundle/CSS）、`/openapi.json` 可访问；
- 夹具确实构成“同名同公钥、不同 DER/签发者”的交叉对；
- cross：API 返回 `common_chain_found`，大小与暴力预言机一致（2633 B），
  ≤ 限额，报告大小=选中 DER 之和；返回链被自测脚本对两组**独立复算 OpenSSL
  均 OK**；响应中的命令含 `-attime/-purpose sslserver/-verify_hostname`；
  最优链确实使用了根名桥接交叉证；
- nocommon：API 返回 `no_common_chain`；两组 `individually_configurable=true`，
  各自大小与预言机最小值一致（1774 B），返回的单组链独立核验通过且满足共享限额；
  预言机同时证明不存在共同链；
- 紧限额（1838 B：可容纳 1774 B 单分支、容不下 2633 B 三证共同链）：
  仍判无共同链，但两组各自可配；
- 启用时刻改到 `2030-01-01`：OpenSSL 报 `certificate has expired`，两组均不可配；
- 域名改 `wrong.example`：OpenSSL 报 `hostname mismatch`，无共同链；
- 13 张候选 → 422；垃圾叶 PEM → 400 `INVALID_PEM`；空 groups → 422；
  非法时间 → 400；数字 epoch 与组级限额覆盖的语义也已手工验证。

复现：先启动服务（Compose 映射 8080 或本地 8000），再运行
`python3 scripts/selftest.py --base-url http://127.0.0.1:8000`
（脚本会自行生成夹具到 `test-work/selftest-pki/` 并写出
`selftest-report.txt` 与可粘贴的 `request-*.json`）。

### 并行核验自测 `scripts/parallel_selftest.py`（30 项）

针对本次并行化改动的专项测试，内置一个**可注入人工延迟的 OpenSSL 替身**
（按链中证书数延迟、记录每次核验的开始/结束时间，最后仍委托真实 OpenSSL
判定），覆盖：

- **A 组（进程内规划器级）**：并行搜索结果与串行窗口结果、期望最小字节及
  等长 tie 顺序完全一致；**短链晚回**（短链核验被人为调慢、长链先完成）时
  仍返回最短链；结论已定后**排队中的核验被撤销**且从未到达 OpenSSL；同一次
  试配中共同链搜索与逐组搜索**复用**核验结果（逐组搜索新增 0 次调用）。
- **B 组（HTTP 端到端，专用实例）**：`CHAIN_PLANNER_VERIFY_WORKERS=6` 且短链
  被调慢时，API 仍返回最短的 `L→A→C`（日志证明 4 证链先于 3 证链核验通过）；
  `=2` 时 **6 个并发请求**（3 cross + 3 nocommon，模拟多台网关同时试配）全部
  得到正确结果，且日志扫描证实同时运行的 OpenSSL 进程数**恰好不超过 2**；
  组级限额“配得成但超限”的组回报 `CHAIN_EXCEEDS_LIMIT` 及最短链字节数。

最近一次在本仓库环境的运行结果：

```
== RESULT: 30 passed, 0 failed, 30 total ==
```

复现：`python3 scripts/parallel_selftest.py`（自行生成夹具、按端口 8101/8102
自起自停专用服务实例；需要本机已安装 `requirements.txt` 依赖与 OpenSSL）。

---

## 5. 仓库结构

```
Dockerfile              # python:3.12-slim + openssl + 依赖
docker-compose.yml      # 8080:8000、健康检查、/tmp tmpfs、核验进程数上限配置
requirements.txt        # fastapi/uvicorn/pydantic/cryptography 固定版本
.dockerignore
app/
  main.py               # FastAPI、离线 /docs（内置 Swagger 资源）、路由、异常处理
  schemas.py            # 请求/响应 Pydantic 模型与校验
  certstore.py          # PEM 拆分/解析、证书元数据、签发边图、时间/域名归一
  openssl_verify.py     # openssl verify 子进程封装 + 进程级共享核验池（隔离信任、缓存、审计）
  planner.py            # 按 DER 字节最小的 best-first 链搜索（并行核验调度）
  service.py            # 编排：解析→共同搜索→逐组评估→响应组装
  static/swagger/       # 内置 Swagger UI 5.x 资源（离线 /docs）
scripts/
  make_fixtures.sh      # OpenSSL 生成交叉签名/无共同链两套 PKI
  payload_from_fixtures.py  # 生成可粘贴 /docs 的请求 JSON
  selftest.py           # 55 项端到端自测 + 独立暴力 OpenSSL 预言机
  parallel_selftest.py  # 30 项并行核验专项自测（短链晚回/并发试配/撤销/复用）
test-work/              # （gitignore）生成的夹具、请求体与报告
```

---

## 6. 交付核对：已实现 / 已验证 / 待完成

### 已实现

- FastAPI 离线配链 API（`POST /api/v1/chain/plan`），含请求校验、结构化错误、
  `/healthz`、`/openapi.json` 与**资源本地化的 `/docs`**（断网浏览器也能打开）。
- 完整需求链路：域名、启用时刻（ISO/epoch）、叶证书、≤12 候选、多组信任根、
  全链 DER 字节上限；组级限额可选；共同链与逐组结论两种响应。
- 严格的“相邻逐级签发 + 不含自签根”有序链构造；交叉证书按 DER 身份分别参与。
- 字节数按整条链 DER 总和计量；best-first 保证返回限额内全组通过的**最小字节**链。
- **并行 OpenSSL 核验（本次优化）**：
  - 进程级共享核验池，`CHAIN_PLANNER_VERIFY_WORKERS`（默认 4，1–64）限制同一
    服务进程内同时运行的 `openssl verify` 子进程数；所有试配请求共用该上限，
    已启动的核验直到子进程退出才释放名额；
  - 有空闲名额时，即使只试一个终端组，多条可独立核验的候选链也并行调用
    OpenSSL（每个搜索保持 `2×workers` 的在途窗口）；
  - 结果与串行版严格等价：弹出顺序不变，取“序号最小且前序全部失败”的通过链——
    **长链先通过也仍选最短链，等长沿用原选择顺序**；
  - 结论已定后撤销还没开始且用不上的核验；已启动核验的结果留在本次试配缓存中，
    共同链搜索与逐组搜索继续复用（同一 key 共享同一 Future）。
- 每组都用 OpenSSL CLI 核验**同一份返回链**，只信任该组根，覆盖启用时刻有效性、
  `sslserver` 用途与域名；响应带完整命令与输出供审计。
- 无共同链时逐组给出“同一限额内能否单独配成”、最小链/大小或超限/不可核验诊断；
  配得成但超组级限额的组回报最短链字节数（`CHAIN_EXCEEDS_LIMIT`）。
- Dockerfile + Docker Compose（含 openssl、健康检查、核验进程数配置）、PKI 夹具
  脚本、payload 助手、55 项端到端自测与独立预言机、30 项并行专项自测、本说明。

### 已验证（本工作环境实测）

- 应用在 Python 3.11 + `requirements.txt` 同版本依赖
  （fastapi 0.115.6 / uvicorn 0.34.0 / pydantic 2.14.4 / cryptography 44.0.0）
  下以 uvicorn 真实启动；`/openapi.json` 与 `/docs`（含本地静态资源）200。
- 系统 OpenSSL 3.0.22 下，手工矩阵确认：`L+A+C` 与 `L+B+D` 对旧/新两组
  严格隔离核验均 `OK`；`L+A` 仅旧组、`L+B` 仅新组；2030 时刻报过期、
  错误域名报 `hostname mismatch`。
- `scripts/selftest.py` 对运行中的 HTTP 服务 **55/55 全部通过**（并行化后回归），
  且 API 的最优大小/逐组大小与独立暴力枚举 + 直接 OpenSSL 核验的预言机完全一致。
- `scripts/parallel_selftest.py` **30/30 全部通过**：
  - 短链晚回：人为让短链核验变慢（3 证链延迟 1.8s、4 证链 0.3s），日志证实
    4 证链先于 3 证链核验通过，API 与规划器仍返回最短的 `L→A→C`（2633 B），
    等长的 `L→B→D` 不抢占（沿用原选择顺序）；
  - 多台网关同时试配：`CHAIN_PLANNER_VERIFY_WORKERS=2` 时 6 个并发请求
    （3 cross + 3 nocommon）全部返回正确结果，核验日志扫描显示同时运行的
    OpenSSL 进程数峰值恰为 2（上限被遵守且确实并行）；
  - 撤销：结论后排队核验被 `cancel()`（专项断言 `cancelled_pending ≥ 1` 且
    被取消者从未到达 OpenSSL）；复用：逐组搜索相对共同搜索新增 0 次调用；
  - 组级限额超限的组回报 `CHAIN_EXCEEDS_LIMIT` 与最短链字节数（1774 B）。
- 另做一致性压测：同一 cross 场景在核验池 1/2/3/4/8 下各重复 3 次，结果全部
  相同（`L→A→C`，2633 B）；nocommon 在各池大小下均稳定判无共同链。
- `docker-compose.yml` 通过 YAML 解析与配置核对；Python 文件均通过编译/导入。

### 待完成 / 已知限制

- **本沙箱没有 Docker 运行时**（无 `docker`/`podman` 二进制与 daemon、非 root），
  因此 `docker compose up --build` 未在本机实际执行；镜像与编排已按标准方式编写、
  依赖版本与实测一致，请在有 Docker 的环境执行一次
  `docker compose up --build` 并跑 `python3 scripts/selftest.py --base-url http://localhost:8080`
  与 `python3 scripts/parallel_selftest.py` 做容器化验收。
- 核验进程数上限是**每个服务进程**的口径；若用 `uvicorn --workers N` 或多副本
  部署，每个进程各有自己的核验池（Compose 默认单进程，符合本需求语义）。
- 服务定位为离线内网/运维工具，**未内置鉴权与 TLS 监听**；生产部署应由网关/
  反向代理或网络策略限制访问。
- 搜索设有 100,000 状态的安全阀，超出返回 `500 SEARCH_SPACE_TOO_LARGE`；
  12 候选与真实 PKI 的稀疏签发图下不会触发（自测最大枚举仅 65 个排列）。
  并行化后该阀值统计的是弹出状态数，达到上限时在途核验会跑完再结论。
- 内置 Swagger UI 资源取自 `swagger-ui-dist@5`（已随仓库 vendored，含许可证
  文件）；若有严格供应链要求，可替换为内部托管的同版本资源。
- 按约定未主动创建 git commit；全部改动位于工作区，可自行核对 `git status`
  与 `git diff`。
