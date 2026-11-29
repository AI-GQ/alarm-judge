# alarm-judge — 安全告警研判降噪 Agent 系统

基于 [agent-compose](https://github.com/chaitin/agent-compose) + [OctoBus](https://github.com/chaitin/octobus) 构建的安全告警研判降噪系统，对海量安全告警做自动研判、相似度聚合归并、事件归纳，把重复、误报告警压降到少量可操作的安全事件，降低安全运营人员的告警处理量。

## 架构

```
                         ┌────────────────────────────────────────────┐
                         │              web 管理服务 (FastAPI)          │
                         │  导入告警 · 研判 · 聚合 · 事件 · 审计        │
                         └───────┬──────────────┬────────────┬─────────┘
                                 │ Connect RPC  │ webhook    │ embedding
                                 ▼              ▼            ▼
                    ┌─────────────────┐   ┌──────────┐  ┌──────────────┐
                    │  agent-compose   │   │ event bus │  │ 通义千问 embedding│
                    │  judge / event   │   │ (scheduler)│  │ (向量化)      │
                    └────────┬────────┘   └──────────┘  └──────────────┘
                             │ 能力调用 (MCP / gRPC)
                             ▼
                    ┌─────────────────┐
                    │     OctoBus      │
                    │  ioc-search 情报 │
                    └─────────────────┘
```

- **agent-compose**：AI Agent 编排控制面，承载 `judge`（告警研判）和 `event`（事件归纳）两个 agent
- **OctoBus**：本地能力网关，提供 `ioc-search` 威胁情报查询能力，研判时按 IOC 查询情报佐证
- **web 服务**：FastAPI + Jinja2 + SQLite，提供告警导入、研判触发、聚合策略、事件展示、审计等管理界面
- **embedding**：阿里云通义千问文本向量，用于相似告警的文本字段相似度计算

## 核心功能

### 1. 告警研判（judge agent）

对单条告警调用 `judge` agent 做真实性判定与降噪，输出结构化结论：

- `alert_conclusion`：有效 / 无效 / 暂不确定（告警真假）
- `behavioral_result`：成功 / 失败 / 暂不确定（攻击是否命中）
- `detailed_analysis` / `analysis` / `advice`

支持 Web 攻击、网络攻击(IDS)、IOC 三类告警，含 payload 绕过编码还原（base64/url/unicode/hex 等）。

### 2. 相似度聚合归并

- **结构化字段精确匹配** + **文本字段向量相似度**的严格 AND 判定
- **星状归组**：新告警只与组长比较，命中归入该组，否则自建新组
- **分阶段研判**：先研判组长，组员复用组长结论（防歧义），减少重复研判

### 3. 事件归纳（event agent）

相似组内告警全部研判完成后，通过 webhook 触发 `event` agent，把一组相似告警归纳为一个安全事件，输出事件标题、级别、总结、处置建议。

### 4. 有效事件筛选

在归并告警中剔除「研判结论=无效」和「研判结论=有效且攻击结果=失败」的组，剩余为**有效事件**，配合漏斗图展示降噪效果：

```
原始告警 ──[聚合降噪]──▶ 归并告警 ──[有效事件筛选]──▶ 有效事件
```

### 5. 管理界面

- 告警导入（JSON 文件）、批量研判、单条流式研判
- 聚合策略管理（字段、阈值、启停）
- 任务详情：告警列表 / 归并告警 / 事件 三个视图
- Agent 管理：项目与 agent 列表，区分「会话」（judge）与「任务」（event scheduler run）

## 目录结构

```
alarm-judge/
├── alarm-judge-agent/          # agent-compose 项目
│   ├── agent-compose.yml       # judge / event agent 定义
│   ├── SKILL.md                # 告警研判 skill（研判规则与实质经验）
│   ├── config.json             # 阈值与规则配置
│   └── scripts/                # decode.py / similarity.py 等工具
├── ioc-search/                 # OctoBus 能力包（IOC 情报查询）
├── octobus/                    # OctoBus 对接脚本
└── web/                        # FastAPI 管理服务
    ├── main.py                 # 入口
    ├── judge.py                # 研判调用与结果解析
    ├── similarity.py           # 相似度计算与归组
    ├── embedding.py            # 向量化 + 告警类型识别
    ├── events.py               # 事件归纳（webhook 推送 + 轮询入库）
    ├── database.py             # SQLite 数据层
    ├── agents.py / alarms.py / aggregation.py / auth.py / octobus.py
    └── templates/              # Jinja2 页面
```

## 部署

### 前置

- agent-compose（daemon 模式）+ OctoBus 已部署，`judge`/`event` agent 通过 `agent-compose up` 应用
- 注册 webhook source（事件归纳触发通道）：

```bash
curl -X PUT http://<agent-compose-host>:7410/api/webhook-sources/alarm-event \
  -H "Content-Type: application/json" \
  -d '{"name":"alarm-event","topic_prefix":"webhook.alarm.","token":"<自定义随机 token>"}'
```

### web 服务

```bash
cd web
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```

或通过 Docker Compose 与 agent-compose、OctoBus 一起启动。

### 环境变量

| 变量 | 说明 | 默认 |
|---|---|---|
| `SECRET_KEY` | session 密钥 | dev-only-insecure-secret-key |
| `AGENT_COMPOSE_URL` | agent-compose 地址 | http://agent-compose:7410 |
| `JUDGE_PROJECT_ID` | judge agent 所在 project id | — |
| `WEBHOOK_TOKEN` | webhook 推送鉴权 token（与注册 source 时一致） | — |
| `EMBEDDING_API_KEY` | 通义千问 embedding API key | — |
| `EMBEDDING_BASE_URL` | embedding 服务地址 | — |
| `EMBEDDING_MODEL` | embedding 模型 | qwen3.7-text-embedding |
| `EMBEDDING_DIMENSIONS` | 向量维度 | 1024 |

## 使用流程

1. 登录 web 界面（默认账号 `admin` / `admin123`）
2. 「任务」页导入告警 JSON 文件，勾选「研判」
3. 后台串行执行：算向量 → 相似度归组 → 分阶段研判 → 事件归纳
4. 任务详情页查看：告警列表、归并告警（漏斗图 + 有效事件筛选）、事件

## 实质经验

区别于公开标准、来自真实安全运营场景的定制规则，是本系统的核心价值：

### 告警研判的「三级优先级」规则

按 `WAF 拦截 → 白名单 → 黑名单 → 暂不确定` 的顺序判定：

- **WAF 拦截**（最高优先级）：**仅根据响应体**判断，需识别出 WAF/安全设备的拦截页面特征（名称、厂商、策略命中、拦截事件编号）；仅 `403 Forbidden` 等通用内容不足以认定拦截
- **白名单**：载荷行为符合正常业务程序调用 → 无效（误报）
- **黑名单**：存在明确威胁指标（恶意 IP、Payload 特征、POC/EXP）→ 有效
- 都不满足 → 暂不确定

### 误报规避经验

- 响应结果明显与攻击载荷无关 → 大概率是安全设备自身产生，排除
- 业务 SQL 含 `SELECT *` 等特征但无恶意行为（无条件绕过尝试）→ 不视为攻击
- 威胁情报查询结果只代表该 IOC 的历史行为，**不代表本次告警**，本次判定以告警 JSON 为准
- 请求含大量无法识别的二进制数据 → 优先「暂不确定」提示人工复核

### IDS 告警的方向性判断

通过 payload 协议解析出的 `packet_info` 源/目的 IP 与告警 `sip`/`dip` 对比，判断 payload 是**请求包**还是**响应包**（源目 IP 相同为请求方向，相反为响应方向），避免方向误判。

### 相似度聚合的防歧义设计

- **严格 AND**：结构化字段全部精确相等 + 文本字段向量相似度各自超阈值，缺一不可，宁可少归并也不误归并
- **星状结构**：只与组长比较，避免链式过度聚合
- **分阶段复用结论**：组长先研判，组员复用组长结论，同一相似组内结论一致

### 有效事件的筛选口径

有效事件 = 归并告警中，剔除「研判结论=无效」和「研判结论=有效但攻击结果=失败」的组——真正值得关注的事件必须是「确认为攻击」且「攻击结果非失败」。



