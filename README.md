# alarm-judge — 安全告警研判降噪 Agent 系统

基于 [agent-compose](https://github.com/chaitin/agent-compose) + [OctoBus](https://github.com/chaitin/octobus) 构建的安全告警研判降噪系统，对安全告警做自动研判、相似度聚合、事件总结，把重复、误报告警压降到少量可操作的安全事件，降低安全运营人员的告警处理量。

## 目录结构
```
alarm-judge/
├── alarm-judge-agent/          # agent-compose 项目
│   ├── agent-compose.yml       # judge / event agent 定义
│   ├── SKILL.md                # 告警研判 skill（研判规则与实质经验）
│   ├── config.json             # 阈值与规则配置
│   └── scripts/                # decode.py / similarity.py 等工具
├── octobus/                    # OctoBus 对接
│   └── ioc-search/             # OctoBus 能力包（IOC 情报查询）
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

## 技术分层图
![技术分层图](docs/架构.png)
- **Web服务层**：基于FastAPI框架实现的核心业务，提供告警研判、相似度聚合、有效事件归纳、智能体审计以及能力网关审计等业务功能
- **Agent编排层**：即Agent Compose，实现了告警研判智能体和事件智能体，同时内置智能体运行的沙盒、智能体运行的调度器以及webhook接收等能力
- **能力网关层**：即OctoBus，实现了告警工具集，工具集内实现威胁情报查询的能力，利用开源情报查询API查询情报信息，对外通过GRPC/MCP提供调用方法
- **数据层**：数据存储，本地存储业务日志，数据库使用SQLite，Web服务层和Agent Compose都使用自己的SQLite存储各自业务数据
- **模型服务层**：开源模型对接，使用嵌入模型计算告警文本向量，使用LLM进行研判和总结

## 核心功能

### 1. 核心业务时序图
![业务时序图](docs/时序图.png)
- 用户批量提交告警
- 按照提交任务的维度，告警入库
- 根据聚合字段配置，请求嵌入模型，对文本字段计算向量
- 通过RPC方式请求研判智能体进行告警，研判过程中会请求能力网关进行IOC查询
- 告警进行相似度聚合（星状聚合）
- 经研判有效的相似告警，通过Webhook事件触发事件智能体进行总结归纳，形成有效事件

### 2. 重点功能说明
#### 2.1 告警降噪
```
原始告警 ──[相似度聚合]──▶ 归并告警 ──[有效事件筛选总结]──▶ 有效事件
```

#### 2.2 告警研判智能体

对单条告警真实性判定，输出结构化结论：

- `alert_conclusion`：有效 / 无效 / 暂不确定（告警真假）
- `behavioral_result`：成功 / 失败 / 暂不确定（攻击是否命中）
- `detailed_analysis`：详细分析思路
- `analysis`：告警总结
- `advice`：处置建议

提供多种告警字段解码工具，针对WEB攻击、网络攻击、IOC设计不同的分析方法。


#### 2.3 相似度聚合

- 支持灵活配置不同类型告警的相似度字段和阈值
- 避免歧义，相似告警复用研判结论和攻击结果

#### 2.4 有效事件筛选

在归并告警中剔除「研判结论=无效」和「研判结论=有效且攻击结果=失败」的组，剩余为**有效事件**

## 部署
### 部署图
![部署架构图](docs/部署架构.png)

通过Docker compose将服务进行集中部署，部署位置：```/opt/agent-compose```


### 环境变量

| 变量 | 说明                                 | 默认 |
|---|------------------------------------|---|
| `AGENT_COMPOSE_URL` | agent-compose 地址                   | http://agent-compose:7410 |
| `OCTOBUS_URL` | OctoBus 地址                         | http://octobus:9000 |
| `WEBHOOK_TOKEN` | webhook 推送鉴权 token（与注册 source 时一致） | — |
| `EMBEDDING_API_KEY` | embedding API key             | — |
| `EMBEDDING_BASE_URL` | embedding 服务地址                     | — |
| `SECRET_KEY` | 登录态密钥                              | — |

### 端口开放策略
| 端口   | 协议   | 开放策略    |
|------|------|---------|
| 8000 | HTTP | 0.0.0.0 |
| 22   | SSH  | 0.0.0.0 |

### 访问信息
Web访问：http://121.41.231.104:8000/

后台访问：ssh root@121.41.231.104

## 关键设计

### 告警研判的优先级规则

按 `WAF 拦截 → 白名单 → 黑名单 → 暂不确定` 的顺序判定：

- **WAF 拦截**（最高优先级）：**仅根据响应体**判断，需识别出 WAF/安全设备的拦截页面特征（名称、厂商、策略命中、拦截事件编号）；仅 `403 Forbidden` 等通用内容不足以认定拦截
- **白名单**：载荷行为符合正常业务程序调用 → 无效（误报）
- **黑名单**：存在明确威胁指标（恶意 IP、Payload 特征、POC/EXP）→ 有效
- 都不满足 → 暂不确定

### 误报规避

- 响应结果明显与攻击载荷无关 → 大概率是安全设备自身产生，排除
- 业务 SQL 含 `SELECT *` 等特征但无恶意行为（无条件绕过尝试）→ 不视为攻击
- 请求含大量无法识别的二进制数据 → 优先「暂不确定」提示人工复核

### 告警分类研判依据

- 网络攻击类告警重点关注Payload方向性判断
    - 如果packet_info的src与<alarm_json>的sip相等，并且packet_info的dst与<alarm_json>的dip也相等，即两者的源IP相等，目的IP也相等，则可以判定当前payload为**请求包**。需要在分析中明确标注："当前数据包为请求方向，由`<sip>:<sport>`连接`<dip>:<dport>`"。
    - 如果packet_info的src与<alarm_json>的dip相等，并且packet_info的dst与<alarm_json>的sip相等，这种就属于两者的源IP和目的IP的值相反的情况，可以判定当前payload为**响应包**。需要在分析中明确标注："当前数据包为响应方向，由`<dip>:<dport>`回复至`<sip>:<sport>`"。
- IOC告警重点关注IOC信息和攻击次数频率结合判断

### 相似度聚合的防歧义设计

- **严格 AND**：结构化字段全部精确相等 + 文本字段向量相似度各自超阈值，缺一不可，宁可少归并也不误归并
- **星状结构**：只与最早研判的告警比较，避免链式过度聚合
- **复用结论**：研判结果、攻击结果复用，作为后续告警研判基础


## 已知问题

- agent-compose SQLite 写锁冲突 
  - 现象：研判智能体返回database is locked (5) (SQLITE_BUSY)，研判 500
  - 根因：批量研判设置的并发，多个 run 同时完成、同时写 completion，超过 SQLite 的 16s busy_timeout
  - 解决办法：临时业务调整并发为串行

- 输出格式的不确定性 
  - 现象：prompt 里要求「严格 JSON」，但实际输出有三种形态——有的直接 `{}`、有的包 ```json 代码块、有的字符串里还带 `{}`，而且 agent
  对复杂告警会自主调工具，把工具调用的 JSON 也混进 output。
  - 根因：LLM返回的是完整的过程记录
  - 解决办法：工程兼容异常格式处理，从后向前提取完整json