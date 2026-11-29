# agent-compose 与 OctoBus CLI 命令清单

> 来源：本地 `pr/agent-compose-2611.3.0` 与 `pr/OctoBus-0.10.0` 的官方命令手册。按使用频率分层。

---

# agent-compose CLI

## 全局参数（放 `agent-compose` 和子命令之间）

| 参数 | 说明 |
|------|------|
| `--host <endpoint>` | 连哪个 daemon（容器部署用 `--host http://127.0.0.1:7410`） |
| `-f, --file <path>` | 指定 agent-compose.yml（可在任意目录操作该项目） |
| `-p, --project-name <name>` | 按名称选择已部署的 project |
| `--json` | JSON 输出（脚本/自动化用） |

> 省事技巧：`export AGENT_COMPOSE_HOST=http://127.0.0.1:7410` 后就不用每次写 `--host`。

## 1. 项目与 agent（最常用）

```bash
agent-compose config              # 校验并输出标准化配置（不调模型，先跑这个）
agent-compose config --quiet      # 只校验，不输出
agent-compose up                  # 应用 project 到 daemon（创建/更新）
agent-compose down                # 关闭 project，停止 scheduler 和 sandbox
agent-compose ls                  # 列出当前 project 的 agent（= agent ls）
agent-compose project ls          # 列出 daemon 上所有 project
agent-compose inspect agent hello # 查看 agent 配置和运行摘要
agent-compose inspect project     # 查看 project 详情
```

## 2. 运行 agent

```bash
agent-compose run <agent> --prompt "..."    # 以 agent 身份执行 prompt（调模型）
agent-compose run <agent> --command "..."   # 启动 sandbox 后执行 shell 命令
agent-compose run <agent> -i --prompt       # 交互式 REPL（复用同一 sandbox）
agent-compose run <agent> --prompt "..." --keep-running   # 跑完保留 sandbox
agent-compose run <agent> --prompt "..." --rm             # 跑完删 sandbox
agent-compose run <agent> --sandbox <id> --prompt "..."   # 复用已有 sandbox
agent-compose run <agent> --prompt "..." -d               # 后台运行，立即返回
```

## 3. sandbox 管理

```bash
agent-compose ps                          # 列出运行中的 sandbox
agent-compose ps --all                    # 所有状态
agent-compose ps --status stopped,failed  # 按状态过滤
agent-compose stats                       # sandbox 资源统计
agent-compose stop <sandbox>              # 停止 sandbox
agent-compose resume <sandbox>            # 恢复
agent-compose rm <sandbox>                # 删除（running 需加 --force）
agent-compose sandbox prune               # 清理 stopped/failed（dry-run，加 --force 真删）
agent-compose exec <sandbox> -- pwd       # 在 sandbox 内执行命令（类似 docker exec）
```

## 4. 日志

```bash
agent-compose logs                    # 当前 project 所有 agent 日志
agent-compose logs <agent>            # 指定 agent
agent-compose logs --run <run-id>     # 按 run 查
agent-compose logs --sandbox <id>     # 按 sandbox 查
agent-compose logs --follow           # 持续跟随
agent-compose logs -n 100             # 最后 100 行
```

## 5. scheduler（定时/事件触发，考核要求「定时或事件触发」）

```bash
agent-compose scheduler ls                       # 列出 trigger
agent-compose scheduler trigger <ref> <trigger>  # 手动执行某 trigger
agent-compose scheduler runs                     # 查看 trigger run 历史
agent-compose scheduler logs                     # 查看 scheduler 日志
agent-compose scheduler inspect <ref>            # 查看详情
```

## 6. 状态与版本

```bash
agent-compose status      # daemon 状态 + 版本 + uptime
agent-compose version     # CLI 版本
```

## 7. 进阶（先了解即可）

```bash
agent-compose image ls/pull/build/rm   # 镜像管理
agent-compose volume ls/create/rm      # volume 管理
agent-compose cache ls/prune           # runtime cache 清理
agent-compose llm provider ls/create   # 上游 LLM provider 管理
agent-compose auth login/ls/logout     # daemon Bearer Token 认证
```

---

# OctoBus CLI

## 全局参数

| 参数 | 说明 |
|------|------|
| `--addr <host:port>` | 连哪个 daemon（默认 `127.0.0.1:9000`，或用 `OCTOBUS_ADDR` 环境变量） |

## 1. daemon 与状态

```bash
octobus serve                              # 启动 daemon（默认 127.0.0.1:9000）
octobus status                             # 检查 daemon 状态
octobus version                            # 版本
```

## 2. service 管理（导入能力服务包）

```bash
octobus service import calculator ./examples/calculator-js   # 导入本地目录
octobus service import gitlab npm:@vendor/gitlab-wrapper@1.2.3   # 从 npm
octobus service import gitlab https://github.com/xxx/repo.git//dir@v1.0   # 从 Git
octobus service import --dry-run calculator ./examples/calculator-js   # 预览导入
octobus service list                       # 列出 service
octobus service get calculator             # 查看详情
octobus service update calculator --name X # 改展示名
octobus service delete calculator          # 删除（有 instance 引用会被拒）
```

## 3. instance 管理（创建运行实例）

```bash
octobus instance create calculator-test --service calculator \
  --config-json '{"label":"primary"}'      # 创建实例（long-running 默认立即启动）
octobus instance create x --service s --secret-json '{"token":"..."}'   # 带 secret
octobus instance list                      # 列出
octobus instance get calculator-test       # 详情
octobus instance start/stop/restart calculator-test   # 启停
octobus instance update-config calculator-test --config-json '{...}' --restart   # 改配置
octobus instance update-secret calculator-test --secret-json '{...}' --restart   # 改 secret
octobus instance delete calculator-test    # 删除
```

## 4. capset 管理（能力集，考核三层链路核心）

```bash
octobus capset create dev --name DevAgent   # 创建 capset
octobus capset list                         # 列出
octobus capset get dev                      # 详情
octobus capset add-instance dev calculator-test              # 挂实例（默认选全部方法）
octobus capset add-instance dev x --no-all-methods           # 不默认选方法，之后手动选
octobus capset select-method dev calculator-test /calc.v1.CalculatorService/Add   # 显式选方法
octobus capset list-instances dev           # 查看挂了哪些实例
octobus capset list-methods dev             # 查看暴露了哪些方法
octobus capset unselect-method dev x /path/to/Method   # 撤销方法
octobus capset remove-instance dev x        # 移除实例
octobus capset delete dev                   # 删除 capset
```

## 5. 访问 token（鉴权，考核要求「配置访问令牌」）

```bash
printf '%s' 'dev-secret' | octobus capset add-token dev local --token-stdin   # 加 token
octobus capset list-tokens dev              # 列出
octobus capset remove-token dev local       # 删除
```

## 6. catalog（查看暴露的能力）

```bash
octobus catalog dev                          # 默认 gRPC catalog
octobus catalog dev --all --json             # 全部协议
octobus catalog dev --connect --md           # Connect RPC markdown 视图
```

## 7. 审计日志（考核要求「调用审计日志佐证」）

```bash
octobus logs                                # 查看 access.log（NDJSON）
octobus logs --capset dev                   # 按 capset 过滤
octobus logs --capset dev --instance calculator-test   # 按实例过滤
octobus logs --service calculator --limit 1000
octobus logs --capset dev --follow          # 实时跟随
```

---

## 最小闭环（打通三层链路时用）

```bash
# OctoBus 侧
octobus service import calculator ./examples/calculator-js
octobus instance create calculator-test --service calculator
octobus capset create dev --name DevAgent
octobus capset add-instance dev calculator-test
octobus catalog dev --all --json          # 确认方法已暴露

# 调用验证（Connect RPC）
curl -X POST http://127.0.0.1:9000/capsets/dev/connect/calculator-test/calculator.v1.CalculatorService/Add \
  -H 'Content-Type: application/json' -d '{"left":20,"right":22}'
```
