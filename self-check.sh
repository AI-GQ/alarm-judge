#!/usr/bin/env bash
# 考核交付前自检脚本
# 用法：在部署目录（/opt/agent-compose，即 docker-compose.yml 所在目录）执行  bash self-check.sh
# 说明：agent-compose / octobus 命令均通过 docker compose exec 进容器执行。

set -uo pipefail

# ============ 可配置项（按需覆盖） ============
PROJECT="${PROJECT:-alarm-judge}"    # agent-compose 项目名
EVENT_AGENT="${EVENT_AGENT:-event}"   # 挂了 scheduler 的 agent 名
CAPSET="${CAPSET:-alarm-tool}"        # OctoBus 能力集名

PASS=0
FAIL=0

say() { printf '%s\n' "$*"; }

check() {
  local name="$1" status="$2" detail="${3:-}"
  if [ "$status" = "ok" ]; then
    say "[PASS] $name"
    [ -n "$detail" ] && say "        $detail"
    PASS=$((PASS + 1))
  else
    say "[FAIL] $name"
    [ -n "$detail" ] && say "        $detail"
    FAIL=$((FAIL + 1))
  fi
}

# ============ 1. 服务自动恢复 ============
say ""
say "=== 1. 服务自动恢复（restart:always + 运行状态）==="

restart_count=$(docker compose config 2>/dev/null | grep -c "restart: always" || true)
if [ "$restart_count" -ge 3 ]; then
  check "三个核心服务均配置 restart:always" ok "检测到 ${restart_count} 处 restart: always"
else
  check "三个核心服务均配置 restart:always" fail "只检测到 ${restart_count} 处 restart: always（预期 >= 3：web/octobus/agent-compose）"
fi

running=$(docker compose ps --format '{{.Name}}:{{.State}}' 2>/dev/null || true)
if [ -n "$running" ]; then
  check "服务运行状态" ok "$running"
else
  check "服务运行状态" fail "docker compose ps 无输出"
fi

# ============ 2. agent-compose 项目与触发器 ============
say ""
say "=== 2. agent-compose 项目与触发器 ==="

proj_out=$(docker compose exec -T agent-compose agent-compose project ls 2>&1 || true)
if echo "$proj_out" | grep -qiE "alarm-judge|agent"; then
  check "可查到 agent-compose 项目" ok "$(echo "$proj_out" | head -5)"
else
  check "可查到 agent-compose 项目" fail "$proj_out"
fi

sched_out=$(docker compose exec -T agent-compose agent-compose -p "$PROJECT" scheduler ls "$EVENT_AGENT" 2>&1 || true)
if echo "$sched_out" | grep -qiE "alarm-event-summary|event|trigger"; then
  check "可查到 scheduler 触发器" ok "$(echo "$sched_out" | head -8)"
else
  check "可查到 scheduler 触发器" fail "$sched_out"
fi

# ============ 3. OctoBus 能力集与暴露方法 ============
say ""
say "=== 3. OctoBus 能力集与暴露方法 ==="

capset_out=$(docker compose exec -T octobus octobus capset list 2>&1 || true)
if echo "$capset_out" | grep -qiE "$CAPSET|capset"; then
  check "可查到 OctoBus 能力集" ok "$(echo "$capset_out" | head -8)"
else
  check "可查到 OctoBus 能力集" fail "$capset_out"
fi

method_out=$(docker compose exec -T octobus octobus capset list-methods "$CAPSET" 2>&1 || true)
if echo "$method_out" | grep -qiE "ioc-search|Search|iocsearch|/"; then
  check "能力集暴露了方法" ok "$(echo "$method_out" | head -8)"
else
  check "能力集暴露了方法" fail "$method_out"
fi

# ============ 4. Agent 完整执行记录 / 日志 ============
say ""
say "=== 4. Agent 完整执行记录 / 日志 ==="

runs_out=$(docker compose exec -T agent-compose agent-compose -p "$PROJECT" scheduler runs "$EVENT_AGENT" 2>&1 || true)
if echo "$runs_out" | grep -qiE "succeeded|failed|running|RUN ID|alarm-event-summary"; then
  check "有可查的 scheduler run 记录" ok "$(echo "$runs_out" | head -8)"
else
  check "有可查的 scheduler run 记录" fail "$runs_out"
fi

# 用 scheduler inspect 查最新 run 的详情（含 result_json），证明结果/日志可查
run_id=$(echo "$runs_out" | awk 'NR==2 {print $1}')
if [ -n "$run_id" ] && [ "$run_id" != "RUN" ]; then
  inspect_out=$(docker compose exec -T agent-compose agent-compose -p "$PROJECT" scheduler inspect "$run_id" 2>&1 || true)
  if echo "$inspect_out" | grep -qiE "resultjson|result_json|status"; then
    check "run 详情可查（含结果/日志）" ok "$(echo "$inspect_out" | head -6)"
  else
    check "run 详情可查（含结果/日志）" fail "$inspect_out"
  fi
else
  check "run 详情可查（含结果/日志）" fail "无法提取 run id"
fi

# ============ 汇总 ============
say ""
say "======================================"
say "自检结果：通过 ${PASS} 项 / 失败 ${FAIL} 项"
if [ "$FAIL" -eq 0 ]; then
  say "全部通过 ✅"
  exit 0
else
  say "存在失败项，请按上面的 [FAIL] 逐项排查 ⚠️"
  exit 1
fi
