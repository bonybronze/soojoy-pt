#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

c_green=$'\033[32m'; c_yellow=$'\033[33m'; c_red=$'\033[31m'; c_reset=$'\033[0m'
info() { echo "${c_green}[INFO]${c_reset} $*"; }
warn() { echo "${c_yellow}[WARN]${c_reset} $*"; }
err()  { echo "${c_red}[ERROR]${c_reset} $*" >&2; }

if ! command -v docker >/dev/null 2>&1; then
  err "未检测到 docker。请先在飞牛「应用中心」安装 Docker（或 Docker Engine），再运行本脚本。"
  exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
  err "需要 Docker Compose v2（docker compose 子命令）。请在飞牛 Docker 应用中升级到较新版本。"
  exit 1
fi

if [ ! -f .env ]; then
  info "首次部署，正在从 .env.example 生成 .env ..."
  cp .env.example .env

  KP="$(openssl rand -hex 16 2>/dev/null || true)"
  if [ -z "$KP" ]; then
    KP="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  fi
  sed -i "s|^KALI_PASSWORD=.*|KALI_PASSWORD=${KP}|" .env

  echo
  read -r -p "是否允许局域网其他设备（如你的电脑）访问控制台？[y/N] " ans || ans=N
  if [[ "${ans:-N}" =~ ^[Yy]$ ]]; then
    sed -i 's|^WEB_BIND=.*|WEB_BIND=0.0.0.0|' .env
    warn "已绑定 0.0.0.0：首次打开需设置控制台登录密码，但仍仅限可信家庭/办公内网，切勿做公网端口映射或 DMZ。"
  else
    sed -i 's|^WEB_BIND=.*|WEB_BIND=127.0.0.1|' .env
    info "仅本机可访问；从其他电脑访问请用 SSH 隧道（见 README「飞牛 fnOS 一键部署」）。"
  fi

  echo
  read -r -p "数据保存到当前目录 ./data（推荐 NAS，便于文件管理与备份）？[Y/n] " dataans || dataans=Y
  if [[ "${dataans:-Y}" =~ ^[Nn]$ ]]; then
    sed -i 's|^DATA_VOLUME=.*|DATA_VOLUME=pt-data|' .env
    info "使用 Docker 命名卷 soojoy-pt-data。"
  else
    sed -i 's|^DATA_VOLUME=.*|DATA_VOLUME=./data|' .env
    mkdir -p data
    info "数据将保存在：$(pwd)/data"
  fi

  echo
  info "可稍后编辑 .env 填写 LLM_API_KEY；也可以启动后在网页「设置 → AI 模型」里配置。"
else
  info "检测到已有 .env，跳过初始化。"
fi

info "拉取基础镜像并构建（首次较慢：Python 依赖 + Kali 基础包，默认走国内源）..."
docker compose build --pull

info "启动容器 ..."
docker compose up -d

info "重启编排器以加载最新 app/ 代码 ..."
docker compose restart orchestrator >/dev/null 2>&1 || true

PORT="$(grep -E '^WEB_PORT=' .env | cut -d= -f2 | tr -d '[:space:]' || true)"
PORT="${PORT:-12160}"
BIND="$(grep -E '^WEB_BIND=' .env | cut -d= -f2 | tr -d '[:space:]' || true)"
BIND="${BIND:-127.0.0.1}"

info "等待编排器就绪（最多约 2 分钟）..."
ok=0
for _ in $(seq 1 60); do
  if curl -fsS -o /dev/null "http://127.0.0.1:${PORT}/" 2>/dev/null; then
    ok=1; break
  fi
  sleep 2
done

LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
if [ "$ok" = "1" ]; then
  echo "${c_green}================ 部署完成 ================${c_reset}"
  echo "本机访问 : http://127.0.0.1:${PORT}"
  if [ "$BIND" = "0.0.0.0" ] && [ -n "$LAN_IP" ]; then
    echo "局域网   : http://${LAN_IP}:${PORT}"
  fi
  echo "查看日志 : docker compose logs -f orchestrator"
  echo "停止服务 : docker compose stop"
  echo "更新代码 : 重新解压新版后执行 docker compose up -d --build && docker compose restart orchestrator"
  echo "=========================================="
else
  warn "编排器在 2 分钟内未响应，可能仍在初始化。请查看日志："
  echo "    docker compose logs --tail=100 orchestrator"
fi
