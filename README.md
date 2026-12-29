# SOOJOY//PT · 容器化 AI 渗透测试控制台

终端式 Web 控制台：AI Agent 自动编排 + 容器化 Kali 执行环境 + 技能库 + 反弹 Shell + 九章客户报告。

- 当前版本：`20261227d325`
- 形态：两个 Docker 容器（`soojoy-pt-orch` 编排器 / `soojoy-pt-kali` 执行机）+ 一个 Docker 数据卷
- 前端：原生 HTML/CSS/JS，**无需构建**；后端：Python 3.12 + FastAPI

> ## ⚠️ 法律与授权声明（使用前必读）
>
> 本软件是**授权安全测试工具**，仅可用于：
>
> 1. 你自己拥有的系统、网站、设备；
> 2. 你已获得资产所有者**书面授权**的测试目标；
> 3. 合法的安全教学、实验与 CTF 环境。
>
> 未经授权对任何计算机系统进行扫描、入侵、爆破、漏洞利用、植入后门或获取数据，均可能违反《中华人民共和国网络安全法》《刑法》等法律法规，**由使用者自行承担全部法律责任**。作者不对任何滥用行为负责。
>
> 控制台默认白名单仅允许本机回环地址，主动扫描前请务必确认目标在 `ALLOWED_TARGETS` 白名单内且已获授权。

---

## 目录

- [功能特性](#功能特性)
- [架构与端口](#架构与端口)
- [环境要求](#环境要求)
- [快速开始（Windows）](#快速开始windows)
- [Linux / macOS 启动](#linux--macos-启动)
- [配置 AI 模型](#配置-ai-模型)
- [授权白名单与安全边界](#授权白名单与安全边界)
- [常用命令](#常用命令)
- [数据备份与恢复](#数据备份与恢复)
- [更新升级](#更新升级)
- [环境变量说明](#环境变量说明)
- [目录结构](#目录结构)
- [故障排查](#故障排查)
- [许可证](#许可证)

---

## 功能特性

- **终端式交互**：编号菜单可点击也可输序号，命令补全、历史记录、内联输入行、向导式参数收集。
- **AI 黑盒渗透**：标准 / 快速 / 深度档位，SQLi、XSS、SSRF、IDOR、RCE、弱口令、JWT 等技能定向；支持自定义打法与技能多选。
- **容器化 Kali**：精简 Kali 底座，扫描工具（nmap、ffuf、whatweb、sqlmap、hydra 等 50+）按需在容器内安装并持久化。
- **Web 终端**：浏览器内 PTY 终端，可直接在 Kali 容器中执行命令。
- **反弹 Shell**：多种 payload 生成、后台监听与会话管理（仅限授权目标）。
- **客户交付报告**：任务结束自动生成 Markdown / HTML 九章报告，包含漏洞复现、明文凭据与 Shell 信息；任务被停止也会保留已生成的报告。
- **任务观测**：实时事件流、工具调用过程、token 消耗与花费统计。
- **通知（可选）**：报告通过 SMTP 邮件发送；可选电话语音通知。
- **其他**：clock 锁屏、意见反馈、控制台内置在线更新、技能库管理。

---

## 架构与端口

```
浏览器  http://127.0.0.1:12160
              │  仅绑定宿主机回环地址
              ▼
   ┌──────────────────────┐   内网 ptnet (SSH 22)   ┌──────────────────────┐
   │ soojoy-pt-orch       │ ───────────────────────▶ │ soojoy-pt-kali       │
   │ FastAPI + AI Agent   │                         │ Kali + 扫描工具      │
   │ 端口 12161(容器内)    │                         │ SSH 22（不发布）      │
   └──────────────────────┘                         └──────────────────────┘
              └────────────── 共享数据卷 soojoy-pt-data ──────────────┘
```

| 项目 | 说明 |
| --- | --- |
| 访问地址 | <http://127.0.0.1:12160>（端口可在 `.env` 的 `WEB_PORT` 修改） |
| 端口绑定 | `127.0.0.1`，**默认不对外暴露**；Kali SSH 不映射到宿主机 |
| 数据卷 | `soojoy-pt-data`：任务、报告、运行时设置、锁屏密码、Kali 工具清单 |
| 容器名 | `soojoy-pt-orch`、`soojoy-pt-kali` |

---

## 环境要求

- **Docker Desktop**（Windows 10/11，需启用 WSL2 后端），或 Linux 上的 Docker Engine 24+ 与 Docker Compose v2；
- 内存建议 **4GB 以上**（Kali 按需安装工具时占用更高），磁盘预留 **10GB 以上**；
- 首次构建需要访问 Docker Hub、PyPI、Kali 软件源（`.env` 默认已配置清华镜像，国内网络可直接使用）；
- 一个 OpenAI 兼容的大模型 API Key（默认 DeepSeek；也可使用 Ollama 等本地模型）。

---

## 快速开始（Windows）

1. **安装并启动 Docker Desktop**，等待左下角状态变为 Running。

2. **获取代码**（任选一种）：

   ```powershell
   git clone https://github.com/你的用户名/soojoy-pt.git
   cd soojoy-pt
   ```

   或在 GitHub 仓库页点击 **Code → Download ZIP**，解压后进入目录。

   > 以上仅为**首次获取代码**；后续升级统一使用控制台「设置 → 系统更新」的在线更新，无需再执行 `git pull`（见[更新升级](#更新升级)）。

3. **创建配置文件**：双击目录中的 **`启动.bat`**。脚本会自动把 `.env.example` 复制为 `.env`，然后构建并启动容器。

   也可以手动执行：

   ```powershell
   copy .env.example .env
   notepad .env
   ```

4. **填写必要配置**（`.env`）：

   - `LLM_API_KEY`：你的 DeepSeek API Key（也可以先不填，启动后在网页「设置」里配置）；
   - `KALI_PASSWORD`：Kali 容器 root 密码，建议改成自己的强密码（仅 compose 内网使用）。

5. **启动**：

   ```powershell
   docker compose up -d --build
   ```

   首次构建需要数分钟（拉取基础镜像、安装 Python 依赖与 Kali 基础包）。

6. 浏览器打开 <http://127.0.0.1:12160>，按首次向导配置 AI 与锁屏密码即可使用。

> 首次使用时 Kali 工具会按需后台安装，可在「工具」页面查看安装进度；安装清单会持久化到数据卷，容器重建后自动重装。

---

## Linux / macOS 启动

```bash
cp .env.example .env
vi .env                 # 至少填写 LLM_API_KEY、修改 KALI_PASSWORD
docker compose up -d --build
docker compose logs -f orchestrator   # 看到 Uvicorn running 即成功
```

macOS 需安装 Docker Desktop；`host.docker.internal` 在 Docker Desktop 中可直接访问宿主机服务（如本机 Ollama）。

---

## 飞牛 fnOS 一键部署（NAS）

飞牛 fnOS 是 Debian 系 NAS 系统，自带 Docker 应用（含 Compose v2），无需制作专用应用包，按下面任一方式部署即可。

### 方式 A：SSH 一键脚本（推荐）

1. 在 fnOS「文件管理」把发行版 zip 上传到例如 `/vol1/1000/docker/`，右键解压，得到含 `docker-compose.yml`、`install.sh`、`app/`、`kali/`、`orchestrator/` 的目录。
2. 在 fnOS「控制面板 → 终端与 SNMP」开启 SSH，用电脑终端登录后执行：

   ```bash
   cd /vol1/1000/docker/soojoy-pt   # 换成你实际的解压路径
   bash install.sh
   ```

3. 按提示选择：是否允许局域网访问（NAS 上通常选 `y`）、数据是否放到当前目录 `./data`（推荐，便于文件管理与备份）。脚本会自动生成随机 `KALI_PASSWORD`、拉取基础镜像、构建并启动。
4. 完成后按脚本输出的地址访问，例如 `http://飞牛IP:12160`；首次进入按向导配置 AI Key 与锁屏密码。

> 脚本等价于：`cp .env.example .env`（改密码/绑定/数据目录）→ `docker compose build --pull` → `docker compose up -d` → 重启 orchestrator 加载最新 `app/`。

### 方式 B：fnOS Docker 界面 Compose

1. 先按方式 A 第 1 步上传并解压；建议先在 SSH 里跑一次 `bash install.sh` 生成 `.env`（也可手动 `cp .env.example .env` 并修改）。
2. 打开 fnOS「Docker → Compose / 编排 → 创建项目」，项目目录选择解压后的 `soojoy-pt` 文件夹，Compose 文件选其中的 `docker-compose.yml`，确认部署。
3. Compose 使用 `build:` 本地构建 `kali/`、`orchestrator/` 两个镜像，**必须保留完整目录结构**，不能只上传 `docker-compose.yml`。

### 局域网访问与安全（重要）

- 控制台 **d328 起首次打开必须设置登录密码**（登录门与 clock 锁屏统一，接口需登录会话），默认只绑定 `127.0.0.1`。要在局域网其他电脑访问，需在 `.env` 设 `WEB_BIND=0.0.0.0`（脚本会询问），且**仅限可信家庭/办公内网**；不要在路由器做端口映射、DMZ 或把 12160 暴露到公网。
- 更安全的远程访问：SSH 隧道 `ssh -L 12160:127.0.0.1:12160 用户名@飞牛IP`，或用 Tailscale/ZeroTier 组网，或在 fnOS 反向代理前加 HTTPS + 强认证。
- 基础镜像 `python:3.12-slim`、`kalilinux/kali-rolling` 来自 Docker Hub；若拉取超时，在 fnOS「Docker → 设置 → 镜像加速」配置可用的 registry mirror。apt/pip 已默认走清华源。
- 扫描工具（nmap、sqlmap、nuclei 等）首次使用时按需在 Kali 容器内安装，也可在网页「工具」页点「一键全量」预装；工具清单与报告都在数据卷（或 `./data`）。
- NAS 重启后容器因 `restart: unless-stopped` 自动拉起。

---

## 配置 AI 模型

支持任何 **OpenAI 兼容接口**，有两种配置方式，二选一即可：

**方式一：`.env` 文件（启动前）**

```ini
LLM_API_BASE=https://api.deepseek.com
LLM_API_KEY=sk-你的Key
LLM_MODEL=deepseek-flash
LLM_TIMEOUT=120
```

使用本地 Ollama 示例：

```ini
LLM_API_BASE=http://host.docker.internal:11434/v1
LLM_API_KEY=ollama
LLM_MODEL=qwen2.5:7b
```

**方式二：网页配置（启动后）**

进入控制台「设置 → AI 模型」，填写 Base URL、API Key、模型名，支持保存多个 provider 并切换。配置保存在数据卷中，不会进入镜像。

---

## 授权白名单与安全边界

- 默认 `ALLOWED_TARGETS=127.0.0.1,localhost,::1`，**只能对本机发起扫描**。
- 新增授权目标：编辑 `.env` 的 `ALLOWED_TARGETS`（逗号分隔，支持域名 / IP / CIDR），或在网页「设置 → 白名单」中动态添加。
- 白名单内目标视为已全权授权，执行时**不再逐项弹确认**；护栏仅硬拦截对本机环境的灾难性命令（如递归删除根目录、格式化磁盘等）。
- **d328 起控制台已有登录鉴权**：首次打开强制设置密码，登录会话与 clock 锁屏统一，未登录访问接口返回 401；但端口仍建议只绑定 `127.0.0.1`，局域网访问改 `0.0.0.0` 时仅限可信内网，请勿映射到公网。忘记密码可删除数据目录下的 `auth.json` 与 `sessions.json` 后重新设置。
- 如需局域网 / 远程访问，请自行在前面加 **HTTPS 反向代理 + 强认证（Basic Auth / SSO / VPN）+ 限流**，或使用 SSH 隧道：

  ```powershell
  # 仅本机通过 SSH 隧道访问远程主机上的控制台
  ssh -L 12160:127.0.0.1:12160 用户名@服务器地址
  ```

- Kali 容器拥有 `NET_RAW` / `NET_ADMIN` 能力（用于 SYN 扫描与部分网络操作），但不使用 privileged，SSH 端口不对外发布。

---

## 常用命令

以下命令均在项目根目录（`docker-compose.yml` 所在目录）执行。

| 操作 | 命令 |
| --- | --- |
| 构建并后台启动 | `docker compose up -d --build` |
| 查看编排器日志 | `docker compose logs -f orchestrator` |
| 查看 Kali 日志 | `docker compose logs -f kali` |
| 重启编排器（改完 `app/` 代码后） | `docker compose restart orchestrator` |
| 停止 | `docker compose stop` |
| 停止并删除容器（**保留数据卷**） | `docker compose down` |
| 停止并删除容器与数据卷（**清空全部数据，不可恢复**） | `docker compose down -v` |
| 进入 Kali 容器 | `docker compose exec kali bash` |
| 进入编排器容器 | `docker compose exec orchestrator bash` |
| 查看运行状态 | `docker compose ps` |

---

## 数据备份与恢复

所有任务、报告、运行时设置、锁屏密码与 Kali 工具清单都在 Docker 命名卷 **`soojoy-pt-data`** 中。

**备份（PowerShell，在项目目录执行）：**

```powershell
docker run --rm -v soojoy-pt-data:/data -v "${PWD}:/backup" alpine `
  tar czf /backup/soojoy-pt-data-backup.tgz -C / data
```

**备份（Linux / macOS）：**

```bash
docker run --rm -v soojoy-pt-data:/data -v "$PWD:/backup" alpine \
  tar czf /backup/soojoy-pt-data-backup.tgz -C / data
```

**恢复：**

```powershell
docker run --rm -v soojoy-pt-data:/data -v "${PWD}:/backup" alpine `
  sh -c "cd / && tar xzf /backup/soojoy-pt-data-backup.tgz"
```

恢复后执行 `docker compose restart`。

> 忘记锁屏密码时，因服务仅绑定本机，可删除数据卷内的 `auth.json` 后重新设置：
>
> ```powershell
> docker run --rm -v soojoy-pt-data:/data alpine rm -f /data/auth.json
> ```

---

## 更新升级

发行版**只保留控制台内置的在线更新**，日常升级不需要使用 Git 命令：

1. 打开控制台，进入 **「设置 → 系统更新」**；
2. 点击 **检查更新**，发现新版本后按提示下载并安装；
3. 更新器会先校验整包大小与 SHA-256、逐个校验文件哈希，再自动备份当前版本，随后替换 `app/` 目录并重启编排器；
4. 若更新失败，会自动回滚到更新前的备份，服务恢复到原版本。

备份与日志位于 `app/.update-backups/`（保留最近 10 份 `app-*.zip` 与更新日志），不会参与更新包替换。

**更新范围与限制：**

- 在线更新只覆盖 `app/` 目录（后端、前端、技能库），**不会改动 `.env`、Docker 数据卷、任务与报告**；
- 仅修改 `.env` 的 `WEB_PORT`（宿主机端口，如 `12160`）或 `WEB_BIND` **不影响在线更新**：更新走容器对外的 HTTPS 出站请求，且只替换 `app/`；容器内部固定监听 `12161`（由 `orchestrator/Dockerfile` 的 uvicorn 启动参数决定），compose 端口映射右侧必须与它一致。普通使用只改左侧宿主机端口即可；若要改内部端口，需同步修改 Dockerfile 的 `EXPOSE`/`CMD` 与 compose 映射并**重新构建镜像**（在线更新不覆盖 Dockerfile）。改完在 fnOS/Compose 界面重新部署（或 `docker compose up -d`）即可，数据与更新均不受影响；
- 如果 `docker-compose.yml`、`Dockerfile`、`requirements.txt`、`kali/` 等构建文件发生变化，在线更新无法覆盖，需要重新下载完整发行包，按[快速开始](#快速开始windows)重新执行 `docker compose up -d --build`；数据卷保留，任务、报告与配置不会丢失；
- 更新源已内置，默认指向作者维护的 `https://www.soojoy.net/pentest/pt-release/`，开箱即用；自建更新通道时，可在 `.env` 中设置 `PT_UPDATE_URL` 指向你自己的 `manifest.json` 所在目录。

---

## 环境变量说明

完整带注释模板见 [`.env.example`](.env.example)。

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `LLM_API_BASE` | `https://api.deepseek.com` | OpenAI 兼容接口地址 |
| `LLM_API_KEY` | 空 | API Key；也可在网页设置中配置 |
| `LLM_MODEL` | `deepseek-flash` | 模型名 |
| `LLM_TIMEOUT` | `120` | 单次请求超时（秒） |
| `KALI_HOST` / `KALI_PORT` / `KALI_USER` | `kali` / `22` / `root` | 编排器连接 Kali 的内网参数，一般不用改 |
| `KALI_PASSWORD` | 无（必填） | Kali 容器 root 密码，`.env.example` 提供占位值，**请修改** |
| `KALI_SSH_TIMEOUT` | `15` | SSH 连接超时（秒） |
| `WEB_PORT` | `12160` | 宿主机访问端口 |
| `WEB_BIND` | `127.0.0.1` | 宿主机绑定地址；`0.0.0.0` 允许局域网访问（d328 起需登录密码，仍仅限可信内网） |
| `DATA_VOLUME` | `pt-data` | `pt-data`=Docker 命名卷；`./data`=绑定当前目录，便于 NAS 文件管理/备份 |
| `TZ` | `Asia/Shanghai` | 容器时区（报告与日志时间） |
| `ALLOWED_TARGETS` | `127.0.0.1,localhost,::1` | 授权目标白名单，逗号分隔，支持 CIDR |
| `MAX_TURNS` | `20` | 单个 AI 任务最大轮次 |
| `MAX_TOOL_OUTPUT_CHARS` | `12000` | 工具输出截断字符数 |
| `TOOL_TIMEOUT` | `180` | 单次工具执行超时（秒） |
| `AGENT_TIMEOUT` | `1800` | 单个 AI 任务总超时（秒） |
| `BLOCK_DANGEROUS` | `1` | 本机灾难命令硬拦截开关 |
| `DATA_DIR` | `/data` | 容器内数据目录（挂载数据卷） |
| `APT_MIRROR` | 清华 Kali 源 | Kali apt 镜像地址 |
| `PIP_INDEX` | 清华 PyPI 源 | Python 包镜像地址 |
| `SITE_SMTP_HOST/PORT/USER/PASS/FROM` | 空 | 可选：报告邮件 SMTP 配置 |
| `SITE_TTS_APPID/TOKEN/VOICE` | 空 | 可选：电话语音通知配置 |
| `PT_UPDATE_URL` | 作者更新源 | 内置更新的 manifest 目录 |
| `PT_FEEDBACK_URL` | 作者反馈地址 | 意见反馈接收接口 |

---

## 目录结构

```text
soojoy-pt/
├─ app/                     # 编排器源码与前端（bind mount 进容器）
│  ├─ main.py               # FastAPI 路由与 SSE 事件流
│  ├─ agent.py              # AI Agent 循环与技能定向
│  ├─ runtime_settings.py   # 多 provider / 通知等运行时设置
│  ├─ scan.py               # 扫描任务编排
│  ├─ terminal.py           # Web 终端 PTY
│  ├─ kali.py               # Kali SSH / 工具安装
│  ├─ revshell.py           # 反弹 Shell payload 与监听
│  ├─ reporting.py          # 九章报告生成
│  ├─ notify.py             # 邮件 / 电话通知
│  ├─ feedback.py           # 意见反馈
│  ├─ guard.py              # 灾难命令护栏
│  ├─ auth_store.py         # 锁屏密码哈希存储（PBKDF2）
│  ├─ updater.py            # 内置在线更新
│  ├─ skills_lib.py         # 技能库加载
│  ├─ static/               # 控制台前端（原生 HTML/CSS/JS，无构建）
│  ├─ skills/               # 内置技能库（Markdown 指令 + 脚本）
│  └─ VERSION               # 当前版本号
├─ kali/
│  ├─ Dockerfile            # 精简 Kali 底座（SSH + 基础运行时）
│  └─ entrypoint-kali.sh    # sshd 启动 / 工具重装
├─ orchestrator/
│  ├─ Dockerfile            # 编排器镜像（Python 3.12）
│  └─ requirements.txt
├─ docker-compose.yml
├─ .env.example
├─ .dockerignore
├─ .gitignore
├─ .gitattributes
├─ 启动.bat                  # Windows 一键启动
├─ install.sh                # 飞牛 fnOS / Linux 一键部署
└─ README.md
```

---

## 故障排查

**1. 浏览器打不开 `http://127.0.0.1:12160`**

- 执行 `docker compose ps` 确认 `soojoy-pt-orch` 为 `running` / `healthy`；
- 执行 `docker compose logs --tail=100 orchestrator` 查看报错；
- 若提示端口被占用，修改 `.env` 中的 `WEB_PORT`（例如 `8091`）后重新 `docker compose up -d`。

**2. Kali 容器一直 unhealthy**

- 首次启动时 Kali 会后台安装工具，健康检查只依赖 SSH，通常 1 分钟内就绪；
- 查看日志：`docker compose logs --tail=100 kali`；
- 国内网络可确认 `.env` 的 `APT_MIRROR` 可访问；修改后需 `docker compose up -d --build kali` 重建。

**3. AI 任务报 401 / 余额不足 / 连接超时**

- 在「设置 → AI 模型」检查 Base URL、API Key、模型名，使用页面的测试连接功能；
- 本地模型需确认容器能访问宿主机：Docker Desktop 用 `host.docker.internal`；
- 超时可适当调大 `LLM_TIMEOUT` 与 `AGENT_TIMEOUT`。

**4. 构建很慢或 pip / apt 失败**

- `.env` 默认使用清华镜像；如在海外网络，可改为官方源：
  `APT_MIRROR=http://http.kali.org/kali`、`PIP_INDEX=https://pypi.org/simple`；
- Windows 确认 Docker Desktop 使用 WSL2 后端，且 WSL 内存充足。

**5. 忘记锁屏密码**

见[数据备份与恢复](#数据备份与恢复)中的 `auth.json` 删除命令。

**6. 想在局域网其他电脑访问**

**不要**把端口直接暴露到公网——即使 d328 起已有登录密码，也可能被爆破或存在未知漏洞。远程访问请使用 SSH 隧道、VPN，或在前置反向代理上配置 HTTPS 与强认证后再暴露。

---

## 许可证

本项目基于 [MIT License](LICENSE) 开源。

`app/skills/` 中移植自社区项目的技能内容，其版权与许可归原作者所有；如相关权利人认为内容侵权，请联系维护者移除。

**再次提醒：请仅在授权范围内使用本工具。**
