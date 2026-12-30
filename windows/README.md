# Windows 使用说明（命令版）

> 本文件夹**只包含命令与操作步骤**，不存放安装包、安装脚本、镜像或任何可执行原件；
> 安装所需文件由在线导航页在执行时自动下载、校验并解压。
>
> 在线导航页（含界面预览）：<https://www.soojoy.net/pt/>
> 开源仓库：<https://github.com/kai1537/soojoy-pt>

---

## 0. 打开 PowerShell

按 `Win + X`，选择「**终端**」或「**Windows PowerShell**」。

如需安装到 `C:\` 根目录或对所有用户生效，请右键「终端」→「**以管理员身份运行**」。

---

## 1. 一键安装 / 修复 / 卸载 / 启动（推荐）

主命令（HTTP，部分网络可能拦截）：

```powershell
irm c.soojoy.net/pt | iex
```

备用命令（HTTPS）：

```powershell
irm https://www.soojoy.net/pt/ | iex
```

出现菜单后输入编号并回车：

| 编号 | 操作 |
| --- | --- |
| `1` | 安装 / 修复 **轻量版**（免 Docker，约 218 MB，推荐先装） |
| `2` | 安装 / 修复 **全量版**（WSL2 + Docker，离线镜像约 181 MB，含完整 Kali） |
| `3` | 卸载 **轻量版**（默认保留报告与配置数据） |
| `4` | 卸载 **全量版**（默认先备份数据卷，再移除容器） |
| `5` | 启动 **轻量版** / 打开安装目录 |
| `6` | 启动 **全量版** / 打开安装目录 |
| `0` | 退出 |

默认地址与目录：

- 轻量版：<http://127.0.0.1:12160>，目录 `D:\SOOJOY_AIPENTEST\Light`
- 全量版：<http://127.0.0.1:8090>，目录 `D:\SOOJOY_AIPENTEST\Full`
- 安装根目录优先 `D:\SOOJOY_AIPENTEST`；D 盘不存在或剩余空间不足时改用 `C:\SOOJOY_AIPENTEST`，再不行用 `%LOCALAPPDATA%\Programs\SOOJOY_AIPENTEST`
- 桌面与开始菜单会生成「SOOJOY.AI 轻量版 / 全量版」快捷方式

> 全量版首次安装会自动引导启用 WSL2 / 虚拟机平台并安装 Docker Desktop；按提示重启电脑后，重新执行上面的命令并选 `2` 即可续跑。

---

## 2. 提示“禁止运行脚本”时

仅对当前 PowerShell 窗口放行，再执行安装：

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
irm https://www.soojoy.net/pt/ | iex
```

或用一条命令启动绕过策略的 PowerShell：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://www.soojoy.net/pt/ | iex"
```

---

## 3. 启动 / 停止 / 重启

### 轻量版

双击桌面「SOOJOY.AI 轻量版」快捷方式，或在导航菜单选 `5`；也可直接运行：

```powershell
& "D:\SOOJOY_AIPENTEST\Light\启动-轻量版.bat"
```

### 全量版（Docker Compose）

双击桌面「SOOJOY.AI 全量版」快捷方式，或在导航菜单选 `6`；命令行：

```powershell
cd D:\SOOJOY_AIPENTEST\Full
docker compose ps
docker compose logs -f orch
docker compose restart
docker compose stop
docker compose start
```

全量版容器为 `soojoy-pt-orch`、`soojoy-pt-kali`，数据卷为 `soojoy-full-data`。

> 轻量版与“源码 Docker 版”默认都使用 `12160` 端口，**不要同时启动**；全量版使用 `8090`。

---

## 4. 卸载与数据备份

### 轻量版

导航菜单选 `3`（默认保留 `Light\.data` 报告与配置）。

手动备份数据目录到桌面：

```powershell
Compress-Archive -Path "D:\SOOJOY_AIPENTEST\Light\.data\*" -DestinationPath "$env:USERPROFILE\Desktop\soojoy-light-data.zip" -Force
```

确认不再需要后彻底删除：

```powershell
Remove-Item -LiteralPath "D:\SOOJOY_AIPENTEST\Light" -Recurse -Force
```

### 全量版

导航菜单选 `4`：默认先导出 `data.tgz` 备份到 `D:\SOOJOY_AIPENTEST\数据备份\full-<时间戳>\`，再移除容器。

手动备份 Docker 数据卷（先确保 Docker Desktop 已启动）：

```powershell
$bak = "D:\SOOJOY_AIPENTEST\backup"
New-Item -ItemType Directory -Force -Path $bak | Out-Null
docker run --rm -v soojoy-full-data:/data -v "${bak}:/backup" alpine tar czf /backup/data.tgz -C /data .
```

仅停止并移除容器、保留数据卷：

```powershell
cd D:\SOOJOY_AIPENTEST\Full
docker compose down
```

彻底删除数据卷（**不可恢复，务必先备份**）：

```powershell
cd D:\SOOJOY_AIPENTEST\Full
docker compose down -v
docker volume rm soojoy-full-data
```

---

## 5. 源码方式部署（开发者 / 自建，端口 12160）

从 GitHub 拉取源码构建，与一键安装包相互独立，需自行安装 Docker Desktop + WSL2：

```powershell
git clone https://github.com/kai1537/soojoy-pt.git
cd soojoy-pt
docker compose up -d --build
```

也可双击仓库根目录的 `启动.bat`。启动后访问 <http://127.0.0.1:12160>。

常用命令：

```powershell
docker compose ps
docker compose logs -f orchestrator
docker compose restart
docker compose down
```

---

## 6. 常见问题命令

### 端口是否被占用（全量 `8090`，轻量 / 源码 `12160`）

```powershell
netstat -ano | findstr :8090
netstat -ano | findstr :12160
```

### 全量版 Docker / WSL2 状态

```powershell
wsl --status
wsl --update
docker version
docker info
```

### 安装包 SHA256 校验

```powershell
Get-FileHash "C:\path\to\installer.zip" -Algorithm SHA256
```

### 网络连通性

```powershell
Test-NetConnection c.soojoy.net -Port 80
Test-NetConnection www.soojoy.net -Port 443
```

### 忘记控制台登录密码

优先在已登录的会话中修改密码，或重新运行一键导航选 `1` / `2` 执行“修复”。

若完全无法登录，先备份数据再重置（轻量版数据在 `Light\.data`，全量版在 `soojoy-full-data` 卷）：

```powershell
# 轻量版：先列出数据目录中的密码 / 会话相关文件，确认后再处理
Get-ChildItem "D:\SOOJOY_AIPENTEST\Light\.data" -Force

# 全量版：进入编排容器排查
docker exec -it soojoy-pt-orch sh
```

> 不同版本密码与会话文件名可能不同，删除前请先备份；清空数据目录 / 数据卷会同时删除报告与配置。

---

## 7. 安全提醒

- 仅可对自有资产或已取得**书面授权**的目标使用；默认白名单仅允许回环地址。
- 不要把 `12160` / `8090` 端口直接映射到公网，仅限可信内网，或通过 VPN / 带认证的反向代理访问。
- 卸载、删除数据卷前先备份报告与配置；全量版删除数据卷不可恢复。
