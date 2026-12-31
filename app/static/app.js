/* SOOJOY//PT 前端：左导航多视图 + 配置向导/多AI/白名单 + 一键扫描 SSE + 任务/工具/报告。
   原生 JS，无构建；视觉 token 与 https://www.soojoy.net/ 对齐。 */
"use strict";

const $ = (id) => document.getElementById(id);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const STATUS_CN = {
  queued: "排队中", running: "运行中", done: "已完成",
  error: "错误", stopped: "已停止", blocked: "已拦截",
};
const VIEW_TITLES = {
  terminal: "终端工作台", dash: "仪表盘", scan: "自动渗透测试", tasks: "任务中心", ask: "AI 助手",
  tools: "Kali 工具库", proxy: "网络代理 / VPN", wifi: "WiFi 审计", reports: "报告中心", followup: "二次渗透", help: "使用说明", settings: "设置", intranet: "内网横向渗透测试", hosts: "维护列表",
  "notify-mail": "邮件通知", "notify-call": "电话通知", update: "系统更新", feedback: "意见反馈",
};

const state = {
  cfg: null,
  tasks: [],
  scanDepth: "standard",
  scanTid: null,
  scanRunning: false,
  scanStepState: {},
  scanStepSub: {},
  taskId: null,
  es: null,
  streamTerm: null,
  jobTimer: null,
};

/* ---------------- 工具函数 ---------------- */
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}
function fmtTime(ts) {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString("zh-CN", { hour12: false, month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}
function fmtClock() {
  return new Date().toLocaleTimeString("zh-CN", { hour12: false });
}
function fmtDuration(sec) {
  if (sec == null || isNaN(sec)) return "-";
  if (sec < 60) return sec.toFixed(0) + "s";
  const m = Math.floor(sec / 60), s = Math.floor(sec % 60);
  return `${m}m${s}s`;
}
function fmtSize(n) {
  if (n == null) return "-";
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / 1024 / 1024).toFixed(2) + " MB";
}
function fmtNum(n) { return (Number(n) || 0).toLocaleString("en-US"); }
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text != null) node.textContent = text;
  return node;
}
async function api(path, opts = {}) {
  const init = { credentials: "same-origin", headers: { "Content-Type": "application/json" }, ...opts };
  const r = await fetch(path, init);
  let data = null;
  try { data = await r.json(); } catch { /* 非 JSON */ }
  if (!r.ok) {
    const msg = (data && (data.error || data.detail || data.message)) || ("HTTP " + r.status);
    const e = new Error(msg);
    e.status = r.status; e.data = data;
    // 会话失效：统一回到登录门（认证接口自身的 401 不重复触发）。
    if (r.status === 401 && !/^\/api\/auth\//.test(path) && typeof Lock !== "undefined") {
      try { Lock.handleExpired(); } catch { /* noop */ }
      // 登录门 z-index 低于强制遮罩，先让开，重登后由 ForceGate 重新判定。
      try { if (typeof ForceGate !== "undefined") ForceGate.dismissForAuth(); } catch { /* noop */ }
    }
    // 远端强制更新门禁（d332）：后端对非白名单 /api/* 返回 426。
    if (r.status === 426 && data && data.force_required && typeof ForceGate !== "undefined") {
      try { ForceGate.show(data.force || {}); } catch { /* noop */ }
    }
    throw e;
  }
  return data;
}

// 白名单智能扩展（参考 add-target.py）：子域用 .根域 通配、旁站用解析 IP 的 /24。
async function expandAllowlist(target, opts = {}) {
  const r = await api("/api/allowlist/expand", {
    method: "POST",
    body: JSON.stringify({
      target: typeof target === "string" ? target : (target || []).join("\n"),
      subdomains: opts.subdomains !== false,
      c_segment: opts.c_segment !== false,
    }),
  });
  if (Array.isArray(r.allowlist) && typeof state !== "undefined" && state.cfg) {
    state.cfg.settings.allowlist = r.allowlist;
    applyConfig(state.cfg, false);
  }
  return r;
}

function renderAllowExpandResult(el, r) {
  const lines = [];
  if (r.added && r.added.length) lines.push("✅ 新增 " + r.added.length + " 项：" + r.added.join("、"));
  else lines.push("ℹ️ 没有新增：目标及其关联范围已在白名单内。");
  if (r.skipped && r.skipped.length) lines.push("已被现有条目覆盖：" + r.skipped.join("、"));
  if (r.resolved && Object.keys(r.resolved).length) {
    lines.push("解析：" + Object.entries(r.resolved)
      .map(([h, ips]) => h + " → " + ips.join(", ")).join("；"));
  }
  (r.warnings || []).forEach((w) => lines.push("⚠️ " + w));
  (r.notes || []).forEach((n) => lines.push("· " + n));
  (r.blocked || []).forEach((b) => lines.push("⛔ " + b.reason));
  el.textContent = lines.join("\n");
  el.hidden = false;
  const hardBlocked = r.blocked && r.blocked.length && !(r.added && r.added.length);
  el.className = "aq-result " + (hardBlocked ? "err" : ((r.warnings && r.warnings.length) ? "warn" : "ok"));
}
function toast(msg, type = "ok", ttl = 3800) {
  const wrap = $("toast-wrap");
  const t = el("div", "toast " + type, msg);
  wrap.appendChild(t);
  setTimeout(() => { t.style.opacity = "0"; t.style.transition = "opacity .3s"; setTimeout(() => t.remove(), 320); }, ttl);
}

/* ================= d348 网络代理 / VPN 虚拟专网 ================= */
const ProxyView = {
  _inited: false,
  _formFilled: false,
  _timer: null,
  _cfg: null,
  _vpnType: "wireguard",
  _esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => (
      { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
    ));
  },

  init() {
    if (this._inited) return;
    this._inited = true;
    this._bind();
    this.load();
    this._timer = setInterval(() => {
      if (state.view === "proxy") this.load({ silent: true });
      else this.refreshDot();
    }, 20000);
  },
  open() { renderOverlay("proxy"); this.init(); },

  async load(opts = {}) {
    try {
      const [d, v] = await Promise.all([
        api("/api/proxy"),
        api("/api/vpn/status").catch(() => null),
      ]);
      this._cfg = d.config;
      if (!this._formFilled) { this.fillForm(d.config); this._formFilled = true; }
      this.renderLive(d);
      if (v) this.renderVpn(v);
    } catch (e) {
      if (!opts.silent) toast("代理状态加载失败：" + e.message, "err");
    }
  },

  async refreshDot() {
    try {
      const d = await api("/api/proxy");
      this._dot(d.state);
    } catch { /* 未登录或离线时忽略 */ }
  },
  _dot(s) {
    const dot = $("nav-dot-proxy");
    if (!dot) return;
    const warn = s && (s.degraded || s.blocked || (s.healthy === false && this._cfg && this._cfg.mode === "proxy"));
    dot.hidden = !warn;
    dot.style.background = s && s.blocked ? "var(--red)" : "var(--amber)";
  },

  fillForm(c) {
    const m = c.manual || {};
    $("px-m-scheme").value = m.scheme || "http";
    $("px-m-host").value = m.host || "";
    $("px-m-port").value = m.port || "";
    $("px-m-user").value = m.username || "";
    $("px-m-pass").value = "";
    $("px-m-pass").placeholder = m.has_password ? "已保存密码；留空表示不修改" : "密码（可选）";

    const f = c.free || {};
    $("px-f-enabled").checked = !!f.enabled;
    $("px-f-auto").checked = !!f.auto_refresh;
    $("px-f-interval").value = f.interval_min || 30;
    $("px-f-timeout").value = f.timeout_s || 6;
    $("px-f-max").value = f.max_candidates || 120;
    $("px-f-custom").value = (f.custom_sources || []).join("\n");

    $("px-strict").checked = !!c.strict;
    $("px-kali").checked = c.kali_inject !== false;
    $("px-nmap").checked = c.nmap_tcp_fallback !== false;
    $("px-pc").checked = !!c.proxychains;
  },

  renderLive(d) {
    const c = d.config, s = d.state || {};
    this._dot(s);

    // 模式分段
    document.querySelectorAll("#px-mode-seg button").forEach((b) => {
      b.classList.toggle("active", b.dataset.mode === c.mode);
    });

    // 状态徽标 + 横幅
    const health = $("px-health");
    const banner = $("px-banner");
    let cls = "badge", txt = "未知", bcls = "", btxt = "";
    if (c.mode === "direct") {
      cls += " green"; txt = "直连 · 真实 IP";
    } else if (s.blocked) {
      cls += " red"; txt = "严格模式 · 已断网"; bcls = "err";
      btxt = "⛔ " + (s.reason || "代理失效，kill-switch 已阻断全部外部出网，未使用真实 IP。");
    } else if (s.degraded) {
      cls += " amber"; txt = "已降级 · 真实 IP"; bcls = "warn";
      btxt = "⚠️ " + (s.reason || "代理失效，已自动回退到真实出口 IP（fail-open）。");
    } else if (s.healthy === true) {
      cls += " green"; txt = "代理生效"; bcls = "ok";
      btxt = "✅ " + (s.reason || "代理出口与真实出口不同，流量已走代理。");
    } else if (s.healthy === false) {
      cls += " red"; txt = "代理异常"; bcls = "err";
      btxt = "⛔ " + (s.reason || "代理连接失败。");
    } else {
      cls += " amber"; txt = "检测中…";
    }
    health.className = cls; health.textContent = txt;
    if (btxt) { banner.className = "px-banner " + bcls; banner.textContent = btxt; banner.hidden = false; }
    else { banner.hidden = true; banner.textContent = ""; }
    $("px-reason").textContent = s.reason || "";

    // IP
    $("px-direct-ip").textContent = s.direct_ip || "—";
    $("px-proxy-ip").textContent = c.mode === "proxy" ? (s.proxy_ip || s.exit_ip || "—") : "（直连）";
    const meta = [s.country, s.isp, s.latency_ms ? s.latency_ms + " ms" : ""].filter(Boolean).join(" · ");
    $("px-direct-meta").textContent = c.mode === "direct" ? meta : "";
    $("px-proxy-meta").textContent = c.mode === "proxy" ? meta : "";

    // 免费源进度 + 列表
    const rf = s.refresh || {};
    const prog = $("px-free-progress");
    if (rf.running) {
      prog.hidden = false;
      $("px-free-msg").textContent = rf.progress || "校验中…";
      const bar = $("px-free-bar");
      bar.style.width = rf.total ? Math.max(6, Math.round((rf.tested / rf.total) * 100)) + "%" : "18%";
      $("px-btn-refresh").disabled = true;
    } else {
      prog.hidden = !(rf.finished_at && rf.progress);
      if (rf.finished_at) $("px-free-msg").textContent = rf.progress || "";
      $("px-free-bar").style.width = "100%";
      $("px-btn-refresh").disabled = false;
    }
    this.renderPool(rf.items || [], c);

    // proxychains 提示
    const pcHint = $("px-pc-hint");
    if (s.proxychains_ready) pcHint.innerHTML = '<span class="green">✅ proxychains4 已在 Kali 安装并下发当前代理，TCP 工具将透明包装。</span>';
    else if (s.proxychains_installed) pcHint.textContent = "proxychains4 已安装，但尚未下发当前代理配置，点上方按钮重新下发。";
    else pcHint.textContent = "未安装 proxychains4；不安装也能用环境变量覆盖 curl/ffuf/sqlmap 等 HTTP 工具。";
  },

  renderPool(items, c) {
    const tb = $("px-free-tbody");
    if (!items.length) {
      tb.innerHTML = '<tr><td colspan="6" class="dim small">暂无可用节点。点“立即拉取并校验”，或在下方填写自定义源；免费代理存活率低，可多次刷新。</td></tr>';
      return;
    }
    const cur = (c.selected && c.selected.url) || "";
    tb.innerHTML = items.map((it) => {
      const active = it.url === cur;
      const loc = [it.country, it.isp].filter(Boolean).join(" · ");
      return `<tr>
        <td><span class="badge">${this._esc((it.scheme || "http").toUpperCase())}</span></td>
        <td class="mono px-addr">${this._esc(it.label || it.url)}</td>
        <td class="mono">${this._esc(it.exit_ip || "")}</td>
        <td class="px-loc">${this._esc(loc)}</td>
        <td class="mono">${it.latency_ms ? it.latency_ms + " ms" : "-"}</td>
        <td>${active
          ? '<button class="btn mini" type="button" disabled>使用中</button>'
          : `<button class="btn mini primary" type="button" data-select="${this._esc(it.url)}" data-label="${this._esc(it.label || "")}">选用</button>`}</td>
      </tr>`;
    }).join("");
  },

  _bind() {
    const on = (id, ev, fn) => { const n = $(id); if (n) n.addEventListener(ev, fn); };
    document.querySelectorAll("#px-mode-seg button").forEach((b) => {
      b.addEventListener("click", () => this.setMode(b.dataset.mode));
    });
    on("px-btn-check", "click", () => this.checkNow());
    on("px-btn-test-manual", "click", () => this.testManual());
    on("px-btn-save-manual", "click", () => this.saveManual());
    on("px-btn-refresh", "click", () => this.refreshFree());
    on("px-btn-save-free", "click", () => this.saveFree());
    on("px-btn-save-adv", "click", () => this.saveAdv());
    on("px-btn-pc", "click", () => this.setupProxychains());
    $("px-free-tbody").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-select]");
      if (b) this.selectUrl(b.dataset.select, b.dataset.label || "");
    });

    // VPN
    document.querySelectorAll("#vpn-type-seg button").forEach((b) => {
      b.addEventListener("click", () => this.setVpnType(b.dataset.vtype));
    });
    on("vpn-btn-save", "click", () => this.saveVpn());
    on("vpn-btn-connect", "click", () => this.connectVpn());
    on("vpn-btn-disconnect", "click", () => this.disconnectVpn());
    on("vpn-btn-install", "click", () => this.installVpn());
    on("vpn-btn-reveal", "click", () => this.revealVpn());
    on("vpn-file", "change", (e) => this.handleVpnFile(e));
    on("vpn-egress", "change", (e) => this.toggleEgress(e.target.checked));
  },

  /* ---------- 代理操作 ---------- */
  async setMode(mode, terminal = false) {
    try {
      const d = await api("/api/proxy/mode", { method: "POST", body: JSON.stringify({ mode }) });
      toast(mode === "proxy" ? "已切换到全局代理" : "已切换为真实出口直连", "ok");
      this._formFilled = false; this.fillForm(d.config); this.renderLive(d);
      if (terminal) TCM.kv([["模式", mode === "proxy" ? "全局代理" : "真实 IP 直连"], ["出口", d.state.exit_ip || d.state.direct_ip || "-"], ["状态", d.state.reason || ""]]);
    } catch (e) { toast(e.message, "err"); if (terminal) TCM.err(e.message); }
  },

  async checkNow() {
    const btn = $("px-btn-check"); btn.disabled = true; btn.textContent = "检测中…";
    try {
      const d = await api("/api/proxy/check", { method: "POST" });
      this.renderLive(d);
      toast(d.state.healthy ? "代理出口校验通过" : (d.state.reason || "校验未通过"), d.state.healthy ? "ok" : "err", 5000);
    } catch (e) { toast(e.message, "err"); }
    finally { btn.disabled = false; btn.textContent = "立即检测出口"; }
  },

  _manualBody() {
    return {
      scheme: $("px-m-scheme").value,
      host: $("px-m-host").value.trim(),
      port: $("px-m-port").value.trim(),
      username: $("px-m-user").value.trim(),
      password: $("px-m-pass").value,
    };
  },

  async testManual() {
    const hint = $("px-manual-hint"); const err = $("px-manual-err");
    err.textContent = ""; hint.textContent = "测试中…"; hint.className = "hint";
    try {
      const r = await api("/api/proxy/test", { method: "POST", body: JSON.stringify({ manual: this._manualBody() }) });
      if (r.ok) { hint.innerHTML = `<span class="green">✅ 代理可用：出口 IP <b class="mono">${this._esc(r.ip)}</b>${r.country ? "（" + this._esc(r.country) + "）" : ""}，延迟 ${r.latency_ms} ms。</span>`; }
      else { hint.innerHTML = `<span class="red">❌ ${this._esc(r.error || "连接失败")}</span>`; }
    } catch (e) { err.textContent = e.message; hint.textContent = ""; }
  },

  async saveManual() {
    const err = $("px-manual-err"); err.textContent = "";
    const m = this._manualBody();
    if (!m.host) { err.textContent = "请填写代理主机 / IP"; return; }
    if (!/^\d{1,5}$/.test(m.port) || +m.port < 1 || +m.port > 65535) { err.textContent = "端口必须是 1-65535 的数字"; return; }
    try {
      const d = await api("/api/proxy/config", { method: "PUT", body: JSON.stringify({ source: "manual", mode: "proxy", manual: m }) });
      toast("手动代理已保存并启用", "ok");
      this._formFilled = false; this.fillForm(d.config); this.renderLive(d);
    } catch (e) { err.textContent = e.message; }
  },

  async refreshFree() {
    try {
      await api("/api/proxy/refresh-free", { method: "POST" });
      toast("已开始拉取并校验免费代理，可在列表查看进度", "ok");
      this.load({ silent: true });
      clearInterval(this._refreshTimer);
      let n = 0;
      this._refreshTimer = setInterval(async () => {
        n++;
        const d = await api("/api/proxy").catch(() => null);
        if (d) this.renderLive(d);
        const running = d && d.state.refresh && d.state.refresh.running;
        if (!running || n > 45) { clearInterval(this._refreshTimer); this.load({ silent: true }); }
      }, 2000);
    } catch (e) { toast(e.message, "err"); }
  },

  async saveFree() {
    const body = {
      free: {
        enabled: $("px-f-enabled").checked,
        auto_refresh: $("px-f-auto").checked,
        interval_min: +$("px-f-interval").value || 30,
        timeout_s: +$("px-f-timeout").value || 6,
        max_candidates: +$("px-f-max").value || 120,
        custom_sources: $("px-f-custom").value.split("\n").map((x) => x.trim()).filter(Boolean),
      },
    };
    try {
      const d = await api("/api/proxy/config", { method: "PUT", body: JSON.stringify(body) });
      toast("免费源设置已保存", "ok"); this.renderLive(d);
    } catch (e) { toast(e.message, "err"); }
  },

  async saveAdv() {
    const body = {
      strict: $("px-strict").checked,
      kali_inject: $("px-kali").checked,
      nmap_tcp_fallback: $("px-nmap").checked,
      proxychains: $("px-pc").checked,
    };
    try {
      const d = await api("/api/proxy/config", { method: "PUT", body: JSON.stringify(body) });
      toast("高级设置已保存", "ok"); this.renderLive(d);
    } catch (e) { toast(e.message, "err"); }
  },

  async setupProxychains() {
    const hint = $("px-pc-hint"); hint.textContent = "正在 Kali 安装 proxychains4 并下发配置，可能需要 1-3 分钟…";
    try {
      const r = await api("/api/proxy/kali-proxychains", { method: "POST", body: JSON.stringify({ install: true }) });
      if (r.ok) { hint.innerHTML = '<span class="green">✅ 完成。Kali 出口测试：</span><pre class="px-log">' + this._esc(r.test || "(无输出)") + "</pre>"; }
      else { hint.innerHTML = '<span class="red">❌ ' + this._esc(r.error || "失败") + "</span><pre class=\"px-log\">" + this._esc((r.logs || []).join("\n")) + "</pre>"; }
      this.load({ silent: true });
    } catch (e) { hint.innerHTML = '<span class="red">❌ ' + this._esc(e.message) + "</span>"; }
  },

  async selectUrl(url, label) {
    try {
      const d = await api("/api/proxy/select", { method: "POST", body: JSON.stringify({ url, label }) });
      toast("已选用该代理并切换全局出口", "ok");
      this.renderLive(d);
    } catch (e) { toast(e.message, "err"); }
  },

  /* ---------- VPN ---------- */
  setVpnType(t) {
    this._vpnType = t;
    document.querySelectorAll("#vpn-type-seg button").forEach((b) => b.classList.toggle("active", b.dataset.vtype === t));
    $("vpn-ovpn-auth").hidden = t !== "openvpn";
    $("vpn-conf").placeholder = t === "wireguard"
      ? "粘贴完整 WireGuard 配置，例如：\n[Interface]\nPrivateKey = ...\nAddress = 10.8.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = ...\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0"
      : "粘贴完整 OpenVPN 配置（client.ovpn），例如：\nclient\ndev tun\nproto udp\nremote 203.0.113.10 1194\n...\n# 若配置含 auth-user-pass，可在下方填账号密码";
  },

  async renderVpn(v) {
    if (!v) return;
    const c = v.config || {};
    this.setVpnType(c.type || "wireguard");
    $("vpn-auto").checked = !!c.auto_connect;
    const egChk = $("vpn-egress");
    if (egChk) egChk.checked = !!c.egress_orch;
    this.renderEgress(v.egress, c.egress_orch);
    if (c.type === "openvpn") {
      $("vpn-user").value = c.username || "";
      $("vpn-pass").value = "";
      $("vpn-pass").placeholder = c.has_password ? "已保存密码；留空不修改" : "密码（可选）";
    }
    const health = $("vpn-health");
    const reason = $("vpn-reason");
    const env = $("vpn-env");
    const log = $("vpn-log");
    if (v.active) { health.className = "badge green"; health.textContent = "VPN 已连接"; }
    else if (v.phase === "connecting") { health.className = "badge amber"; health.textContent = "连接中…"; }
    else { health.className = "badge"; health.textContent = "未连接"; }
    reason.textContent = v.reason || "";
    $("vpn-exit-ip").textContent = v.exit_ip || "—";
    if (log) {
      const txt = (v.logs || []).slice(-30).join("\n");
      log.textContent = txt || "（暂无日志）";
      log.hidden = !txt;
    }

    const det = v.detect || {};
    const miss = [];
    if (det.root === false) miss.push("Kali 需以 root 运行");
    if (det.tun === false) miss.push("缺少 /dev/net/tun（需在 docker-compose 的 kali 服务加 devices: /dev/net/tun 并重建容器；飞牛/Windows 部署侧需放行 TUN）");
    if (c.type === "wireguard" && det.wg === false) miss.push("未安装 wireguard（点“安装 VPN 客户端”）");
    if (c.type === "openvpn" && det.openvpn === false) miss.push("未安装 openvpn（点“安装 VPN 客户端”）");
    if (miss.length) {
      env.innerHTML = '<div class="px-warn" style="margin:0">⚠️ 运行环境检查：<br>· ' + miss.map(this._esc).join("<br>· ") +
        (det.tun === false ? '<br><br>compose 片段：<pre class="px-log">services:\n  kali:\n    devices:\n      - /dev/net/tun\n    cap_add:\n      - NET_ADMIN\n      - NET_RAW</pre>' : "") + "</div>";
    } else {
      env.innerHTML = '<span class="green">✅ 运行环境就绪：TUN 设备、root、' + this._esc(c.type === "wireguard" ? "wireguard" : "openvpn") + " 客户端均可用。</span>";
    }
    $("vpn-btn-connect").disabled = !!v.active || v.phase === "connecting";
    $("vpn-btn-disconnect").disabled = !v.active && v.phase !== "connecting";
  },

  handleVpnFile(e) {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    const rd = new FileReader();
    rd.onload = () => { $("vpn-conf").value = String(rd.result || ""); toast("已载入文件：" + f.name, "ok"); };
    rd.readAsText(f);
  },

  async revealVpn() {
    try {
      const r = await api("/api/vpn/config");
      const c = r.config || {};
      const conf = c.type === "openvpn" ? (c.ovpn && c.ovpn.conf) : (c.wg && c.wg.conf);
      $("vpn-conf").value = conf || "";
      if (c.type === "openvpn") $("vpn-user").value = (c.ovpn && c.ovpn.username) || "";
      toast("已载入已保存配置（含密钥，请勿外传）", "ok");
    } catch (e) { toast(e.message, "err"); }
  },

  async saveVpn() {
    const conf = $("vpn-conf").value.trim();
    const body = {
      type: this._vpnType,
      auto_connect: $("vpn-auto").checked,
      egress_orch: $("vpn-egress") ? $("vpn-egress").checked : false,
    };
    if (this._vpnType === "wireguard") body.wg = { conf };
    else body.ovpn = { conf, username: $("vpn-user").value.trim(), password: $("vpn-pass").value };
    try {
      const r = await api("/api/vpn/config", { method: "PUT", body: JSON.stringify(body) });
      toast("VPN 配置已保存到本机数据卷（权限 600，不上传）", "ok");
      if (r.status) this.renderVpn(r.status);
    } catch (e) { toast(e.message, "err"); }
  },

  async connectVpn() {
    const btn = $("vpn-btn-connect"); btn.disabled = true; btn.textContent = "连接中…";
    try {
      const r = await api("/api/vpn/connect", { method: "POST", body: JSON.stringify({}) });
      toast(r.ok ? "VPN 已连接，Kali 流量走隧道" : ("连接失败：" + (r.error || "见日志")), r.ok ? "ok" : "err", 6000);
      if (r.status) this.renderVpn(r.status);
      this.load({ silent: true });
    } catch (e) { toast(e.message, "err"); }
    finally { btn.textContent = "连接 VPN"; }
  },

  async disconnectVpn() {
    try {
      const r = await api("/api/vpn/disconnect", { method: "POST", body: JSON.stringify({}) });
      toast(r.ok ? "VPN 已断开，Kali 恢复直连/代理" : (r.error || "断开失败"), r.ok ? "ok" : "err");
      if (r.status) this.renderVpn(r.status);
      this.load({ silent: true });
    } catch (e) { toast(e.message, "err"); }
  },

  async installVpn() {
    const btn = $("vpn-btn-install"); btn.disabled = true; btn.textContent = "安装中（1-3 分钟）…";
    try {
      const r = await api("/api/vpn/install", { method: "POST", body: JSON.stringify({}) });
      toast(r.ok ? "VPN 客户端安装完成" : ("安装失败：" + (r.error || "见日志")), r.ok ? "ok" : "err", 6000);
      if (r.status) this.renderVpn(r.status);
    } catch (e) { toast(e.message, "err"); }
    finally { btn.disabled = false; btn.textContent = "安装 VPN 客户端"; }
  },

  renderEgress(eg, enabled) {
    const row = $("vpn-egress-row");
    if (!row) return;
    const e = eg || {};
    if (!enabled && !e.running && !e.error) { row.hidden = true; return; }
    row.hidden = false;
    const h = $("vpn-egress-health");
    const info = $("vpn-egress-info");
    if (e.running) {
      h.className = "badge green"; h.textContent = "控制台已走 VPN";
      info.textContent = "出口 " + (e.exit_ip || "检测中") + (e.bind_ip ? " · 隧道源 " + e.bind_ip : "") + " · 代理 " + (e.url || "");
    } else if (e.error) {
      h.className = "badge red"; h.textContent = "egress 异常";
      info.textContent = e.error;
    } else if (enabled) {
      h.className = "badge amber"; h.textContent = "待连接 VPN";
      info.textContent = "已开启：连接 VPN 后自动在 Kali 启动仅内网可达的转发代理。";
    }
  },

  async toggleEgress(on) {
    try {
      const r = await api("/api/vpn/egress", { method: "POST", body: JSON.stringify({ enabled: on }) });
      if (!r.ok) {
        toast(r.error || "操作失败", "err", 6000);
        const chk = $("vpn-egress"); if (chk) chk.checked = !on;
      } else {
        toast(on ? "控制台 egress 已开启" : "控制台 egress 已关闭，恢复原出口", "ok");
      }
      if (r.status) this.renderVpn(r.status);
      this.load({ silent: true });
    } catch (e) {
      toast(e.message, "err");
      const chk = $("vpn-egress"); if (chk) chk.checked = !on;
    }
  },

  async terminalStatus() {
    const d = await api("/api/proxy"); const s = d.state, c = d.config;
    TCM.section("网络代理 / VPN", c.mode === "proxy" ? "全局代理模式" : "直连模式");
    TCM.kv([
      ["代理模式", c.mode === "proxy" ? "全局代理" : "真实 IP 直连"],
      ["真实出口", s.direct_ip || "未知"],
      ["代理出口", s.proxy_ip || "—"],
      ["代理状态", s.reason || (s.healthy ? "正常" : "未知")],
      ["免费节点", String(s.pool_count || 0) + " 个可用"],
    ]);
    const v = await api("/api/vpn/status").catch(() => null);
    if (v) {
      const eg = v.egress || {};
      TCM.kv([
        ["VPN", v.active ? ("已连接 · " + (v.exit_ip || "")) : "未连接"],
        ["控制台走VPN", eg.running ? ("是 · " + (eg.exit_ip || "")) : "否"],
      ]);
    }
    TCM.setChips([
      { t: "打开网络面板", cmd: "proxy" },
      { t: "切到代理", cmd: "proxy on" },
      { t: "切回直连", cmd: "proxy off" },
      { t: "检测出口", cmd: "proxy test" },
      { t: "刷新免费源", cmd: "proxy refresh" },
    ]);
  },
};
function initProxyView() { try { ProxyView.init(); } catch (e) { console.error("initProxyView", e); } }


/* ---------------- 随机站点 logo（移植官网 pickLogo） ---------------- */
function pickSiteLogo() {
  const pool = (typeof LOGO_STYLES !== "undefined" && LOGO_STYLES) || [];
  if (!pool.length) return { img: false, make: () => asciiFace("SOOJOY.NET"), cls: "" };
  let idx = Math.floor(Math.random() * pool.length);
  try {
    const last = localStorage.getItem("soojoy_logo") || "";
    if (pool.length > 1 && pool[idx].id === last) idx = (idx + 1) % pool.length;
    localStorage.setItem("soojoy_logo", pool[idx].id);
  } catch { /* 隐私模式 */ }
  return pool[idx];
}
function paintLogo(box, pick) {
  if (!box || !pick) return;
  box.innerHTML = "";
  if (pick.img) {
    const img = document.createElement("img");
    img.className = "logo-hand";
    img.alt = "Soojoy.net";
    img.decoding = "async";
    img.src = (pick.src || "/blog/assets/logo-soojoy.png").replace("/blog/assets/", "/static/assets/");
    img.onerror = () => {
      box.innerHTML = "";
      const pre = document.createElement("pre");
      pre.className = "logo-art";
      pre.textContent = "SOOJOY.NET";
      box.appendChild(pre);
    };
    box.appendChild(img);
  } else {
    const pre = document.createElement("pre");
    pre.className = "logo-art" + (pick.cls ? " " + pick.cls : "");
    const lines = pick.make();
    if (pick.colors) {
      pre.innerHTML = lines.map((l, i) =>
        `<span style="color:${pick.colors[i % pick.colors.length]}">${esc(l)}</span>`).join("\n");
    } else {
      pre.textContent = lines.join("\n");
    }
    box.appendChild(pre);
  }
}
function renderLogoInto(box) {
  if (!box) return;
  paintLogo(box, pickSiteLogo());
}
/* 终端主 logo：网站手写图与随机 ASCII 艺术字各约一半，点击 logo 可再随机一次。 */
function renderTerminalLogo(box) {
  if (!box) return;
  const pool = (typeof LOGO_STYLES !== "undefined" && LOGO_STYLES) || [];
  const imgs = pool.filter((p) => p.img);
  const ascs = pool.filter((p) => !p.img);
  let pick;
  if (imgs.length && Math.random() < 0.5) {
    pick = imgs[Math.floor(Math.random() * imgs.length)];
  } else if (ascs.length) {
    pick = ascs[Math.floor(Math.random() * ascs.length)];
  } else {
    pick = { img: false, make: () => asciiFace("SOOJOY.NET"), cls: "" };
  }
  paintLogo(box, pick);
  box.title = "点击换一个随机 logo";
  box.onclick = () => renderTerminalLogo(box);
}
function renderHeroLogo() { renderLogoInto($("hero-logo")); }

/* ---------------- 终端渲染（SSE 事件） ---------------- */
class Terminal {
  constructor(bodyEl, autoEl = null, emptyHTML = "") {
    this.body = bodyEl;
    this.autoEl = autoEl;
    this.emptyHTML = emptyHTML;
    this.seen = new Set();
    this.outEl = null;
    this.auto = true;
    this.activityEl = null;
    this.activityTimer = null;
    this.activityStart = 0;
    this.activityTurn = 0;
    this.activityHeartbeatAt = 0;
    this.activityHint = "";
    this.outChars = 0;
    this.tid = "";
    if (autoEl) {
      autoEl.addEventListener("change", () => { this.auto = autoEl.checked; });
    }
    bodyEl.addEventListener("scroll", () => {
      const near = bodyEl.scrollHeight - bodyEl.scrollTop - bodyEl.clientHeight < 60;
      this.auto = near;
      if (autoEl) autoEl.checked = near;
    });
  }
  clear() {
    this.body.innerHTML = this.emptyHTML;
    this.seen.clear();
    this.outEl = null;
    if (this.activityTimer) { clearInterval(this.activityTimer); this.activityTimer = null; }
    this.activityEl = null;
  }
  scroll() { if (this.auto) this.body.scrollTop = this.body.scrollHeight; }
  add(node) {
    const empty = this.body.querySelector(".term-empty");
    if (empty) empty.remove();
    this.body.appendChild(node);
    this.scroll();
  }
  ts(ev) { return el("span", "ts", fmtTime(ev.ts)); }
  render(ev) {
    if (this.seen.has(ev.seq)) return;
    this.seen.add(ev.seq);
    const d = ev.data || {};
    this.trackActivity(ev.type, d, ev.ts);

    if (ev.type === "tool.output") {
      if (!this.outEl || this.outEl.dataset.stream !== (d.stream || "stdout")) {
        this.outEl = el("pre", "out " + (d.stream === "stderr" ? "stderr" : ""));
        this.outEl.dataset.stream = d.stream || "stdout";
        this.outChars = 0;
        this.add(this.outEl);
      }
      const chunkTxt = String(d.chunk || "").replace(/\r\n?/g, "\n");
      this.outEl.appendChild(document.createTextNode(chunkTxt));
      this.outChars = (this.outChars || 0) + chunkTxt.length;
      // 超长输出只保留最近约 50 万字符，避免单个 <pre> 文本节点无限增长导致页面卡顿。
      if (this.outChars > 700000) {
        const MAXKEEP = 500000;
        while (this.outEl.firstChild && this.outChars > MAXKEEP) {
          const first = this.outEl.firstChild;
          this.outChars -= (first.textContent || "").length;
          this.outEl.removeChild(first);
        }
        if (this.outChars < 0) this.outChars = 0;
      }
      this.scroll();
      return;
    }
    this.outEl = null;

    const line = (cls, html) => {
      const n = el("div", "ev " + cls);
      n.appendChild(this.ts(ev));
      n.insertAdjacentHTML("beforeend", html);
      this.add(n);
      return n;
    };

    switch (ev.type) {
      case "task.started": {
        const mode = d.mode === "scan" ? "一键扫描" : "AI 任务";
        const tierCn = { quick: "轻量", standard: "标准", deep: "深度" }[String(d.tier || "").toLowerCase()] || "";
        const tierTxt = tierCn
          ? ` · ${tierCn}档${d.turns ? "（最多 " + esc(d.turns) + " 轮）" : ""}`
          : (d.depth ? ` · 深度 ${esc(d.depth)}` : "");
        const prov = d.provider_label || d.provider || "";
        line("ev-banner", `▶ ${mode}启动 · 目标 ${esc(d.target || "-")}` +
          (prov ? ` · 厂商 ${esc(prov)}` : "") +
          (d.model ? ` · 模型 ${esc(d.model)}` : "") + tierTxt);
        break;
      }
      case "agent.thinking":
        // 由 trackActivity 渲染可计时、可更新的“当前活动行”，此处不再追加静态文案。
        break;
      case "tool.call":
        line("ev-call", `🔧 ${esc(d.name)}  ${esc(JSON.stringify(d.arguments || {}))}`);
        break;
      case "tool.start":
        line("ev-cmd", "$ " + esc(d.command));
        break;
      case "tool.result": {
        const parts = [`exit=${d.rc}`, `${d.duration}s`];
        if (d.timed_out) parts.push("TIMEOUT");
        if (d.killed) parts.push("KILLED");
        if (d.tool) parts.unshift(d.tool);
        if (d.installed) {
          const on = Object.entries(d.installed).filter(([, v]) => v).map(([k]) => k);
          if (on.length) parts.push("已安装: " + on.join(", "));
        }
        line("ev-result", "─ " + esc(parts.join(" · ")));
        break;
      }
      case "tool.blocked":
        line("ev-block", "⛔ 安全拦截：" + esc(d.reason || "") + (d.command ? "\n命令：" + esc(d.command) : ""));
        break;
      case "allowlist.auto":
        line("ev-ok", "✅ 自动加白：" + esc(d.host || d.target || "") + (d.note ? " — " + esc(d.note) : ""));
        break;
      case "tool.error":
        line("ev-error", "✗ 工具异常 [" + esc(d.name || "") + "] " + esc(d.error || ""));
        break;
      case "agent.paused":
        line("ev-banner", "⏸ 熔断暂停：" + esc(d.reason || (d.kind === "fail" ? "连续同参数失败" : "同一调用重复无进展")) +
          " — 需要人工确认是否继续（避免原地打转烧 token）");
        break;
      case "agent.final": {
        const n = el("div", "ev-final");
        n.appendChild(el("div", "h", "◆ AI 结论"));
        n.appendChild(document.createTextNode(d.text || ""));
        this.add(n);
        break;
      }
      case "scan.step": {
        const icon = d.status === "done" ? "✓" : d.status === "error" ? "✗" : "◌";
        line("ev-step " + (d.status === "done" ? "done" : ""),
          `${icon} ${esc(d.title || d.id)}${d.summary ? " — " + esc(d.summary) : d.detail ? " — " + esc(d.detail) : ""}`);
        break;
      }
      case "report.ready":
        line("ev-banner", "▤ 报告已生成：" + esc(d.summary || d.id));
        break;
      case "report.generating":
        line("ev-banner", "▤ 正在基于已执行记录生成客户报告（停止前的过程也会整理进去）…");
        break;
      case "task.tokens": {
        const p = d.prompt_total ?? d.prompt_tokens ?? 0;
        const c = d.completion_total ?? d.completion_tokens ?? 0;
        const t = d.tokens ?? d.total_tokens ?? (Number(p) + Number(c));
        line("ev-token", `token 累计：输入 ${fmtNum(p)} · 输出 ${fmtNum(c)} · 合计 ${fmtNum(t)}`);
        break;
      }
      case "notify.mail": {
        if (d.status === "sending") line("ev-notify", "✉ 正在发送客户报告邮件到 " + esc(d.to || "") + " …");
        else if (d.status === "sent") line("ev-notify ok", "✉ 客户报告邮件已发送至 " + esc(d.to || ""));
        else line("ev-notify err", "✉ 邮件发送失败：" + esc(d.detail || "未知错误"));
        break;
      }
      case "notify.call": {
        if (d.status === "tts") line("ev-notify", "☎ 正在合成外呼语音…");
        else if (d.status === "calling") line("ev-notify", "☎ 正在通过客户 SIP 服务器拨打 " + esc(d.number || "") + " …");
        else if (d.status === "sent") line("ev-notify ok", "☎ 电话已接通并播放报告结论：" + esc(d.detail || ""));
        else line("ev-notify err", "☎ 电话通知失败：" + esc(d.detail || "未知错误"));
        break;
      }
      case "notify.skipped":
        line("ev-notify warn", "⚠ " + esc(d.message || "通知未配置"));
        break;
      case "notify.hint":
        line("ev-notify hint", "🔔 " + esc(d.message || ""));
        break;
      case "task.done":
        line("ev-banner", "■ 任务完成" + (d.summary ? " · " + esc(d.summary) : "") + fuInlineBtn(this.tid));
        break;
      case "task.error":
        line("ev-banner err", "✗ 任务错误：" + esc(d.message || "未知错误") +
          (d.hint ? `<div style="margin-top:6px;color:var(--amber)">建议：${esc(d.hint)}</div>` : "") +
          fuInlineBtn(this.tid));
        break;
      case "agent.model_switch":
        line("ev-banner warn", "⇄ 模型繁忙，已自动换用同类模型：" + esc(d.from || "") + " → " +
          esc(d.to || "") + (Number(d.wait) > 0 ? "（等待 " + d.wait + " 秒后切换）" : "") +
          "，第 " + (d.switch || 1) + "/" + (d.max || 3) + " 次切换");
        break;
      case "agent.retry":
        line("ev-banner warn", "↻ 模型服务暂时异常（" + esc(d.message || "可重试错误") +
          "），正在自动重试 " + (d.attempt || 1) + "/" + (d.max || 3) +
          "，" + (d.wait || 2) + " 秒后继续…");
        break;
      case "honeypot.detected": {
        const lvl = d.level === "confirmed" ? "已确认蜜罐" : "高度疑似蜜罐";
        line("ev-block", "⚠ 蜜罐告警 · " + lvl + " · 目标 " + esc(d.target || "-") +
          "\n判定：" + esc(d.reason || "-") +
          (d.evidence ? "\n证据：" + esc(String(d.evidence).slice(0, 600)) : "") +
          (d.file ? "\n证据文件：" + esc(d.file) : "") +
          "\n已立即停止本次测试，后续命令不会再执行。");
        TC.running = false;
        try { setTcRunningUI(false); } catch (e) { /* ignore */ }
        break;
      }
      case "honeypot.stop":
        line("ev-banner warn", "■ 蜜罐急停已生效：" + esc(d.reason || "检测到蜜罐") + fuInlineBtn(this.tid));
        break;
      case "task.stopped":
        line("ev-banner warn", "■ 任务已停止：" + esc(d.reason || "用户操作") + fuInlineBtn(this.tid));
        break;
      default:
        break;
    }
  }
  /* 活动状态行：模型思考 / 工具等待期间实时显示“在干什么 + 已等待秒数”；
     工具调用、命令、输出或终态到达后定格为一行摘要或移除，避免长时间静止像卡住。 */
  activityElapsed() {
    const s = Math.max(0, Math.floor((Date.now() - this.activityStart) / 1000));
    return s >= 60 ? `耗时 ${Math.floor(s / 60)}分${s % 60}秒` : `耗时 ${s}s`;
  }
  startActivity(turn, ts) {
    if (this.activityEl) this.removeActivity();
    const n = el("div", "ev ev-activity");
    n.appendChild(this.ts({ ts: ts || Math.floor(Date.now() / 1000) }));
    const spin = el("span", "act-spin");
    const tx = el("span", "act-text");
    tx.textContent = `[思考 · 第 ${turn || "?"} 轮] 正在请求模型、分析并选择工具`;
    const tm = el("span", "act-time");
    n.appendChild(spin); n.appendChild(tx); n.appendChild(tm);
    this.add(n);
    this.activityEl = n;
    this.activityStart = Date.now();
    this.activityTurn = turn || 0;
    const tick = () => {
      if (!this.activityEl) return;
      const s = Math.max(0, Math.floor((Date.now() - this.activityStart) / 1000));
      tm.textContent = s >= 60 ? `已等待 ${Math.floor(s / 60)}分${s % 60}秒` : `已等待 ${s}s`;
      if (s >= 60 && !tx.dataset.slow) {
        tx.dataset.slow = "1";
        tx.textContent = "模型响应较慢，仍在等待首个回复（上下文较长时会慢一些；可检查网络，或点「中断」停止）…";
      }
      this.scroll();
    };
    tick();
    this.activityTimer = setInterval(tick, 1000);
  }
  settleActivity(html) {
    if (!this.activityEl) return;
    if (this.activityTimer) { clearInterval(this.activityTimer); this.activityTimer = null; }
    this._toolRender = null;
    this.activityLastOut = 0;
    const n = this.activityEl;
    this.activityEl = null;
    n.classList.add("done");
    const spin = n.querySelector(".act-spin"); if (spin) spin.remove();
    const tm = n.querySelector(".act-time"); if (tm) tm.remove();
    const tx = n.querySelector(".act-text");
    if (tx) tx.innerHTML = html;
    this.scroll();
  }
  setActivityText(txt) {
    if (!this.activityEl) return;
    const tx = this.activityEl.querySelector(".act-text");
    if (tx) { tx.dataset.slow = "0"; tx.dataset.long = "0"; tx.textContent = txt; }
  }
  commandSummary(cmd, n = 96) {
    const s = String(cmd || "").replace(/\s+/g, " ").trim();
    return s.length > n ? s.slice(0, n) + "…" : s;
  }
  /* 工具（尤其长耗时 run_shell：爆破/全端口扫描）执行期间保持每秒计时的活动行，
     避免命令长时间无输出时画面静止、底部输入提示符让人误以为已结束。 */
  startToolActivity(cmd, turn) {
    if (this.activityEl) this.removeActivity();
    const n = el("div", "ev ev-activity running");
    n.appendChild(this.ts({ ts: Math.floor(Date.now() / 1000) }));
    const spin = el("span", "act-spin");
    const tx = el("span", "act-text");
    const tm = el("span", "act-time");
    const summary = this.commandSummary(cmd);
    const shortCmd = this.commandSummary(cmd, 70);
    n.appendChild(spin); n.appendChild(tx); n.appendChild(tm);
    this.add(n);
    this.activityEl = n;
    this.activityStart = Date.now();
    this.activityTurn = turn || 0;
    this.activityLastOut = 0;
    this.activityHeartbeatAt = 0;
    this.activityHint = "";
    const fmt = (s) => (s >= 60 ? `${Math.floor(s / 60)}分${s % 60}秒` : `${s}s`);
    // 单一渲染源：最近有输出显示“接收输出中”，否则显示命令本身；长耗时给可中断提示。
    // 避免每秒计时 tick 与 tool.output 各自写 textContent 造成文案闪烁/互相覆盖。
    const render = () => {
      if (!this.activityEl) return;
      const s = Math.max(0, Math.floor((Date.now() - this.activityStart) / 1000));
      tm.textContent = "已运行 " + fmt(s);
      const receiving = this.activityLastOut && (Date.now() - this.activityLastOut) < 2500;
      const hbFresh = this.activityHeartbeatAt && (Date.now() - this.activityHeartbeatAt) < 16000;
      let txt;
      if (receiving) txt = "正在接收命令输出…（已运行 " + fmt(s) + "）";
      else if (hbFresh) txt = "已运行 " + fmt(s) + "，暂无新输出…" + (this.activityHint ? "（" + this.activityHint + "）" : "");
      else if (s >= 120) txt = "$ 命令仍在运行（扫描/爆破可能较久，输出会实时滚动；可点「中断」停止）：" + shortCmd;
      else txt = "$ 正在执行命令：" + (summary || "（未显示命令）");
      if (tx.textContent !== txt) tx.textContent = txt;
      this.scroll();
    };
    this._toolRender = render;
    render();
    this.activityTimer = setInterval(render, 1000);
  }
  removeActivity() {
    if (this.activityTimer) { clearInterval(this.activityTimer); this.activityTimer = null; }
    this._toolRender = null;
    this.activityLastOut = 0;
    this.activityHeartbeatAt = 0;
    this.activityHint = "";
    const n = this.activityEl;
    this.activityEl = null;
    if (n) n.remove();
  }
  trackActivity(type, d, ts) {
    if (type === "tool.heartbeat") {
      // 长静默心跳：确保是工具活动行，刷新“暂无输出 + 原因”，不打印独立日志行。
      if (!this.activityEl || !this._toolRender) this.startToolActivity("", 0);
      this.activityHeartbeatAt = Date.now();
      this.activityHint = (d && d.hint) || "";
      if (this._toolRender) this._toolRender();
      return;
    }
    if (type === "agent.thinking") { this.startActivity(d.turn, ts); return; }
    if (!this.activityEl) {
      // 断线重连/历史回放只收到 tool.start 时，补一个持续计时的执行行，避免停在输入提示符。
      if (type === "tool.start") this.startToolActivity(d.command, d.turn);
      return;
    }
    if (type === "agent.delta") {
      // 流式输出中：重置等待计时，避免长文本生成时误报“模型响应较慢”，并给出已输出字数。
      this.activityStart = Date.now();
      const tx = this.activityEl.querySelector(".act-text");
      if (tx) {
        tx.dataset.slow = "0";
        const n = (d && d.chars) || 0;
        tx.textContent = n > 0
          ? `AI 正在生成回复…已输出 ${n} 字（长上下文首字可能稍慢）`
          : "AI 正在生成回复…";
      }
      return;
    }
    if (type === "agent.model_switch") {
      // 满并发 429 已自动换同类模型：重置等待计时并说明换到了哪个模型。
      this.activityStart = Date.now();
      const tx = this.activityEl.querySelector(".act-text");
      if (tx) {
        tx.dataset.slow = "0";
        tx.textContent = `原模型繁忙，已换用 ${(d && d.to) || "同类模型"} 继续（第 ${(d && d.switch) || 1}/${(d && d.max) || 3} 次切换）…`;
      }
      return;
    }
    if (type === "agent.retry") {
      // 模型服务商瞬时 5xx/限流：重置等待计时并提示自动重试，避免被误判为卡死。
      this.activityStart = Date.now();
      const tx = this.activityEl.querySelector(".act-text");
      if (tx) {
        tx.dataset.slow = "0";
        tx.textContent = `模型服务繁忙，正在自动重试（第 ${(d && d.attempt) || 1}/${(d && d.max) || 3} 次，${(d && d.wait) || 2} 秒后）…`;
      }
      return;
    }
    if (type === "tool.call") {
      this.setActivityText(`✓ 第 ${this.activityTurn || d.turn || "?"} 轮思考完成，准备调用工具…`);
    } else if (type === "tool.start") {
      // 命令真正开始：计时起点重置为执行时刻，长命令期间每秒刷新，不再定格成静止文案。
      this.startToolActivity(d.command, d.turn || this.activityTurn);
    } else if (type === "tool.output") {
      // 只记录“最近有输出”的时间，文案由工具活动行的统一 render 决定，避免与计时 tick 打架。
      this.activityLastOut = Date.now();
      this.activityHeartbeatAt = 0;
      if (this._toolRender) this._toolRender();
    } else if (["tool.result", "tool.error", "tool.blocked", "agent.final",
      "task.done", "task.error", "task.stopped", "report.ready",
      "report.generating", "scan.step", "notify.mail", "notify.call",
      "notify.skipped", "notify.hint"].includes(type)) {
      this.removeActivity();
    }
  }
}

const scanTerm = new Terminal($("scan-term"), $("scan-autoscroll"),
  '<div class="term-empty"><pre class="term-logo">SOOJOY//PT</pre>' +
  '<div class="dim">输入授权目标 URL，点击「开始扫描」。<br>每一步命令输出、工具安装与 AI 结论都会实时显示在这里。</div></div>');
const taskTerm = new Terminal($("task-term"), $("task-autoscroll"),
  '<div class="term-empty dim">从左侧选择一个任务，回放其完整事件流。</div>');
// d33：终端为唯一主界面，AI 渗透任务的 SSE 事件直接追加到主终端 #tc-flow。
// 不调用 clear()，保留终端历史；滚动容器是 #tc-screen（不是 #tc-flow），覆盖 scroll。
const tcScanTerm = new Terminal($("tc-flow"), null, "");
// 高速输出时单次 scrollTop 可能在布局前计算，且异步 scroll 事件会把“程序滚底”误判成
// “用户上翻”而关闭跟随。这里同步滚一次 + 下一帧补滚一次；是否跟随只由 TC.auto 决定。
let tcScrollQueued = false;
let tcLastTop = 0;
function tcFollowBottom() {
  const s = $("tc-screen");
  if (!s || !TC.auto) return;
  s.scrollTop = s.scrollHeight;
  if (!tcScrollQueued) {
    tcScrollQueued = true;
    requestAnimationFrame(() => {
      tcScrollQueued = false;
      const s2 = $("tc-screen");
      if (s2 && TC.auto) s2.scrollTop = s2.scrollHeight;
    });
  }
}
function updateTcJumpBtn() {
  const b = $("tc-jump-bottom");
  if (b) b.classList.toggle("show", !TC.auto);
}
tcScanTerm.scroll = tcFollowBottom;

const EVENT_TYPES = [
  "task.created", "task.started", "agent.thinking", "agent.delta", "agent.retry", "agent.final",
  "tool.call", "tool.start", "tool.output", "tool.heartbeat", "tool.result",
  "tool.blocked", "tool.error", "scan.step", "report.ready", "report.generating",
  "task.tokens", "task.done", "task.error", "task.stopped",
  "honeypot.detected", "honeypot.stop",
  "notify.mail", "notify.call", "notify.skipped", "notify.hint",
  "host.active", "host.pending", "host.register_error",
];

function closeStream() {
  if (state.es) {
    state.es.close();
    state.es = null;
  }
  state.streamTerm = null;
}
function openStream(tid, term, hooks = {}) {
  closeStream();
  // 订阅新任务即复位“自动跟随到底”：用户上翻后 TC.auto 会被置 false，
  // 不复位会导致首次扫描 / 复测的新日志不滚动，看起来像“没有实时数据流”。
  TC.auto = true;
  if (term) term.tid = tid;
  const ac0 = $("tc-autoscroll"); if (ac0) ac0.checked = true;
  updateTcJumpBtn();
  tcFollowBottom();
  setTimeout(() => { try { tcScroll(); } catch { /* noop */ } }, 60);
  const es = new EventSource("/api/tasks/" + tid + "/events");
  state.es = es;
  state.streamTerm = term;
  let ended = false;
  const finish = () => {
    if (ended) return;
    ended = true;
    if (state.es === es) { state.es = null; state.streamTerm = null; }
    try { es.close(); } catch { /* noop */ }
    if (hooks.onEnd) hooks.onEnd();
  };
  EVENT_TYPES.forEach((t) => {
    es.addEventListener(t, (e) => {
      let ev;
      try { ev = JSON.parse(e.data); } catch { return; }
      term.render(ev);
      if (hooks.onEvent) hooks.onEvent(ev);
      try { HostUI.onTaskEvent(ev); } catch (e) { /* HostUI 尚未就绪时忽略 */ }
      // 终态后主动关闭，避免服务端 end 事件丢失时 EventSource 自动重连、回放历史。
      if (["task.done", "task.error", "task.stopped", "task.blocked"].includes(ev.type)) {
        setTimeout(finish, 400);
      }
    });
  });
  es.addEventListener("end", finish);
  es.onerror = () => {
    if (es.readyState === EventSource.CLOSED) finish();
  };
  return es;
}

/* ---------------- 导航 / 左侧面板 ---------------- */
state.view = "terminal";
state.paneCollapsed = (() => { try { return localStorage.getItem("pt_pane_collapsed") === "1"; } catch { return false; } })();

function applyPane() {
  const isTerm = state.view === "terminal";
  document.body.classList.toggle("in-terminal", isTerm);
  document.body.classList.toggle("pane-open", isTerm && !state.paneCollapsed);
  $$(".side-pane").forEach((p) =>
    p.classList.toggle("active", p.dataset.pane === (isTerm ? "terminal" : "other")));
}
/* 任一模态框打开时给 body 加 modal-open（临时停用毛玻璃），关闭后移除。 */
function initModalGuard() {
  const masks = Array.from(document.querySelectorAll(".modal-mask"));
  if (!masks.length) return;
  const sync = () => {
    const anyOpen = masks.some((m) => m.classList.contains("show"));
    document.body.classList.toggle("modal-open", anyOpen);
  };
  masks.forEach((m) => new MutationObserver(sync).observe(m, {
    attributes: true, attributeFilter: ["class"],
  }));
  sync();
}
function togglePane() {
  if (state.view !== "terminal") {
    switchView("terminal");
    state.paneCollapsed = false;
  } else {
    state.paneCollapsed = !state.paneCollapsed;
  }
  try { localStorage.setItem("pt_pane_collapsed", state.paneCollapsed ? "1" : "0"); } catch { /* noop */ }
  applyPane();
  if (!state.paneCollapsed) setTimeout(() => $("tc-input")?.focus(), 120);
}
/* d33：终端是唯一常驻主界面；其余视图以弹层（.overlay-layer）盖在终端上。
   邮件/电话/更新/反馈已收进设置，打开时导航高亮落在「设置」。 */
const COLLAPSED_PARENT = {
  "notify-mail": "settings", "notify-call": "settings",
  update: "settings", feedback: "settings",
};
state.overlayStack = [];
function syncTopbarH() {
  const tb = document.querySelector(".topbar");
  if (tb) document.documentElement.style.setProperty("--topbar-h", tb.offsetHeight + "px");
}
function setNavActive(v) {
  const navV = COLLAPSED_PARENT[v] || v;
  $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === navV));
}
function updateOverlayBack() {
  const btn = $("overlay-back");
  if (!btn) return;
  const n = state.overlayStack.length;
  btn.hidden = n === 0;
  if (n > 0) {
    const parent = state.overlayStack[n - 2];
    const label = btn.querySelector(".ob-label");
    if (label) label.textContent = parent ? "返回" + (VIEW_TITLES[parent] || "") : "返回终端";
  }
}
function renderOverlay(v) {
  state.view = v;
  $$(".view").forEach((s) => {
    const isTerm = s.id === "view-terminal";
    const isCur = s.id === "view-" + v;
    // 终端始终保持 active（不卸载、不丢输出与事件流），当前弹层额外加 overlay-layer。
    s.classList.toggle("active", isTerm || isCur);
    s.classList.toggle("overlay-layer", isCur && v !== "terminal");
  });
  document.body.classList.toggle("overlay-open", v !== "terminal");
  setNavActive(v);
  $("top-title").textContent = VIEW_TITLES[v] || "";
  updateOverlayBack();
  closeSidebar();
  applyPane();
  if (v === "tasks") loadTasks();
  if (v === "tools") loadTools();
  if (v === "reports") loadReports();
  if (v === "followup") initFollowupView();
  if (v === "help") initHelpView();
  if (v === "ask") initAskView();
  if (v === "hosts") initHostsView();
  if (v === "proxy") initProxyView();
  if (v === "wifi") initWifiView();
  if (v === "notify-mail" || v === "notify-call") loadNotifyConfig();
  if (v === "update") loadUpdateView();
  if (v === "dash") { loadTasks(); loadReports(); }
  if (v === "scan") resumeScan();
  if (v !== "terminal") {
    const layer = $("view-" + v);
    if (layer) layer.scrollTop = 0;
  } else {
    setTimeout(() => $("tc-input")?.focus(), 60);
  }
  setTimeout(syncTopbarH, 60);
}
function switchView(v, opts = {}) {
  // d34：所有功能视图都改为终端命令；保留函数名兼容旧调用点（扫描启动/任务行等）。
  if (v === "terminal") { closeOverlays(); return; }
  if (typeof TCM !== "undefined" && TCM.viewCmd) TCM.viewCmd(v);
}
function closeOverlays() {
  state.overlayStack = [];
  $$(".view.overlay-layer").forEach((s) => s.classList.remove("overlay-layer"));
  document.body.classList.remove("overlay-open");
  $$(".view").forEach((s) => s.classList.toggle("active", s.id === "view-terminal"));
  state.view = "terminal";
  setNavActive("terminal");
  const tt = $("top-title");
  if (tt) tt.textContent = VIEW_TITLES.terminal;
  updateOverlayBack();
  applyPane();
}
function overlayBack() { closeOverlays(); }
function closeSidebar() {
  $("sidebar").classList.remove("open");
  $("side-mask").classList.remove("show");
  document.body.classList.remove("sb-open");
}

/* ---------------- 手机端抽屉与输入区布局（≤760px） ---------------- */
function isMobileLayout() {
  return !!(window.matchMedia && window.matchMedia("(max-width:760px)").matches);
}
function openActDrawer() {
  closeSbDrawer();
  document.body.classList.add("act-open");
}
function closeActDrawer() {
  document.body.classList.remove("act-open");
}
function openSbDrawer() {
  closeActDrawer();
  const sb = $("sidebar"), mask = $("side-mask");
  if (sb) sb.classList.add("open");
  if (mask) mask.classList.add("show");
  document.body.classList.add("sb-open");
}
function closeSbDrawer() {
  const sb = $("sidebar"), mask = $("side-mask");
  if (sb) sb.classList.remove("open");
  if (mask) mask.classList.remove("show");
  document.body.classList.remove("sb-open");
}
function initMobileLayout() {
  // 活动栏抽屉遮罩
  const actMask = $("act-mask");
  if (actMask) actMask.addEventListener("click", closeActDrawer);
  // 点活动栏任一导航项后自动收起抽屉（导航实际在终端内执行命令）
  const nav = $("nav");
  if (nav) nav.addEventListener("click", (e) => {
    if (isMobileLayout() && e.target.closest(".nav-item")) closeActDrawer();
  });

  // 视口高度变量：移动端软键盘弹起时按 visualViewport 收缩，保证输入框可见
  const vv = window.visualViewport;
  const setVh = () => {
    const h = vv ? vv.height : window.innerHeight;
    if (h) document.documentElement.style.setProperty("--vvh", h + "px");
  };
  setVh();
  window.addEventListener("resize", setVh);
  window.addEventListener("orientationchange", () => setTimeout(setVh, 260));
  if (vv) {
    vv.addEventListener("resize", setVh);
    vv.addEventListener("scroll", setVh);
  }

  // 窄屏把内联输入行移到滚动区外、底部胶囊条上方，固定可见；宽屏移回终端屏幕内
  const inputwrap = $("tc-inputwrap");
  const screen = $("tc-screen");
  const chips = $("tc-chips");
  const relocate = () => {
    if (!inputwrap || !screen || !chips) return;
    if (isMobileLayout()) {
      if (inputwrap.parentElement !== chips.parentElement) {
        chips.parentElement.insertBefore(inputwrap, chips);
      }
    } else if (inputwrap.parentElement !== screen) {
      screen.appendChild(inputwrap);
    }
  };
  relocate();
  if (window.matchMedia) {
    const mq = window.matchMedia("(max-width:760px)");
    if (mq.addEventListener) mq.addEventListener("change", relocate);
    else if (mq.addListener) mq.addListener(relocate);
  }
}

/* d317 最右侧留言板坞（嵌入 /w3/）：首次打开才加载，记忆开关；窄屏变遮罩。
   iframe 仅放行表单/弹窗、不给脚本与同源权限，且禁止 top 跳转，避免留言板历史 XSS 触及控制台。 */
function bindW3Dock() {
  const body = document.body;
  const btn = $("btn-w3");
  const dock = $("right-dock");
  const frame = $("w3-frame");
  const loading = $("w3-loading");
  const mask = $("dock-mask");
  if (!btn || !dock || !frame) return;
  const W3_URL = "https://www.soojoy.net/w3/";
  const W3_ORIGIN = "https://www.soojoy.net";
  let loaded = false;
  const hideLoading = () => { if (loading) loading.style.display = "none"; };
  const isNarrow = () => !!(window.matchMedia && window.matchMedia("(max-width:1100px)").matches);
  // 停靠在顶栏下方、底部胶囊栏上方；胶囊栏隐藏（非终端视图）时贴底；窄屏交给 CSS 底部抽屉
  const anchorDock = () => {
    dock.style.right = "12px";
    if (isNarrow()) {
      dock.style.top = "auto";
      dock.style.bottom = "12px";
      return;
    }
    // d323：标题贴到窗口最顶部（右栏位于顶栏右侧留白，不重叠），不再压在控制台顶栏下方
    let bottom = 12;
    const chips = document.getElementById("tc-chips");
    if (chips && chips.offsetParent !== null && chips.getBoundingClientRect().height > 0) {
      bottom = Math.round(window.innerHeight - chips.getBoundingClientRect().top) + 8;
    }
    dock.style.top = "10px";
    dock.style.bottom = bottom + "px";
  };
  // 通知聊天室当前面板开合，用于在线心跳（收起即下线）
  const postDock = (open) => {
    try {
      if (frame.contentWindow) {
        frame.contentWindow.postMessage({ w3: "dock", open: !!open }, W3_ORIGIN);
      }
    } catch { /* noop */ }
  };
  // d325：把 iframe 视口在父页面中的位置下发给聊天室，让其数字雨与控制台/主站同相位、跨坞连续
  const postBgOffset = () => {
    try {
      if (!frame.contentWindow || !loaded) return;
      const r = frame.getBoundingClientRect();
      frame.contentWindow.postMessage({ w3: "bg-offset", x: r.left, y: r.top }, W3_ORIGIN);
    } catch { /* noop */ }
  };
  // d320 顶部图标：在线人数（只读 state，不把控制台本身计为在线）+ 新消息未读气泡
  const stateUrl = W3_ORIGIN + "/w3/presence.php?a=state";
  const onlineBadge = $("w3-online-badge");
  const unreadBadge = $("w3-unread-badge");
  let lastMsgCount = null;
  let unread = 0;
  try {
    const v = parseInt(localStorage.getItem("pt_w3_msg_count") || "", 10);
    if (!Number.isNaN(v)) lastMsgCount = v;
  } catch { /* noop */ }
  const renderUnread = () => {
    if (unreadBadge) {
      unreadBadge.hidden = unread <= 0;
      unreadBadge.textContent = unread > 99 ? "99+" : String(unread);
    }
    btn.classList.toggle("has-unread", unread > 0);
  };
  const setOnlineBadge = (n) => {
    if (!onlineBadge) return;
    onlineBadge.hidden = false;
    onlineBadge.textContent = String(n);
    onlineBadge.classList.toggle("zero", n === 0);
  };
  const clearUnread = () => { unread = 0; renderUnread(); };
  const applyCount = (count) => {
    const open = body.classList.contains("dock-open");
    if (lastMsgCount === null) {
      lastMsgCount = count; // 首次只建基线，不把历史消息算成未读
    } else if (count > lastMsgCount && !open) {
      unread += count - lastMsgCount;
    }
    lastMsgCount = count;
    try { localStorage.setItem("pt_w3_msg_count", String(count)); } catch { /* noop */ }
    if (open) unread = 0;
    renderUnread();
  };
  const pollState = async () => {
    try {
      const r = await fetch(stateUrl + "&cb=" + Date.now(), {
        cache: "no-store",
        signal: AbortSignal.timeout(8000),
      });
      if (!r.ok) return;
      const d = await r.json();
      if (typeof d.online === "number") setOnlineBadge(d.online);
      if (typeof d.count === "number") applyCount(d.count);
    } catch { /* 跨域/离线时静默，不影响控制台 */ }
  };
  pollState();
  setInterval(pollState, 15000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) pollState(); });
  anchorDock();
  window.addEventListener("resize", () => { anchorDock(); requestAnimationFrame(postBgOffset); });
  if (window.matchMedia) {
    const mq = window.matchMedia("(max-width:1100px)");
    if (mq.addEventListener) mq.addEventListener("change", anchorDock);
  }
  if (window.ResizeObserver) {
    const ro = new ResizeObserver(() => { anchorDock(); requestAnimationFrame(postBgOffset); });
    const tb = document.querySelector(".topbar");
    if (tb) ro.observe(tb);
    const chips = document.getElementById("tc-chips");
    if (chips) ro.observe(chips);
  }
  const loadFrame = () => {
    if (loaded) return;
    loaded = true;
    frame.addEventListener("load", () => {
      hideLoading();
      postDock(body.classList.contains("dock-open"));
      postBgOffset();
    });
    setTimeout(hideLoading, 4000); // 第三方统计脚本慢时也不长期遮挡
    frame.src = W3_URL;
  };
  const setOpen = (open) => {
    body.classList.toggle("dock-open", open);
    btn.setAttribute("aria-pressed", open ? "true" : "false");
    anchorDock();
    if (open) {
      clearUnread();
      pollState();
      loadFrame();
      // d322：避免左栏与聊天室同时挤占/叠层遮挡工作区。
      // 窄屏(≤900)关掉左侧浮层抽屉；中宽屏(901~1439)空间不足时自动收起推挤式左栏；超宽屏两者可共存。
      const sb0 = $("sidebar"), mask0 = $("side-mask");
      if (sb0) sb0.classList.remove("open");
      if (mask0) mask0.classList.remove("show");
      const vw = window.innerWidth;
      if (vw > 900 && vw < 1440 && state.paneCollapsed === false) {
        state.paneCollapsed = true;
        try { localStorage.setItem("pt_pane_collapsed", "1"); } catch { /* noop */ }
        applyPane();
      }
      // 焦点送进 iframe，打开后可直接用键盘；跨源 focus() 允许
      setTimeout(() => { anchorDock(); postDock(true); postBgOffset(); try { frame.focus(); } catch { /* noop */ } }, 350);
      setTimeout(() => { postDock(true); postBgOffset(); }, 1200);
    } else {
      postDock(false);
    }
  };
  // 顶部按钮 / 外部调用
  window.w3DockToggle = () => setOpen(!body.classList.contains("dock-open"));
  btn.addEventListener("click", () => setOpen(!body.classList.contains("dock-open")));
  // d324：每次进控制台默认收起，iframe 首次点开才加载；不记忆展开状态、不预加载
  setOpen(false);
  $("w3-close")?.addEventListener("click", () => setOpen(false));
  mask?.addEventListener("click", () => setOpen(false));
  $("w3-reload")?.addEventListener("click", () => {
    if (loading) { loading.style.display = "flex"; loading.textContent = "正在重新加载…"; }
    try { frame.src = W3_URL + "?cb=" + Date.now(); } catch { frame.src = W3_URL; }
    setTimeout(hideLoading, 4000);
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || !body.classList.contains("dock-open")) return;
    const lock = $("lock-overlay");
    if (lock && !lock.hidden) return;
    const tag = (document.activeElement && document.activeElement.tagName) || "";
    if (/INPUT|TEXTAREA|SELECT/.test(tag)) return;
    setOpen(false);
  });
}

function bindNav() {
  // d34：活动栏是命令入口，点击=在主终端执行对应命令（不再打开整页弹层）。
  $$(".nav-item").forEach((b) => b.addEventListener("click", () => TCM.runNav(b.dataset.view)));
  // d341：左侧设置导航上的更新红点可直接打开「系统更新」，不必先进设置首页再点卡片。
  const updDot = $("nav-dot-update");
  if (updDot) updDot.addEventListener("click", (e) => {
    e.stopPropagation();
    e.preventDefault();
    try { TCM.runNav("update"); } catch { switchView("update"); }
  });
  document.addEventListener("click", (e) => {
    const g = e.target.closest("[data-goto]");
    if (g) TCM.runNav(g.dataset.goto);
  });
  $("hamburger").addEventListener("click", () => {
    // d33：弹层打开时先回终端，避免快捷命令在被遮住的终端里执行。
    if (state.overlayStack.length) closeOverlays();
    // d322：窄屏左侧抽屉与右侧聊天室同为浮层，互斥，避免两个面板叠层遮挡工作区。
    if (document.body.classList.contains("dock-open") && typeof window.w3DockToggle === "function") window.w3DockToggle();
    // 手机端汉堡打开「全部功能导航」抽屉；平板/桌面仍打开快捷命令侧栏
    if (isMobileLayout()) { openActDrawer(); return; }
    $("sidebar").classList.add("open");
    $("side-mask").classList.add("show");
  });
  $("side-close").addEventListener("click", closeSidebar);
  $("side-mask").addEventListener("click", closeSidebar);
  // d322：Esc 关闭窄屏左侧抽屉（遮罩已移除，不再靠点空白关闭）
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    const sb = $("sidebar");
    if (sb && sb.classList.contains("open")) closeSidebar();
    if (document.body.classList.contains("act-open")) closeActDrawer();
  });
  const pt = $("panel-toggle");
  if (pt) pt.addEventListener("click", () => {
    // 手机端面板键打开「快捷命令 / Kali 工具」全屏抽屉；宽屏维持推挤式侧栏
    if (isMobileLayout()) { openSbDrawer(); return; }
    togglePane();
  });
  const ob = $("overlay-back");
  if (ob) ob.addEventListener("click", overlayBack);
  window.addEventListener("resize", syncTopbarH);
  window.addEventListener("load", syncTopbarH);
  syncTopbarH();
}

/* ---------------- 配置 / 状态 ---------------- */
function providerPreset(pid) {
  return (state.cfg.providers || []).find((p) => p.id === pid) || {};
}
function applyConfig(cfg, fillForm = true) {
  state.cfg = cfg;
  const s = cfg.settings;
  const active = s.active_provider || "";
  const pp = s.providers[active] || {};
  const preset = providerPreset(active);

  // 侧边 + KPI
  const aiOk = !!s.configured;
  setDot("sd-ai", aiOk);
  $("sd-ai-txt").textContent = aiOk ? (preset.label || active) : "未配置";
  $("kpi-ai").textContent = aiOk ? (preset.label || active) : "未配置";
  $("kpi-ai").className = "kpi-v" + (aiOk ? "" : " red");
  $("kpi-ai-s").textContent = aiOk ? (pp.model || "") + (pp.key_tail ? " · " + pp.key_tail : "") : "点击右上角配置向导";

  $("sd-allow-txt").textContent = (s.allowlist || []).length + " 项";
  $("kpi-allow").textContent = (s.allowlist || []).length;

  if (fillForm) fillSettingsForms(s, active, pp, preset);
}
function setDot(id, ok) {
  const d = $(id);
  d.classList.remove("ok", "bad", "warn");
  d.classList.add(ok ? "ok" : "bad");
}
function fillSettingsForms(s, active, pp, preset) {
  // AI
  const sel = $("set-provider");
  sel.innerHTML = (state.cfg.providers || []).map((p) =>
    `<option value="${esc(p.id)}">${esc(p.label)}</option>`).join("");
  sel.value = active || "deepseek";
  renderModelOptions(sel.value);
  $("set-base").value = pp.base_url || preset.base_url || "";
  $("set-model").value = pp.model || (preset.models && preset.models[0]) || "";
  $("set-key").value = "";
  $("set-key-hint").textContent = pp.has_key
    ? `已保存密钥 ${pp.key_tail}；密钥框留空表示不修改。`
    : "该厂商尚未保存 API Key。";

  // 白名单
  $("set-allow").value = (s.allowlist || []).join("\n");

  // 扫描偏好
  $("set-depth").value = s.scan.depth || "standard";
  $("set-web").checked = !!s.scan.web_checks;
  $("set-vuln").checked = !!s.scan.vuln_scripts;
  $("set-ai").checked = !!s.scan.ai_summary;
  syncScanControls(s.scan);
}
function renderModelOptions(pid) {
  const preset = providerPreset(pid);
  $("model-list").innerHTML = (preset.models || []).map((m) => `<option value="${esc(m)}">`).join("");
}
function syncScanControls(scan) {
  state.scanDepth = scan.depth || "standard";
  // d20 起扫描页只读控件已移除，这里仅在元素存在时同步（设置页偏好仍保留）。
  $$("#scan-depth button").forEach((b) => b.classList.toggle("active", b.dataset.d === state.scanDepth));
  const setCheck = (id, val) => { const el = $(id); if (el) el.checked = val; };
  setCheck("opt-web", scan.web_checks !== false);
  setCheck("opt-vuln", !!scan.vuln_scripts);
  setCheck("opt-ai", scan.ai_summary !== false);
  const hint = $("scan-allow-hint");
  if (hint) {
    hint.textContent = "当前白名单：" + ((state.cfg?.settings.allowlist || []).join(", ") || "(空)");
  }
}
async function loadConfig(silent = false) {
  try {
    const cfg = await api("/api/config");
    applyConfig(cfg, !silent);
    refreshUrlList();
    // d334：首次配置改由全屏安装向导 Onboard 接管（Lock 首设密码 + maybeStart），旧三步弹窗不再自动弹出。
  } catch (e) {
    if (!silent) toast("配置加载失败：" + e.message, "err");
  }
}

/* ---------------- 设置页 ---------------- */
function bindSettings() {
  $("set-provider").addEventListener("change", (e) => {
    const pid = e.target.value;
    const preset = providerPreset(pid);
    renderModelOptions(pid);
    $("set-base").value = preset.base_url || "";
    $("set-model").value = (preset.models && preset.models[0]) || "";
    const saved = state.cfg.settings.providers[pid] || {};
    if (saved.has_key) $("set-key-hint").textContent = `已保存密钥 ${saved.key_tail}；留空不修改。`;
    else $("set-key-hint").textContent = "该厂商尚未保存 API Key。";
  });

  $("btn-test-ai").addEventListener("click", async () => {
    const btn = $("btn-test-ai");
    btn.disabled = true; btn.textContent = "测试中…";
    $("set-error").textContent = "";
    try {
      const r = await api("/api/settings/test", {
        method: "POST",
        body: JSON.stringify({
          provider: {
            id: $("set-provider").value,
            base_url: $("set-base").value.trim(),
            model: $("set-model").value.trim(),
            api_key: $("set-key").value.trim(),
          },
        }),
      });
      if (r.ok) toast(r.message || "连接成功");
      else { $("set-error").textContent = r.error || "连接失败"; toast("连接失败", "err"); }
    } catch (e) {
      $("set-error").textContent = e.message;
    } finally {
      btn.disabled = false; btn.textContent = "测试连接";
    }
  });

  $("btn-save-ai").addEventListener("click", async () => {
    const body = {
      active_provider: $("set-provider").value,
      provider_id: $("set-provider").value,
      base_url: $("set-base").value.trim(),
      model: $("set-model").value.trim(),
    };
    const key = $("set-key").value.trim();
    if (key) body.api_key = key;
    $("set-error").textContent = "";
    try {
      const r = await api("/api/settings", { method: "PUT", body: JSON.stringify(body) });
      applyConfig({ ...state.cfg, settings: r.settings }, true);
      $("set-key").value = "";
      toast("AI 设置已保存并立即生效");
    } catch (e) { $("set-error").textContent = e.message; }
  });

  $("btn-save-allow").addEventListener("click", async () => {
    const items = $("set-allow").value.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
    try {
      const r = await api("/api/allowlist", { method: "PUT", body: JSON.stringify({ items }) });
      state.cfg.settings.allowlist = r.allowlist;
      applyConfig(state.cfg, false);
      $("allow-save-hint").textContent = `已保存 ${r.allowlist.length} 项，立即生效。`;
      toast("白名单已更新");
    } catch (e) { toast(e.message, "err"); }
  });
  $("btn-allow-local").addEventListener("click", () => {
    $("set-allow").value = "127.0.0.1\nlocalhost\n::1";
  });

  $("btn-allow-expand").addEventListener("click", async () => {
    const input = $("allow-quick-input");
    const result = $("allow-quick-result");
    const target = input.value.trim();
    if (!target) { toast("请先输入域名 / URL / IP", "err"); return; }
    const subdomains = $("allow-opt-sub").checked;
    const c_segment = $("allow-opt-c").checked;
    const btn = $("btn-allow-expand");
    btn.disabled = true;
    const oldText = btn.textContent;
    btn.textContent = "解析中…";
    result.hidden = false;
    result.className = "aq-result";
    result.textContent = "正在解析域名并扩展子域 / C 段…";
    try {
      const r = await expandAllowlist(target, { subdomains, c_segment });
      $("set-allow").value = (r.allowlist || []).join("\n");
      renderAllowExpandResult(result, r);
      input.value = "";
      toast(r.added && r.added.length ? `已智能添加 ${r.added.length} 项` : "无新增条目",
        r.added && r.added.length ? "ok" : "info");
    } catch (e) {
      result.hidden = false;
      result.className = "aq-result err";
      result.textContent = "添加失败：" + e.message;
      toast(e.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
  });
  $("allow-quick-input").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) {
      ev.preventDefault();
      $("btn-allow-expand").click();
    }
  });

  $("btn-save-scan").addEventListener("click", async () => {
    const scan = {
      depth: $("set-depth").value,
      web_checks: $("set-web").checked,
      vuln_scripts: $("set-vuln").checked,
      ai_summary: $("set-ai").checked,
    };
    try {
      const r = await api("/api/settings", { method: "PUT", body: JSON.stringify({ scan }) });
      state.cfg.settings.scan = r.settings.scan;
      syncScanControls(r.settings.scan);
      toast("扫描偏好已保存");
    } catch (e) { toast(e.message, "err"); }
  });
}

/* ---------------- 首次向导 ---------------- */
const wz = { step: 1, pid: "deepseek" };
function renderWizardProviders() {
  $("wizard-providers").innerHTML = (state.cfg.providers || []).map((p) => `
    <button type="button" class="provider-card ${p.id === wz.pid ? "active" : ""}" data-pid="${esc(p.id)}">
      <b>${esc(p.label)}</b><small>${esc(p.hint || "")}</small>
    </button>`).join("");
  $$("#wizard-providers .provider-card").forEach((c) => c.addEventListener("click", () => {
    wz.pid = c.dataset.pid;
    renderWizardProviders();
    const preset = providerPreset(wz.pid);
    $("wz-base").value = preset.base_url || "";
    $("wz-model").value = (preset.models && preset.models[0]) || "";
    refreshWzKeyHint();
  }));
}
function wzSavedKey() {
  const p = (state.cfg?.settings?.providers || {})[wz.pid] || {};
  return p.has_key ? (p.key_tail || "已保存") : "";
}
function refreshWzKeyHint() {
  const el = $("wz-key-hint");
  if (!el) return;
  const tail = wzSavedKey();
  el.textContent = tail
    ? `已保存密钥 ${tail}；留空表示沿用，不修改。`
    : "该厂商尚未保存密钥，请填写。";
  el.classList.toggle("ok", !!tail);
}
function wzGoto(n) {
  wz.step = n;
  $$(".wizard-steps .ws").forEach((w) => w.classList.toggle("active", Number(w.dataset.ws) === n));
  $$(".wizard-pane").forEach((p) => { p.style.display = Number(p.dataset.wp) === n ? "" : "none"; });
  $("wz-prev").style.display = n === 1 ? "none" : "";
  $("wz-next").style.display = n === 3 ? "none" : "";
  $("wz-finish").style.display = n === 3 ? "" : "none";
}
function openWizard() {
  // d34：旧版弹窗表单向导统一改为终端问答向导（AI 提供商 / 密钥）。
  if (typeof TCM !== "undefined") { TCM.wizAi(); return; }
  wz.pid = state.cfg?.settings.active_provider || "deepseek";
  renderWizardProviders();
  const preset = providerPreset(wz.pid);
  $("wz-base").value = preset.base_url || "";
  $("wz-model").value = (preset.models && preset.models[0]) || "";
  $("wz-key").value = "";
  $("wz-error").textContent = "";
  refreshWzKeyHint();
  const allow = state.cfg?.settings?.allowlist || [];
  $("wz-allow").value = Array.isArray(allow) && allow.length
    ? allow.join("\n") : "127.0.0.1\nlocalhost\n::1";
  $("wz-skip-allow").checked = false;
  wzGoto(1);
  $("wizard-mask").classList.add("show");
}
function closeWizard(dismissed = true) {
  $("wizard-mask").classList.remove("show");
  if (dismissed) sessionStorage.setItem("pt_wizard_dismissed", "1");
}
function bindWizard() {
  $("btn-wizard").addEventListener("click", () => Onboard.openEdit());
  $("wizard-close").addEventListener("click", () => closeWizard());
  $("wz-skip").addEventListener("click", () => closeWizard());
  $("wz-prev").addEventListener("click", () => wzGoto(wz.step - 1));
  $("wz-next").addEventListener("click", () => {
    if (wz.step === 2) {
      const key = $("wz-key").value.trim();
      if (!key && !wzSavedKey()) {
        $("wz-error").textContent = "该厂商尚未保存密钥，请填写；如暂无密钥可点左下角「稍后配置」。";
        return;
      }
      $("wz-error").textContent = "";
    }
    wzGoto(wz.step + 1);
  });
  $("wz-finish").addEventListener("click", async () => {
    const allowText = $("wz-skip-allow").checked ? null : $("wz-allow").value;
    const body = {
      provider_id: wz.pid,
      base_url: $("wz-base").value.trim(),
      model: $("wz-model").value.trim(),
    };
    const wzKey = $("wz-key").value.trim();
    if (wzKey) body.api_key = wzKey;
    if (allowText != null) body.allowlist = allowText.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
    const btn = $("wz-finish");
    btn.disabled = true; btn.textContent = "保存中…";
    try {
      const r = await api("/api/settings/setup", { method: "POST", body: JSON.stringify(body) });
      applyConfig({ ...state.cfg, settings: r.settings }, true);
      closeWizard(false);
      toast("配置完成，可以开始扫描了");
    } catch (e) {
      $("wz-error").textContent = e.message;
    } finally {
      btn.disabled = false; btn.textContent = "完成并进入控制台";
    }
  });
}

/* ---------------- 一键扫描 ---------------- */
const SCAN_STEPS = [
  { id: "alive", label: "存活/DNS" },
  { id: "ports", label: "端口服务" },
  { id: "web", label: "Web 指纹" },
  { id: "vuln", label: "漏洞检测" },
  { id: "report", label: "生成报告" },
];
function initScanSteps() {
  state.scanStepState = {};
  state.scanStepSub = {};
  SCAN_STEPS.forEach((s) => { state.scanStepState[s.id] = "pending"; });
  renderScanSteps();
}
function renderScanSteps() {
  const box = $("scan-steps");
  if (!box) return;
  box.innerHTML = "";
  SCAN_STEPS.forEach((s, i) => {
    const st = state.scanStepState[s.id] || "pending";
    const d = el("div", "step " + st);
    const icon = st === "done" ? "✓" : st === "running" ? "◌" : String(i + 1);
    d.innerHTML = `<span class="s-dot">${icon}</span>
      <span class="s-txt">${esc(s.label)}<span class="s-sub">${esc(state.scanStepSub[s.id] || "")}</span></span>`;
    box.appendChild(d);
  });
}
function setScanRunning(running) {
  state.scanRunning = running;
  const aiStart = $("btn-ai-start");
  if (aiStart) aiStart.disabled = running;
  $("btn-scan-stop").disabled = !running;
}
/* 实时 token chip：输入/输出/合计，数字千分位；无数据时显示 TOKEN 0。 */
function renderTokenChip(id, d) {
  const box = $(id);
  if (!box) return;
  const p = d.prompt_total ?? d.prompt_tokens ?? 0;
  const c = d.completion_total ?? d.completion_tokens ?? 0;
  const t = d.tokens ?? d.total_tokens ?? (Number(p) + Number(c));
  if (Number(t) > 0 && !Number(p) && !Number(c)) {
    // d27 之前的旧任务只持久化了合计，没有输入/输出拆分。
    box.innerHTML = `TOKEN 合计 <b>${fmtNum(t)}</b>`;
    box.title = `合计 ${fmtNum(t)} tokens（旧版本任务未记录输入/输出拆分）`;
  } else {
    box.innerHTML = `TOKEN 输入 <b>${fmtNum(p)}</b> · 输出 <b>${fmtNum(c)}</b> · 合计 <b>${fmtNum(t)}</b>`;
    box.title = `输入 ${fmtNum(p)} / 输出 ${fmtNum(c)} / 合计 ${fmtNum(t)} tokens（每轮模型返回后累计）`;
  }
  box.classList.toggle("run", Number(t) > 0);
}
function resetTokenChip(id) { renderTokenChip(id, { prompt_total: 0, completion_total: 0, tokens: 0 }); }
function handleScanEvent(ev) {
  const d = ev.data || {};
  state.scanStepState = state.scanStepState || {};
  if (ev.type === "task.started") {
    // d20 起只读固定流程下线，统一为 AI agent；旧 scan 任务回放时步骤卡可能已移除。
    const stepsCard = $("scan-steps-card");
    if (stepsCard) stepsCard.style.display = "none";
    $("scan-report-card").style.display = "none";
    resetTokenChip("scan-token");
    const ns0 = $("scan-notify-status");
    if (ns0) { ns0.hidden = true; ns0.textContent = ""; ns0.className = "notify-status-line"; }
  }
  if (ev.type === "task.tokens") renderTokenChip("scan-token", d);
  if (ev.type === "report.generating") {
    $("scan-report-card").style.display = "";
    $("scan-report-summary").textContent = "正在基于已执行记录生成客户报告，停止前的过程与已获取凭据也会整理进去…";
  }
  if (ev.type === "scan.step") {
    if (d.status === "running") {
      state.scanStepState[d.id] = "running";
      state.scanStepSub[d.id] = d.detail || "";
    } else if (d.status === "done") {
      state.scanStepState[d.id] = "done";
      state.scanStepSub[d.id] = d.summary || "";
    } else if (d.status === "error") {
      state.scanStepState[d.id] = "error";
    }
    renderScanSteps();
  }
  if (ev.type === "report.ready") {
    $("scan-report-card").style.display = "";
    $("scan-report-summary").textContent = d.summary || "报告已生成。";
    $("scan-report-view").href = d.html_url + "&inline=1";
    $("scan-report-md").href = d.md_url;
    $("scan-report-html").href = d.html_url;
    loadReports();
  }
  if (ev.type === "notify.mail" || ev.type === "notify.call" ||
      ev.type === "notify.skipped" || ev.type === "notify.hint") {
    renderScanNotifyStatus(ev);
  }
  if (["task.done", "task.error", "task.stopped"].includes(ev.type)) {
    setScanRunning(false);
    if (d.tokens != null) renderTokenChip("scan-token", d);
    loadTasks();
    loadReports();
    if (ev.type === "task.done") {
      SCAN_STEPS.forEach((s) => { if (state.scanStepState[s.id] !== "done") state.scanStepState[s.id] = "done"; });
      renderScanSteps();
    } else if (ev.type === "task.error") {
      const cur = SCAN_STEPS.find((s) => state.scanStepState[s.id] === "running");
      if (cur) { state.scanStepState[cur.id] = "error"; renderScanSteps(); }
    } else if (ev.type === "task.stopped") {
      // 兜底：旧版本停止的任务没有自动报告时，给出卡片并允许手动补生成。
      const card = $("scan-report-card");
      if (card.style.display === "none") {
        card.style.display = "";
        $("scan-report-summary").textContent = "任务已停止。可点「重新生成」基于停止前的完整事件记录补出客户报告（未完成环节会如实标注）。";
      }
    }
  }
}
function scanHooks() {
  return {
    onEvent: (ev) => {
      handleScanEvent(ev);
      // 主流在终端 tcScanTerm 时，把事件同步进扫描页（scanTerm 自身渲染时去重会跳过）。
      if (state.streamTerm !== scanTerm) scanTerm.render(ev);
    },
    onEnd: () => {
      setScanRunning(false);
      loadTasks();
      loadReports();
      try { tcScanTerm.removeActivity(); } catch { /* noop */ }
      if (state.termTaskTid) {
        state.termTaskTid = null;
        TC.running = false;
        setTcRunningUI(false);
        tcResetOut();
        const st = $("tc-state");
        if (st) st.textContent = "";
        tcScroll();
      }
    },
  };
}
function resumeScan() {
  // 主流正在终端 tcScanTerm 上时不要抢占：scanHooks 已把事件转发给 scanTerm。
  if (state.scanTid && state.scanRunning &&
      state.streamTerm !== scanTerm && state.streamTerm !== tcScanTerm) {
    openStream(state.scanTid, scanTerm, scanHooks());
  }
}
function bindScan() {
  // d20：一键只读扫描入口已下线，扫描页只保留 AI 黑盒渗透；停止/清屏仍在此绑定。
  $("btn-scan-stop").addEventListener("click", async () => {
    if (!state.scanTid) return;
    await api("/api/tasks/" + state.scanTid + "/stop", { method: "POST" }).catch(() => {});
    toast("已请求停止，正在终止当前任务…", "warn");
  });
  $("scan-clear").addEventListener("click", () => scanTerm.clear());
  $("scan-report-regen").addEventListener("click", () => {
    if (!state.scanTid) { toast("请先运行一个任务", "warn"); return; }
    regenerateReport(state.scanTid, {
      onStart: () => {
        $("scan-report-card").style.display = "";
        $("scan-report-summary").textContent = "正在基于完整事件流重新生成报告…";
      },
      onDone: () => {
        $("scan-report-summary").textContent = "报告已重新生成，可在线查看或下载。";
        loadReports();
      },
    });
  });
  $("scan-report-notify").addEventListener("click", () => {
    if (!state.scanTid) { toast("请先运行一个任务", "warn"); return; }
    sendTaskNotify(state.scanTid, $("scan-report-notify"));
  });
}

function renderScanNotifyStatus(ev) {
  const box = $("scan-notify-status");
  if (!box) return;
  const d = ev.data || {};
  let cls = "info", msg = "";
  if (ev.type === "notify.mail") {
    cls = d.status === "sent" ? "ok" : d.status === "failed" ? "err" : "info";
    msg = d.status === "sent" ? "✉ 报告邮件已发送至 " + (d.to || "")
      : d.status === "failed" ? "✉ 邮件发送失败：" + (d.detail || "")
      : "✉ 正在发送报告邮件…";
  } else if (ev.type === "notify.call") {
    cls = d.status === "sent" ? "ok" : d.status === "failed" ? "err" : "info";
    msg = d.status === "sent" ? "☎ 电话通知已接通并播放结论"
      : d.status === "failed" ? "☎ 电话通知失败：" + (d.detail || "")
      : "☎ 正在外呼 " + (d.number || "") + " …";
  } else if (ev.type === "notify.skipped") {
    cls = "warn"; msg = "⚠ " + (d.message || "通知未配置");
  } else {
    cls = "hint"; msg = "🔔 " + (d.message || "");
  }
  box.hidden = false;
  box.className = "notify-status-line " + cls;
  box.textContent = msg;
}

/* ---------------- AI 技能挖洞（内置技能库） ---------------- */
const AI_SKILL_HIDDEN_GROUPS = new Set(["扫描档位", "专项指令", "弱口令爆破（12 项）"]);
// 终端 [10] AI 挖洞默认注入的高价值打法（id 必须存在于 catalog.json）。
const AI_DEFAULT_SKILLS = [
  "sql_injection", "xss", "ssrf", "idor", "rce",
  "weak_password_detection", "authentication_jwt", "information_disclosure",
  "path_traversal_lfi_rfi", "insecure_file_uploads",
];

function aiEnsureSet() {
  // d20：黑盒渗透默认勾选 10 个高价值打法，用户可自行增减或清空后用预设。
  if (!state.aiSkills) state.aiSkills = new Set(AI_DEFAULT_SKILLS);
  if (!state.aiTier) state.aiTier = "standard";
  return state.aiSkills;
}
async function ensureAiCatalog() {
  if (state.aiCatalog) return state.aiCatalog;
  const d = await api("/api/skills");
  state.aiCatalog = d;
  aiEnsureSet();
  renderAiPresets();
  renderAiSkillList();
  return d;
}
function findAiEntry(id) {
  for (const g of (state.aiCatalog?.groups || [])) {
    const f = g.items.find((i) => i.id === id);
    if (f) return f;
  }
  return null;
}
function skillCn(id) {
  const e = findAiEntry(id);
  return e ? e.cn : id;
}
function renderAiPresets() {
  const sel = $("ai-preset");
  if (!sel || !state.aiCatalog) return;
  const presetGroups = (state.aiCatalog.groups || [])
    .filter((g) => g.group === "专项指令" || g.group.startsWith("弱口令"));
  let html = '<option value="">无专项预设（仅按勾选技能 / 补充指令）</option>';
  presetGroups.forEach((g) => {
    const items = g.items.filter((it) => it.id !== "convergence");
    if (!items.length) return;
    html += `<optgroup label="${esc(g.group)}">` + items.map((it) =>
      `<option value="${esc(it.id)}">${esc(it.cn)}${it.desc ? " — " + esc(it.desc) : ""}</option>`
    ).join("") + "</optgroup>";
  });
  sel.innerHTML = html;
  updateAiPresetHint();
}
function updateAiPresetHint() {
  const sel = $("ai-preset");
  const hint = $("ai-preset-hint");
  if (!sel || !hint || !state.aiCatalog) return;
  const id = sel.value;
  if (!id) { hint.textContent = ""; return; }
  const e = findAiEntry(id);
  const auto = (e?.skills || []).map(skillCn).join("、");
  hint.textContent = "选择后自动加载该专项指令" +
    (auto ? "，并挂载打法：" + auto : "") + "；收敛与中文报告要求始终附加。";
}
function aiVisibleGroups() {
  const q = ($("ai-skill-q")?.value || "").trim().toLowerCase();
  return (state.aiCatalog?.groups || [])
    .filter((g) => !AI_SKILL_HIDDEN_GROUPS.has(g.group))
    .map((g) => ({
      group: g.group,
      items: g.items.filter((it) => !q ||
        [it.id, it.cn, it.desc].join(" ").toLowerCase().includes(q)),
    }))
    .filter((g) => g.items.length);
}
function updateAiCount() {
  const el = $("ai-skill-count");
  if (el) el.textContent = "已选 " + aiEnsureSet().size + " 项";
}
function renderAiSkillList() {
  const box = $("ai-skill-list");
  if (!box || !state.aiCatalog) return;
  const groups = aiVisibleGroups();
  if (!groups.length) {
    box.innerHTML = '<div class="ai-skill-empty">没有匹配的技能，换个关键词试试（如 sql / xss / 越权 / 爆破）</div>';
    updateAiCount();
    return;
  }
  const chosen = aiEnsureSet();
  box.innerHTML = groups.map((g) => `
    <div class="ai-skill-group">
      <div class="ai-skill-gt"><span>${esc(g.group)}</span><em>${g.items.length}</em></div>
      ${g.items.map((it) => `
        <label class="ai-skill-item" title="${esc(it.desc || "")}">
          <input type="checkbox" data-id="${esc(it.id)}" ${chosen.has(it.id) ? "checked" : ""}>
          <span class="asi-cn">${esc(it.cn)}</span>
          <span class="asi-id">${esc(it.id)}</span>
        </label>`).join("")}
    </div>`).join("");
  box.querySelectorAll("input[type=checkbox]").forEach((cb) => {
    cb.addEventListener("change", () => {
      if (cb.checked) chosen.add(cb.dataset.id);
      else chosen.delete(cb.dataset.id);
      updateAiCount();
    });
  });
  updateAiCount();
}
function aiSelectAllVisible() {
  aiVisibleGroups().forEach((g) => g.items.forEach((it) => aiEnsureSet().add(it.id)));
  renderAiSkillList();
}
function aiClearAll() {
  aiEnsureSet().clear();
  renderAiSkillList();
}
async function startAiScan() {
  const url = $("scan-url").value.trim();
  const err = $("scan-error");
  err.textContent = "";
  if (!url) { err.textContent = "请输入授权目标 URL、域名或 IP。"; return; }

  await ensureAiCatalog();
  const preset = $("ai-preset").value;
  const tier = state.aiTier || "standard";
  let skills = [...aiEnsureSet()];
  // 用户清空了技能且未选预设时，回退默认高价值打法，保证“输 URL 即可打”。
  if (!skills.length && !preset) skills = AI_DEFAULT_SKILLS.slice();
  const prompt = $("ai-prompt").value.trim();
  const lhost = ($("ai-lhost")?.value || "").trim();
  const lportRaw = parseInt(($("ai-lport")?.value || "").trim(), 10);
  const lport = Number.isFinite(lportRaw) && lportRaw > 0 ? lportRaw : null;

  setScanRunning(true);
  const stepsCard = $("scan-steps-card");
  if (stepsCard) stepsCard.style.display = "none";
  $("scan-report-card").style.display = "none";
  scanTerm.clear();
  // d33：终端为唯一主界面。事件主渲染到 #tc-flow，同时转发一份给扫描页 scanTerm，
  // 用户重开「渗透」弹层时仍能看到完整实时流与报告卡片。
  tcScanTerm.seen.clear();
  tcScanTerm.outEl = null;
  dismissWelcome();
  tcEcho("ai " + url);
  TC.running = true;
  setTcRunningUI(true);
  $("tc-state").textContent = "AI 渗透执行中…";
  const body = { target: url, prompt, skills, preset, tier, mode: "agent", lhost, lport };
  try {
    const r = await api("/api/chat", { method: "POST", body: JSON.stringify(body) });
    state.scanTid = r.task_id;
    state.termTaskTid = r.task_id;
    switchView("terminal", { reset: true });
    openStream(r.task_id, tcScanTerm, scanHooks());
    setTimeout(focusTcInput, 320);
    loadTasks();
  } catch (e) {
    err.textContent = e.message;
    toast(e.message, "err", 5600);
    setScanRunning(false);
    TC.running = false;
    setTcRunningUI(false);
    $("tc-state").textContent = "";
  }
}
function bindAiScan() {
  $$("#ai-tier button").forEach((b) => b.addEventListener("click", () => {
    state.aiTier = b.dataset.t;
    $$("#ai-tier button").forEach((x) => x.classList.toggle("active", x === b));
  }));
  $("ai-preset").addEventListener("change", updateAiPresetHint);
  $("ai-skill-q").addEventListener("input", renderAiSkillList);
  $("ai-skill-all").addEventListener("click", aiSelectAllVisible);
  $("ai-skill-clear").addEventListener("click", aiClearAll);
  $("btn-ai-start").addEventListener("click", startAiScan);
}

/* ---------------- 任务中心 ---------------- */
async function loadTasks() {
  let tasks = [];
  try {
    const r = await api("/api/tasks");
    tasks = r.tasks || [];
  } catch { return; }
  state.tasks = tasks;
  const box = $("task-list");
  const dashBody = $("dash-tasks").querySelector("tbody");
  box.innerHTML = "";
  dashBody.innerHTML = "";

  if (!tasks.length) {
    box.appendChild(el("div", "empty", "暂无任务"));
  }
  tasks.forEach((t) => {
    const item = el("div", "task-item" + (t.id === state.taskId ? " active" : ""));
    const top = el("div", "t-top");
    top.appendChild(el("span", "s-dot " + (t.status || "queued")));
    const label = t.mode === "scan" ? (t.target || "一键扫描") : (t.target || t.command || "AI 任务");
    top.appendChild(el("span", "t-target", label));
    top.appendChild(el("span", "badge " + statusBadge(t.status), STATUS_CN[t.status] || t.status));
    item.appendChild(top);
    const meta = el("div", "t-meta");
    meta.appendChild(el("span", "", t.id.slice(-6)));
    meta.appendChild(el("span", "", fmtTime(t.created_at)));
    if (t.mode) meta.appendChild(el("span", "", t.mode === "scan" ? "扫描" : "AI"));
    if (t.tokens > 0) meta.appendChild(el("span", "mono", "◈ " + fmtNum(t.tokens)));
    if (t.report_ready) meta.appendChild(el("span", "t-rep", "报告"));
    item.appendChild(meta);
    if (t.prompt && t.mode !== "scan") item.appendChild(el("div", "t-cmd", t.prompt));
    item.addEventListener("click", () => selectTask(t.id));
    box.appendChild(item);

    // 仪表盘最近 6 条
    if (dashBody.children.length < 6) {
      const tr = document.createElement("tr");
      tr.className = "clickable";
      tr.innerHTML = `<td>${esc(t.target || "-")}</td>
        <td>${t.mode === "scan" ? "一键扫描" : "AI 助手"}</td>
        <td><span class="badge ${statusBadge(t.status)}"><span class="dot"></span>${esc(STATUS_CN[t.status] || t.status)}</span></td>
        <td class="mono">${esc(fmtTime(t.created_at))}</td>`;
      tr.addEventListener("click", () => { switchView("tasks"); selectTask(t.id); });
      dashBody.appendChild(tr);
    }
  });
  $("kpi-tasks").textContent = tasks.length;
  refreshUrlList();
  updateTaskReportButton();
  updateTaskFollowupButton();
  const cur = tasks.find((t) => t.id === state.taskId);
  if (cur) renderTokenChip("task-token", cur);
}
function statusBadge(st) {
  if (st === "done") return "ok";
  if (["running", "queued"].includes(st)) return "run";
  if (["error", "blocked"].includes(st)) return "err";
  if (st === "stopped") return "warn";
  return "off";
}
async function selectTask(id) {
  state.taskId = id;
  $$(".task-item").forEach((it, i) => it.classList.toggle("active", false));
  await loadTasks();
  $("task-term-title").textContent = "任务 " + id;
  taskTerm.clear();
  const cur = (state.tasks || []).find((t) => t.id === id);
  if (cur) renderTokenChip("task-token", cur);
  updateTaskReportButton();
  updateTaskFollowupButton();
  openStream(id, taskTerm, {
    onEvent: (ev) => {
      if (ev.type === "task.tokens") renderTokenChip("task-token", ev.data || {});
      if (ev.type === "report.ready" || ev.type === "task.stopped" || ev.type === "task.done") {
        loadTasks();
        loadReports();
      }
    },
    onEnd: () => {
      // 回放的已停止任务可能最后停在 tool.start（无 tool.result/终态事件），清理残留执行行。
      try { taskTerm.removeActivity(); } catch { /* noop */ }
      loadTasks(); loadReports();
    },
  });
}
/* 任务中心工具栏报告按钮：已有报告直接打开 HTML；否则后台生成（含已停止/历史任务）。 */
function updateTaskReportButton() {
  const btn = $("btn-task-report");
  if (!btn || !state.taskId) return;
  const t = (state.tasks || []).find((x) => x.id === state.taskId);
  const ready = !!(t && t.report_ready) ||
    (state.reports || []).some((r) => r.id === state.taskId);
  btn.dataset.ready = ready ? "1" : "0";
  btn.disabled = false;
  btn.textContent = ready ? "查看报告" : "生成报告";
}
/* 续测按钮：运行/排队中禁用（避免并行两个任务），其余（含 stopped/error/无报告）可用。 */
function updateTaskFollowupButton() {
  const btn = $("btn-task-followup");
  if (!btn || !state.taskId) return;
  const t = (state.tasks || []).find((x) => x.id === state.taskId);
  const busy = t && ["running", "queued"].includes(t.status);
  btn.disabled = !!busy;
  btn.title = busy
    ? "任务仍在运行：可先「停止」中断，结束后再续测"
    : "基于该任务的报告/执行记录继续测试；已停止、失败或被中断的任务也可续";
}
function regenerateReport(tid, hooks = {}) {
  const btn = $("btn-task-report");
  if (btn) { btn.disabled = true; btn.textContent = "生成中…"; }
  if (hooks.onStart) hooks.onStart();
  return api(`/api/tasks/${tid}/report`, { method: "POST" })
    .then(() => {
      toast("报告生成中，完成后可直接在线查看", "info", 4200);
      const started = Date.now();
      const timer = setInterval(async () => {
        await loadReports();
        await loadTasks();
        const ready = (state.reports || []).some((r) => r.id === tid);
        if (ready || Date.now() - started > 180000) {
          clearInterval(timer);
          if (btn) { btn.disabled = false; btn.textContent = ready ? "查看报告" : "生成报告"; }
          if (ready) {
            toast("报告已生成", "ok");
            if (hooks.onDone) hooks.onDone();
          } else if (hooks.onTimeout) hooks.onTimeout();
        }
      }, 3000);
    })
    .catch((e) => {
      if (btn) { btn.disabled = false; btn.textContent = "生成报告"; }
      toast(e.message, "err");
      throw e;
    });
}
async function exportTaskLog() {
  if (!state.taskId) { toast("请先选择一个任务", "warn"); return; }
  try {
    const r = await api("/api/tasks/" + state.taskId);
    const lines = (r.task.events || []).map((ev) => {
      const payload = ev.type === "tool.output" ? (ev.data.chunk || "") : JSON.stringify(ev.data);
      return `[${new Date(ev.ts * 1000).toISOString()}] ${ev.type} ${payload}`;
    });
    const blob = new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `soojoy-pt-${state.taskId}.log`;
    a.click();
    URL.revokeObjectURL(a.href);
  } catch (e) { toast(e.message, "err"); }
}
function bindTasks() {
  $("btn-task-refresh").addEventListener("click", loadTasks);
  $("btn-task-stop").addEventListener("click", async () => {
    if (!state.taskId) return;
    await api("/api/tasks/" + state.taskId + "/stop", { method: "POST" }).catch(() => {});
  });
  $("btn-task-export").addEventListener("click", exportTaskLog);
  $("btn-task-clear").addEventListener("click", () => taskTerm.clear());
  $("btn-task-report").addEventListener("click", async () => {
    if (!state.taskId) { toast("请先选择左侧任务", "warn"); return; }
    const btn = $("btn-task-report");
    if (btn.dataset.ready === "1") {
      window.open(`/api/reports/${state.taskId}/download?fmt=html&inline=1`, "_blank", "noopener");
      return;
    }
    try { await regenerateReport(state.taskId); } catch { /* 已提示 */ }
  });
  $("btn-task-notify").addEventListener("click", () => {
    if (!state.taskId) { toast("请先选择左侧任务", "warn"); return; }
    sendTaskNotify(state.taskId, $("btn-task-notify"));
  });
  $("btn-task-followup").addEventListener("click", () => {
    if (!state.taskId) { toast("请先选择左侧任务", "warn"); return; }
    continueTaskFrom(state.taskId, { btn: $("btn-task-followup") });
  });
}

/* ---------------- 工具库 ---------------- */
let toolsData = null;
async function loadTools() {
  const box = $("tool-categories");
  box.innerHTML = '<div class="empty">正在探测 Kali 工具状态…</div>';
  try {
    const r = await api("/api/tools");
    toolsData = r;
    const total = r.total || 0, installed = r.installed || 0;
    $("tools-count").textContent = `${installed} / ${total} 已安装`;
    $("tools-bar").style.width = (total ? Math.round(installed / total * 100) : 0) + "%";
    $("kpi-tools").textContent = `${installed}/${total}`;
    setDot("sd-kali", true);
    $("sd-kali-txt").textContent = "在线";
    $("kpi-kali").textContent = "在线";
    $("kpi-kali").className = "kpi-v";
    $("kpi-kali-s").textContent = "SSH 已连接";
    renderCategories(r.categories || []);
    renderSideTools(r.categories || [], r.installed, r.total);
    if (r.job) renderJob(r.job);
    else $("install-job").style.display = "none";
    if (r.job && r.job.state === "running") scheduleJobPoll();
  } catch (e) {
    box.innerHTML = `<div class="empty">Kali 连接失败：${esc(e.message)}<br>请确认 kali 容器已启动（docker compose ps）。</div>`;
    setDot("sd-kali", false);
    $("sd-kali-txt").textContent = "离线";
    $("kpi-kali").textContent = "离线";
    $("kpi-kali").className = "kpi-v red";
    $("kpi-kali-s").textContent = e.message.slice(0, 40);
  }
}
function renderCategories(cats) {
  const box = $("tool-categories");
  box.innerHTML = "";
  cats.forEach((cat, idx) => {
    const installed = cat.tools.filter((t) => t.installed).length;
    const item = el("div", "cat-item" + (idx === 0 ? " open" : ""));
    const head = el("button", "cat-head");
    head.type = "button";
    head.innerHTML = `<span class="cat-ico">${esc(cat.icon || "◈")}</span>
      <span class="cat-name">${esc(cat.name)}</span>
      <span class="cat-count">${installed}/${cat.tools.length}</span>
      <span class="cat-install"><button class="mini" data-install-cat="${esc(cat.id)}">安装本类</button></span>
      <span class="cat-arrow">▶</span>`;
    head.addEventListener("click", (e) => {
      if (e.target.closest("[data-install-cat]")) return;
      item.classList.toggle("open");
    });
    head.querySelector("[data-install-cat]").addEventListener("click", (e) => {
      e.stopPropagation();
      installTools({ category: cat.id }, `安装「${cat.name}」的全部工具？`);
    });

    const body = el("div", "cat-body");
    const grid = el("div", "tool-grid");
    cat.tools.forEach((t) => {
      const cell = el("div", "tool-cell");
      cell.innerHTML = `<div class="tc-top">
          <span class="tc-name">${esc(t.name)}</span>
          <span class="tc-bin mono">${esc(t.bin)}</span>
          <span class="badge ${t.installed ? "ok" : "off"}">${t.installed ? "已安装" : "未安装"}</span>
        </div>
        <div class="tc-desc">${esc(t.desc || "")}</div>
        <div class="tc-pkg">apt: ${esc(t.pkg)}</div>`;
      grid.appendChild(cell);
    });
    body.appendChild(grid);
    item.appendChild(head);
    item.appendChild(body);
    box.appendChild(item);
  });
}
function renderJob(job) {
  const card = $("install-job");
  card.style.display = "";
  const stateBadge = $("job-state");
  if (job.state === "running") {
    stateBadge.className = "badge run";
    stateBadge.innerHTML = '<span class="dot"></span>安装中';
  } else if (job.state === "done") {
    stateBadge.className = job.fail ? "badge warn" : "badge ok";
    stateBadge.innerHTML = `<span class="dot"></span>${job.fail ? "完成（有失败）" : "完成"}`;
  } else {
    stateBadge.className = "badge off";
    stateBadge.textContent = job.state || "-";
  }
  const done = (job.ok || 0) + (job.fail || 0);
  const pct = job.total ? Math.round(done / job.total * 100) : 0;
  $("job-bar").style.width = pct + "%";
  $("job-meta").textContent =
    `${job.label || "安装任务"} · 共 ${job.total || 0} 个 · 成功 ${job.ok || 0} · 失败 ${job.fail || 0}` +
    (job.current ? ` · 当前：${job.current}` : "");
  $("job-log").textContent = job.log_tail || "";
  $("job-log").scrollTop = $("job-log").scrollHeight;
}
function scheduleJobPoll() {
  if (state.jobTimer) clearTimeout(state.jobTimer);
  state.jobTimer = setTimeout(pollJob, 2500);
}
async function pollJob() {
  try {
    const r = await api("/api/tools/install/status");
    const job = r.job;
    if (!job) { $("install-job").style.display = "none"; return; }
    renderJob(job);
    if (job.state === "running") {
      scheduleJobPoll();
    } else {
      toast(`安装结束：成功 ${job.ok || 0}，失败 ${job.fail || 0}`, job.fail ? "warn" : "ok");
      loadTools();
    }
  } catch {
    scheduleJobPoll();
  }
}
async function installTools(payload, confirmMsg) {
  if (confirmMsg && !window.confirm(confirmMsg)) return;
  try {
    const r = await api("/api/tools/install", { method: "POST", body: JSON.stringify(payload) });
    if (r.started === false) { toast(r.reason || "已有安装任务在进行", "warn"); return; }
    toast("安装任务已开始，可在下方查看实时日志");
    if (r.job) renderJob(r.job);
    scheduleJobPoll();
  } catch (e) { toast(e.message, "err", 5000); }
}
function bindTools() {
  $("btn-tools-refresh").addEventListener("click", loadTools);
  $("btn-install-all").addEventListener("click", () =>
    installTools({ all: true }, "一键安装工具库内全部精选工具（含 Metasploit 等，体积较大）。\n安装在 Kali 容器内进行，成功后持久化，容器重建自动恢复。是否继续？"));
  $("btn-install-large").addEventListener("click", () =>
    installTools({ kali_large: true }, "kali-linux-large 是完整 Kali 大合集，约 10GB+ 下载与安装，耗时很长。\n确认磁盘空间充足后继续？"));
}

/* ---------------- 报告中心 ---------------- */
async function loadReports() {
  const tbody = $("reports-table").querySelector("tbody");
  const empty = $("reports-empty");
  try {
    const r = await api("/api/reports");
    const reports = r.reports || [];
    state.reports = reports;
    tbody.innerHTML = "";
    empty.style.display = reports.length ? "none" : "";
    reports.forEach((rp) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${esc(rp.host || "-")}</td>
        <td class="mono">${esc(rp.id)}</td>
        <td class="mono">${esc(fmtTime(rp.created))}</td>
        <td class="mono">${esc(fmtSize(rp.size))}</td>
        <td>
          <a class="mini" target="_blank" rel="noopener" href="${esc(rp.html_url + "&inline=1")}">在线查看</a>
          <a class="mini" href="${esc(rp.html_url)}" download>HTML</a>
          <a class="mini ghost" href="${esc(rp.md_url)}" download title="Markdown 源文件">MD</a>
          <button type="button" class="mini" data-fu-auto="${esc(rp.id)}">自动续打</button>
          <button type="button" class="mini" data-fu-manual="${esc(rp.id)}">手动续打</button>
        </td>`;
      tbody.appendChild(tr);
    });
    $("kpi-reports").textContent = reports.length;
    updateTaskReportButton();
  } catch { /* 静默 */ }
}
function bindReports() {
  $("btn-reports-refresh").addEventListener("click", loadReports);
  const tb = $("reports-table").querySelector("tbody");
  tb.addEventListener("click", (e) => {
    const a = e.target.closest("[data-fu-auto]");
    const m = e.target.closest("[data-fu-manual]");
    if (a) openFollowupView(a.dataset.fuAuto, "auto");
    else if (m) openFollowupView(m.dataset.fuManual, "manual");
  });
}

/* ---------------- 中断/失败任务一键续测（无报告也可，基于事件转录） ---------------- */
function fuInlineBtn(tid) {
  if (!tid) return "";
  return ` <button type="button" class="tc-inline-fu" data-fu-tid="${esc(tid)}" `
    + `title="基于本次报告/执行记录继续测试；已停止、失败或被中断的任务也可续">↻ 继续测试</button>`;
}
async function launchFollowupStream(newTid, target, sourceTid, tier) {
  state.scanTid = newTid;
  state.termTaskTid = newTid;
  // 二次渗透/续测同样是 AI 任务：置位后主终端「中断」才会走 /api/tasks/<tid>/stop，
  // 否则会误落到手动 shell 的 /api/terminal/stop。
  setScanRunning(true);
  closeOverlays();
  try { tcEcho("followup " + (target || "")); } catch { /* ignore */ }
  try { tcSys(`▶ 续测启动：${target || ""} · ${tier || "deep"}档 · 来源任务 ${sourceTid || "-"}`); } catch { /* ignore */ }
  TC.running = true;
  setTcRunningUI(true);
  $("tc-state").textContent = "续测执行中…";
  try { openStream(newTid, tcScanTerm, scanHooks()); } catch { /* ignore */ }
  setTimeout(focusTcInput, 320);
}
async function continueTaskFrom(tid, opts = {}) {
  if (!tid) { toast("请先选择一个任务", "warn"); return; }
  const tier = opts.tier || (typeof FollowupUI !== "undefined" && FollowupUI.tier) || "deep";
  const btn = opts.btn || null;
  const oldText = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "正在创建续测…"; }
  try {
    const r = await api(`/api/reports/${encodeURIComponent(tid)}/followup`, {
      method: "POST",
      body: JSON.stringify({
        mode: "auto", tier,
        focus: opts.focus || "",
        include_transcript: true, include_hosts: true,
      }),
    });
    if (r.warnings && r.warnings.length) toast(r.warnings.join("；"), "info", 5600);
    toast(`已基于上次执行记录启动续测：${r.task_id}`, "ok");
    switchView("terminal");
    await new Promise((res) => setTimeout(res, 180));
    await launchFollowupStream(r.task_id, r.target, tid, tier);
    loadTasks();
  } catch (e) {
    toast(e.message || "续测启动失败", "err", 6000);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = oldText || "↻ 续测"; }
  }
}
// 终态横幅里的内联「继续测试」按钮（主终端 / 任务回放共用，事件委托）。
document.addEventListener("click", (e) => {
  const b = e.target.closest && e.target.closest("[data-fu-tid]");
  if (!b) return;
  e.preventDefault();
  const tid = b.getAttribute("data-fu-tid");
  if (tid) continueTaskFrom(tid, { btn: b });
});

/* ---------------- d339 二次渗透（报告续打：自动 / 手动） ---------------- */
const FollowupUI = {
  reports: [],
  selectedTid: "",
  mode: "auto",
  tier: "deep",
  context: "",
  seq: 0,
  bound: false,
  TIER_LABEL: { quick: "轻量 · 80 轮", standard: "标准 · 200 轮", deep: "深度 · 500 轮" },
  tierLabel() { return this.TIER_LABEL[this.tier] || this.TIER_LABEL.deep; },
  autoBtnHtml() { return `▶ 一键启动二次渗透（<span id="fu-auto-tier-label">${this.tierLabel()}</span>）`; },
  manualBtnHtml() { return `▶ 启动二次渗透（<span id="fu-manual-tier-label">${this.tierLabel()}</span>）`; },
  syncTierUI() {
    const lab = this.tierLabel();
    const a = $("fu-auto-tier-label"); if (a) a.textContent = lab;
    const m = $("fu-manual-tier-label"); if (m) m.textContent = lab;
    const h = $("fu-auto-hint");
    if (h) h.textContent = `将新建一个「${lab}」档位任务并跳到实时终端；上下文仅用于本次任务，不会随客户报告外发。`;
  },
  init() {
    this.bindStatic();
    this.syncTierUI();
    if (!this.reports.length) this.loadReports();
  },
  bindStatic() {
    if (this.bound) return;
    this.bound = true;
    $("fu-mode").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-mode]");
      if (b) this.setMode(b.dataset.mode);
    });
    $("fu-tier").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-t]");
      if (!b) return;
      this.tier = b.dataset.t;
      $$("#fu-tier button").forEach((x) => x.classList.toggle("active", x === b));
      this.syncTierUI();
    });
    $("fu-chips").addEventListener("click", (e) => {
      const b = e.target.closest("[data-focus]");
      if (!b) return;
      const ta = $("fu-focus");
      const cur = ta.value.trim().replace(/[；;。\s]+$/, "");
      ta.value = cur ? cur + "；" + b.dataset.focus : b.dataset.focus;
      ta.focus();
    });
    $("fu-report").addEventListener("change", (e) => this.select(e.target.value));
    $("fu-refresh-reports").addEventListener("click", () => this.loadReports(this.selectedTid));
    $("fu-run-auto").addEventListener("click", () => this.runAuto());
    $("fu-build-draft").addEventListener("click", () => this.buildManual());
    $("fu-submit-manual").addEventListener("click", () => this.submitManual());
    $("fu-copy-prompt").addEventListener("click", () => {
      const t = $("fu-prompt");
      t.select();
      const done = () => toast("已复制续打指令", "ok");
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(t.value).then(done).catch(() => { document.execCommand("copy"); done(); });
      } else { document.execCommand("copy"); done(); }
    });
    $("fu-open-help").addEventListener("click", () => TCM.runNav("help"));
  },
  setMode(m) {
    this.mode = m === "manual" ? "manual" : "auto";
    $$("#fu-mode button").forEach((b) => b.classList.toggle("active", b.dataset.mode === this.mode));
    $("fu-panel-auto").hidden = this.mode !== "auto";
    $("fu-panel-manual").hidden = this.mode !== "manual";
    this.syncTierUI();
  },
  async loadReports(preselect) {
    const seq = ++this.seq;
    const sel = $("fu-report");
    try {
      const r = await api("/api/reports");
      if (seq !== this.seq) return;
      this.reports = r.reports || [];
      sel.innerHTML = this.reports.length
        ? this.reports.map((rp) => `<option value="${esc(rp.id)}">${esc(rp.host || "-")} · ${esc(rp.id)} · ${esc(fmtTime(rp.created))}</option>`).join("")
        : `<option value="">（暂无报告）</option>`;
      const want = preselect || this.selectedTid || (this.reports[0] && this.reports[0].id) || "";
      if (want && this.reports.some((x) => x.id === want)) {
        sel.value = want;
        this.select(want);
      } else {
        this.selectedTid = "";
        this.renderMeta(null);
      }
    } catch { /* 下拉保持空，错误由全局提示 */ }
  },
  select(tid) {
    this.selectedTid = tid || "";
    const rp = this.reports.find((x) => x.id === this.selectedTid);
    this.renderMeta(rp);
    this.context = "";
    $("fu-context").textContent = "";
    $("fu-prompt").value = "";
    $("fu-submit-manual").disabled = false;
    $("fu-copy-prompt").disabled = true;
  },
  renderMeta(rp) {
    const box = $("fu-meta");
    if (!rp) { box.innerHTML = '<span class="dim small">暂无报告，请先在「渗透」跑一个授权目标。</span>'; return; }
    box.innerHTML =
      `<span class="fu-chip">目标 <b>${esc(rp.host || "-")}</b></span>` +
      `<span class="fu-chip">任务 ${esc(rp.id)}</span>` +
      `<span class="fu-chip">${esc(fmtTime(rp.created))}</span>` +
      `<span class="fu-chip">${esc(fmtSize(rp.size))}</span>`;
  },
  payload(extra) {
    return Object.assign({
      tier: this.tier,
      focus: $("fu-focus").value.trim(),
      include_transcript: $("fu-include-transcript").checked,
      include_hosts: $("fu-include-hosts").checked,
    }, extra || {});
  },
  async runAuto() {
    const tid = this.selectedTid;
    const err = $("fu-error");
    err.textContent = "";
    if (!tid) { err.textContent = "请先选择一份历史报告。"; return; }
    const btn = $("fu-run-auto");
    btn.disabled = true;
    btn.textContent = "正在创建二次渗透任务…";
    try {
      const r = await api(`/api/reports/${encodeURIComponent(tid)}/followup`, {
        method: "POST", body: JSON.stringify(this.payload({ mode: "auto" })),
      });
      if (r.warnings && r.warnings.length) toast(r.warnings.join("；"), "info", 5600);
      toast(`二次渗透任务已启动（${this.tierLabel()}）：` + r.task_id, "ok");
      await this.startTask(r.task_id, r.target);
    } catch (e) {
      err.textContent = e.message || "启动失败";
      toast(e.message || "启动失败", "err", 5600);
    } finally {
      btn.disabled = false;
      btn.innerHTML = this.autoBtnHtml();
    }
  },
  async buildManual(silent) {
    const tid = this.selectedTid;
    const err = $("fu-error");
    err.textContent = "";
    if (!tid) { err.textContent = "请先选择一份历史报告。"; return false; }
    const btn = $("fu-build-draft");
    btn.disabled = true;
    const old = btn.textContent;
    btn.textContent = "正在整理报告与执行记录…";
    try {
      const r = await api(`/api/reports/${encodeURIComponent(tid)}/followup`, {
        method: "POST", body: JSON.stringify(this.payload({ mode: "manual" })),
      });
      this.context = r.context || "";
      $("fu-prompt").value = r.prompt || "";
      $("fu-context").textContent = this.context || "（无额外上下文）";
      $("fu-copy-prompt").disabled = false;
      if (r.warnings && r.warnings.length) toast(r.warnings.join("；"), "info", 5600);
      if (!silent) toast("已生成草稿，可编辑后发送", "ok");
      return true;
    } catch (e) {
      err.textContent = e.message || "生成失败";
      toast(e.message || "生成失败", "err", 5600);
      return false;
    } finally {
      btn.disabled = false;
      btn.textContent = old;
    }
  },
  async submitManual() {
    const tid = this.selectedTid;
    const err = $("fu-error");
    err.textContent = "";
    if (!tid) { err.textContent = "请先选择报告。"; return; }
    const rp = this.reports.find((x) => x.id === tid);
    const target = (rp && rp.host) || "";
    if (!target) { err.textContent = "缺少目标，请改用自动模式，或在专业模式手动填写目标。"; return; }
    let prompt = $("fu-prompt").value.trim();
    if (!prompt) {
      // 未生成草稿也未手写：点启动时自动组装（含报告与执行记录上下文），随后直接发送。
      const ok = await this.buildManual(true);
      if (!ok) return;
      prompt = $("fu-prompt").value.trim();
      if (!prompt) { err.textContent = "续打指令为空，请先点「生成草稿」或手动填写。"; return; }
    }
    const btn = $("fu-submit-manual");
    btn.disabled = true;
    btn.textContent = "启动中…";
    try {
      const skills = (typeof AI_DEFAULT_SKILLS !== "undefined" && Array.isArray(AI_DEFAULT_SKILLS)) ? AI_DEFAULT_SKILLS.slice() : [];
      const r = await api("/api/chat", {
        method: "POST",
        body: JSON.stringify({ target, prompt, context: this.context, report_id: tid, skills, preset: "", tier: this.tier }),
      });
      toast(`二次渗透任务已启动（${this.tierLabel()}）：` + r.task_id, "ok");
      await this.startTask(r.task_id, target);
    } catch (e) {
      err.textContent = e.message || "启动失败";
      toast(e.message || "启动失败", "err", 5600);
      btn.disabled = false;
      btn.innerHTML = this.manualBtnHtml();
    }
  },
  async startTask(tid, target) {
    await launchFollowupStream(tid, target, this.selectedTid, this.tier);
    loadTasks();
  },
};
function initFollowupView() { FollowupUI.init(); }
function openFollowupView(tid, mode) {
  renderOverlay("followup");
  FollowupUI.bindStatic();
  FollowupUI.setMode(mode === "manual" ? "manual" : "auto");
  FollowupUI.loadReports(tid || "");
}
function initHelpView() { /* 使用说明为静态内容，无需加载 */ }
function openHelpView() { renderOverlay("help"); }

/* ---------------- d28 客户通知（邮件 / SIP 电话） ---------------- */
let notifyData = null;

function notifyMailFromForm() {
  return {
    enabled: $("nm-enabled").checked,
    to: $("nm-to").value.trim(),
    cc: $("nm-cc").value.trim(),
    from_name: $("nm-fromname").value.trim(),
    subject_prefix: $("nm-subject").value.trim(),
    attach_html: $("nm-attach-html").checked,
    attach_md: $("nm-attach-md").checked,
    smtp_host: $("nm-host").value.trim(),
    smtp_port: Number($("nm-port").value) || 587,
    smtp_user: $("nm-user").value.trim(),
    smtp_from: $("nm-from").value.trim(),
    smtp_pass: $("nm-pass").value,
    site_log_enabled: $("nm-site-en").checked,
    site_log_url: $("nm-site-url").value.trim(),
    site_log_token: $("nm-site-token").value,
    site_log_content: $("nm-site-content").checked,
  };
}
function notifyCallFromForm() {
  return {
    enabled: $("nc-enabled").checked,
    sip_host: $("nc-host").value.trim(),
    sip_port: Number($("nc-port").value) || 5060,
    transport: $("nc-transport").value,
    sip_user: $("nc-user").value.trim(),
    sip_pass: $("nc-pass").value,
    caller_id: $("nc-caller").value.trim(),
    called_number: $("nc-number").value.trim(),
    register: $("nc-register").checked,
    call_timeout: Number($("nc-timeout").value) || 75,
    tts_voice: $("nc-voice").value.trim(),
    tts_cluster: $("nc-cluster").value.trim(),
    speak_text: $("nc-speak").value.trim(),
  };
}
function updateNavDots(n) {
  const m = (n && n.mail) || {}, c = (n && n.call) || {};
  const dm = $("nav-dot-mail"), dc = $("nav-dot-call");
  if (dm) dm.hidden = !(m.enabled && m.to);
  if (dc) dc.hidden = !(c.enabled && c.sip_host && c.called_number);
}
function fillNotifyForms(n) {
  const m = n.mail || {}, c = n.call || {};
  const nmErr = $("nm-err"), ncErr = $("nc-err");
  if (nmErr) nmErr.textContent = "";
  if (ncErr) ncErr.textContent = "";
  $("nm-enabled").checked = !!m.enabled;
  $("nm-to").value = m.to || "";
  $("nm-cc").value = m.cc || "";
  $("nm-fromname").value = m.from_name || "";
  $("nm-subject").value = m.subject_prefix || "";
  $("nm-attach-html").checked = m.attach_html !== false;
  $("nm-attach-md").checked = m.attach_md !== false;
  $("nm-host").value = m.smtp_host || "";
  $("nm-port").value = m.smtp_port || 587;
  $("nm-user").value = m.smtp_user || "";
  $("nm-from").value = m.smtp_from || "";
  $("nm-pass").value = "";
  $("nm-pass").placeholder = m.smtp_pass_set
    ? "已保存授权码（留空不修改；环境变量优先）"
    : "未配置，可填站点 SMTP 授权码（留空则用环境变量）";

  $("nm-site-en").checked = m.site_log_enabled !== false;
  $("nm-site-url").value = m.site_log_url || "https://www.soojoy.net/admin/pt-mail-log.php";
  $("nm-site-token").value = "";
  $("nm-site-token").placeholder = m.site_log_token_set
    ? "已保存接收令牌（留空不修改；环境变量优先）"
    : "未配置，粘贴 pt_log_token 或面板密钥（留空则不同步）";
  $("nm-site-content").checked = m.site_log_content !== false;

  $("nc-enabled").checked = !!c.enabled;
  $("nc-host").value = c.sip_host || "";
  $("nc-port").value = c.sip_port || 5060;
  $("nc-transport").value = c.transport || "udp";
  $("nc-user").value = c.sip_user || "";
  $("nc-pass").value = "";
  $("nc-pass").placeholder = c.sip_pass_set ? "已保存 SIP 密码（留空不修改）" : "留空表示不修改";
  $("nc-caller").value = c.caller_id || "";
  $("nc-number").value = c.called_number || "";
  $("nc-register").checked = c.register !== false;
  $("nc-timeout").value = c.call_timeout || 75;
  $("nc-voice").value = c.tts_voice || "";
  $("nc-cluster").value = c.tts_cluster || "";
  $("nc-speak").value = c.speak_text || "";

  const auto = n.auto_on_report !== false;
  $("nm-auto").checked = auto;
  $("nc-auto").checked = auto;
  updateNavDots(n);
}
function notifyLogRow(l) {
  const t = new Date((l.ts || 0) * 1000).toLocaleString("zh-CN", { hour12: false });
  const who = l.to || l.number || l.host || "";
  const cls = l.skipped ? "warn" : (l.ok ? "ok" : "err");
  const tag = l.skipped ? "跳过" : (l.ok ? "成功" : "失败");
  const detail = l.detail ? esc(l.detail) : (l.subject ? esc(l.subject) : "");
  let sync = "";
  if (l.site_push && l.site_push.skipped) {
    sync = `<span class="nl-sync skip" title="${esc(l.site_push.skipped)}">☁ 未同步</span>`;
  } else if (l.site_push && l.site_push.ok) {
    sync = `<span class="nl-sync ok" title="已写入网站 /sa 后台">☁ 已存 /sa</span>`;
  } else if (l.site_push) {
    sync = `<span class="nl-sync err" title="${esc(l.site_push.detail || ("HTTP " + (l.site_push.status || "")))}">☁ 同步失败</span>`;
  }
  return `<div class="nl-row ${cls}"><span class="nl-time">${esc(t)}</span>` +
    `<span class="nl-tag">${tag}</span><span class="nl-who">${esc(who)}</span>` +
    `<span class="nl-detail">${detail}${sync}</span></div>`;
}
function renderNotifyLogs(logs) {
  const mail = (logs || []).filter((l) => l.channel === "mail").slice(0, 15);
  const call = (logs || []).filter((l) => l.channel === "call").slice(0, 15);
  $("nm-logs").innerHTML = mail.length
    ? mail.map(notifyLogRow).join("") : '<div class="empty">暂无发送记录</div>';
  $("nc-logs").innerHTML = call.length
    ? call.map(notifyLogRow).join("") : '<div class="empty">暂无外呼记录</div>';
}
async function loadNotifyConfig() {
  try {
    const r = await api("/api/notify/config");
    notifyData = r.notify || {};
    fillNotifyForms(notifyData);
    renderNotifyLogs(r.logs || []);
  } catch (e) {
    toast("通知配置加载失败：" + e.message, "err");
  }
}
async function saveNotify(channel) {
  const auto = $("nm-auto").checked || $("nc-auto").checked;
  const body = { notify: { auto_on_report: auto } };
  if (channel === "mail") body.notify.mail = notifyMailFromForm();
  if (channel === "call") body.notify.call = notifyCallFromForm();
  const r = await api("/api/notify/config", { method: "PUT", body: JSON.stringify(body) });
  notifyData = r.notify || {};
  fillNotifyForms(notifyData);
  return r;
}
async function testNotifyMail() {
  const err = $("nm-err");
  err.textContent = "";
  const to = $("nm-to").value.trim();
  if (!to) { err.textContent = "请先填写客户收件邮箱"; return; }
  const btn = $("btn-nm-test");
  btn.disabled = true; btn.textContent = "发送中…";
  try {
    await saveNotify("mail");
    const r = await api("/api/notify/test-mail", {
      method: "POST", body: JSON.stringify({ to }),
    });
    if (r.ok) toast("测试邮件已发送至 " + to, "ok");
    else { err.textContent = r.detail || r.error || "发送失败"; toast("测试邮件失败", "err"); }
    await loadNotifyConfig();
  } catch (e) { err.textContent = e.message; }
  finally { btn.disabled = false; btn.textContent = "发送测试邮件"; }
}
async function testNotifyCall() {
  const err = $("nc-err");
  err.textContent = "";
  if (!$("nc-host").value.trim() || !$("nc-number").value.trim()) {
    err.textContent = "请先填写 SIP 服务器地址与被叫号码";
    return;
  }
  const btn = $("btn-nc-test");
  btn.disabled = true; btn.textContent = "呼叫中（最长约 2 分钟）…";
  try {
    await saveNotify("call");
    const r = await api("/api/notify/test-call", { method: "POST", body: "{}" });
    if (r.ok) toast("测试呼叫已接通并播放语音", "ok", 6000);
    else { err.textContent = r.detail || r.error || "呼叫失败"; toast("测试呼叫失败", "err", 6000); }
    await loadNotifyConfig();
  } catch (e) { err.textContent = e.message; }
  finally { btn.disabled = false; btn.textContent = "测试呼叫（立即拨打）"; }
}
async function sendTaskNotify(tid, btn) {
  if (!tid) { toast("请先选择任务", "warn"); return; }
  const old = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "发送中…"; }
  try {
    const r = await api(`/api/tasks/${tid}/notify`, {
      method: "POST", body: JSON.stringify({ force: true }),
    });
    const res = r.results || {};
    const parts = [];
    if (res.mail) {
      parts.push(res.mail.ok ? "✉ 邮件已发送" : "✉ 邮件未发：" + (res.mail.detail || res.mail.skipped || "失败"));
    }
    if (res.call) {
      parts.push(res.call.ok ? "☎ 电话已接通" : "☎ 电话未拨：" + (res.call.detail || res.call.skipped || "失败"));
    }
    const anyOk = (res.mail && res.mail.ok) || (res.call && res.call.ok);
    toast(parts.join("；") || "通知已触发", anyOk ? "ok" : "warn", 7000);
    // 已停止任务的 SSE 回放终态后会关闭，手动发送结果需要本地补渲染，避免终端无反馈。
    if (!state.es) {
      const term = state.view === "scan" ? scanTerm : taskTerm;
      appendNotifyResult(term, "mail", res.mail);
      appendNotifyResult(term, "call", res.call);
      if (state.view === "scan") {
        if (res.mail) renderScanNotifyStatus({ type: res.mail.ok ? "notify.mail" : (res.mail.skipped ? "notify.skipped" : "notify.mail"),
          data: res.mail.ok ? { status: "sent", to: res.mail.to } : { status: "failed", detail: res.mail.detail } });
        if (res.call) renderScanNotifyStatus({ type: res.call.ok ? "notify.call" : (res.call.skipped ? "notify.skipped" : "notify.call"),
          data: res.call.ok ? { status: "sent", detail: res.call.detail } : { status: "failed", detail: res.call.detail } });
      }
    }
    loadNotifyConfig().catch(() => {});
  } catch (e) {
    toast("发送通知失败：" + e.message, "err", 7000);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = old; }
  }
}
function appendNotifyResult(term, channel, r) {
  if (!term || !r) return;
  // 终端按 seq 去重；本地合成事件必须给唯一 seq，否则同批第二条会被丢弃。
  const seq = "local-notify-" + Date.now() + "-" + Math.random().toString(36).slice(2, 7);
  if (r.ok) {
    term.render({
      seq,
      type: channel === "mail" ? "notify.mail" : "notify.call",
      data: channel === "mail" ? { status: "sent", to: r.to } : { status: "sent", detail: r.detail || "已接通" },
    });
  } else if (r.skipped) {
    term.render({ seq, type: "notify.skipped", data: { message: r.detail || "通知未配置" } });
  } else {
    term.render({
      seq,
      type: channel === "mail" ? "notify.mail" : "notify.call",
      data: { status: "failed", detail: r.detail || "发送失败" },
    });
  }
}
function bindNotify() {
  $("btn-nm-save").addEventListener("click", async () => {
    try { await saveNotify("mail"); toast("邮件设置已保存并立即生效", "ok"); }
    catch (e) { $("nm-err").textContent = e.message; }
  });
  $("btn-nc-save").addEventListener("click", async () => {
    try { await saveNotify("call"); toast("电话设置已保存并立即生效", "ok"); }
    catch (e) { $("nc-err").textContent = e.message; }
  });
  $("btn-nm-test").addEventListener("click", testNotifyMail);
  $("btn-nc-test").addEventListener("click", testNotifyCall);
  $("btn-nm-refresh").addEventListener("click", loadNotifyConfig);
  $("btn-nc-refresh").addEventListener("click", loadNotifyConfig);
  $("nm-auto").addEventListener("change", () => { $("nc-auto").checked = $("nm-auto").checked; });
  $("nc-auto").addEventListener("change", () => { $("nm-auto").checked = $("nc-auto").checked; });
}

/* ---------------- d30 系统更新 ---------------- */
let upTimer = null;
let upHealthTimer = null;
let upLastMsg = "";
let upActive = false;
let upAhead = false;

async function loadUpdateView() {
  checkUpdate(false).catch(() => {});
  loadBackups().catch(() => {});
  try {
    const s = await api("/api/update/status");
    if (s.running) { upActive = true; beginProgress(); }
    else refreshUpdateStatus().catch(() => {});
  } catch { /* 重启窗口期忽略 */ }
}

async function checkUpdate(manual = true) {
  const err = $("up-err");
  err.textContent = "";
  const btn = $("btn-up-check");
  if (btn) { btn.disabled = true; btn.textContent = "检查中…"; }
  try {
    const d = await api("/api/update/check");
    renderCheck(d);
  } catch (e) {
    err.textContent = "检查失败：" + e.message;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "检查更新"; }
  }
}

function renderCheck(d) {
  $("up-current").textContent = d.current || "—";
  $("up-latest").textContent = d.ok ? (d.latest || "—") : "不可用";
  $("up-released").textContent = d.ok && d.released_at ? d.released_at : "—";
  const notes = $("up-notes");
  const state = $("up-state");
  const run = $("btn-up-run");
  const reinstall = $("btn-up-reinstall");
  upAhead = false;
  if (!d.ok) {
    notes.textContent = "";
    if (state) { state.hidden = true; state.textContent = ""; }
    $("up-err").textContent = d.error || "无法连接更新源";
    run.disabled = true;
    run.textContent = "立即更新";
    reinstall.hidden = true;
    return;
  }
  const noteLines = [];
  if (d.notes) noteLines.push("线上版本更新说明：" + d.notes);
  if (d.ok && d.mode === "files" && d.file_count) {
    const kb = d.changed_bytes ? "（约 " + fmtSize(d.changed_bytes) + "）" : "";
    if (d.has_update) {
      noteLines.push("增量通道：共 " + d.file_count + " 个程序文件，本次仅需下载 "
        + (d.changed_count || 0) + " 个变更文件" + kb + "；校验通过后自动备份、替换并重启。");
    } else if (d.same_version) {
      noteLines.push("增量通道：本地 " + d.file_count + " 个文件与线上清单一致"
        + (d.changed_count ? "，但版本号相同（可强制重装）" : "") + "。");
    }
  }
  notes.style.whiteSpace = "pre-line";
  notes.textContent = noteLines.join("\n");
  if (d.has_update) {
    if (state) { state.hidden = true; state.textContent = ""; }
    run.disabled = false;
    run.textContent = "立即更新到 " + d.latest;
    reinstall.hidden = false;
    reinstall.textContent = "强制重装最新包";
  } else if (d.ahead) {
    // 本地比线上新：多为尚未发布的开发版。禁用更新与“强制重装”（后者会降级覆盖新代码），引导备份回滚。
    upAhead = true;
    run.disabled = true;
    run.textContent = "本地版本高于线上（未发布）";
    reinstall.hidden = true;
    if (state) {
      state.hidden = false;
      state.textContent = "本地 " + d.current + " 比线上 " + d.latest + " 新，属于尚未发布的版本，没有可拉取的更新包；等该版本发布后，其他客户端才会收到更新。若要把本机退回线上版本，请用下方“备份与回滚”。";
    }
  } else {
    if (state) { state.hidden = true; state.textContent = ""; }
    run.disabled = true;
    run.textContent = d.same_version ? "已是最新版本" : "暂无更新";
    reinstall.hidden = false;
    reinstall.textContent = "强制重装最新包";
  }
  // d336：进入更新页检查后，同步左侧导航与设置卡片的红点。
  setUpdateDot(!!d.has_update, d.latest);
}

/* d336 新版本红点：设置导航 + 设置首页“系统更新”卡片。
   d341：进入系统先用本地缓存立即亮红点，解锁后立即复查；定时 + 切回标签页 + 网络恢复刷新；
   更新源不可用（d.ok=false / 网络错误）时保留缓存红点，避免误隐藏。 */
const UPDATE_DOT_CACHE_KEY = "pt_update_dot_v1";
let updateDotTimer = null;
let updateDotInflight = false;
let updateDotLastOk = 0;

function readUpdateDotCache() {
  try {
    const raw = localStorage.getItem(UPDATE_DOT_CACHE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}
function saveUpdateDotCache(on, latest, current) {
  try {
    const old = readUpdateDotCache() || {};
    localStorage.setItem(UPDATE_DOT_CACHE_KEY, JSON.stringify({
      on: !!on,
      latest: latest || old.latest || "",
      current: current || old.current || "",
      ts: Date.now(),
    }));
  } catch { /* 隐私模式 / 存储满：忽略 */ }
}
// 页面启动早期用上次检查结果先点亮，避免等网络往返（客户“一进来就有红点”）。
function renderCachedUpdateDot() {
  const c = readUpdateDotCache();
  if (c && c.on && c.latest) setUpdateDot(true, c.latest, c.current);
}
function setUpdateDot(on, latest, current) {
  const side = $("nav-dot-update");
  const card = $("nav-dot-update-card");
  [side, card].forEach((el) => {
    if (!el) return;
    el.hidden = !on;
    if (on && latest) {
      el.title = "发现新版本 " + latest + "，点此前往更新";
    } else {
      el.removeAttribute("title");
    }
  });
  // 左侧「设置」文字/图标同步高亮，窄导航里也不容易漏掉小红点。
  const navBtn = document.querySelector('.nav-item[data-view="settings"]');
  if (navBtn) {
    navBtn.classList.toggle("has-update", !!on);
    navBtn.title = on && latest
      ? "设置：发现新版本 " + latest + "（进来选 [6] 系统更新，或直接输入 update now）"
      : "设置（通知 / 更新 / 反馈都在里面）";
  }
  // d355：设置页「系统更新」入口卡片也写明版本与做法，不只是一个小红点。
  const updCard = document.querySelector('.entry-card[data-goto="update"]');
  if (updCard) {
    updCard.classList.toggle("has-update", !!on);
    const cd = updCard.querySelector(".ec-d");
    if (cd) {
      cd.textContent = on && latest
        ? "有新版本 " + latest + "：点这里一键升级，期间服务自动重启约 10 秒"
        : "从站点发布目录拉取新版、备份回滚与更新记录";
    }
  }
  saveUpdateDotCache(on, latest, current);
}
async function refreshUpdateDot() {
  if (typeof Lock === "undefined" || !Lock || !Lock.authed) return;
  if (updateDotInflight) return;
  updateDotInflight = true;
  try {
    const d = await api("/api/update/check");
    if (!d || d.ok === false) return; // 更新源不可用：保留缓存红点，不误隐藏
    updateDotLastOk = Date.now();
    setUpdateDot(!!d.has_update, d.latest, d.current);
    if (d.has_update && d.latest) { notifyUpdateOnce(d.latest); ensureUpdateTip(d.latest); }
  } catch (e) { /* 静默：401 由 api 统一引导登录；网络错误保留缓存 */ }
  finally { updateDotInflight = false; }
}
// 同一标签会话内，每个新版本只弹一次提醒（刷新不重复；新开会话再提醒一次）。
function notifyUpdateOnce(latest) {
  try {
    const key = "pt_update_toast_" + latest;
    if (sessionStorage.getItem(key)) return;
    sessionStorage.setItem(key, "1");
  } catch { /* noop */ }
  toast("发现新版本 " + latest + "：点左侧「设置」→ [6] 系统更新（或输入 update now）立即升级", "warn", 9000);
}
// d355：欢迎区“有新版本”提示条；已存在则不重复插入（同一会话内检查多次也只有一个）。
function ensureUpdateTip(latest) {
  if (!latest) return;
  const w = $("tc-welcome");
  if (!w || $("tc-update-tip")) return;
  const txt = w.querySelector(".tc-welcome-text");
  if (!txt) return;
  const tip = el("div", "tc-warn tc-update-tip");
  tip.id = "tc-update-tip";
  tip.title = "打开系统更新";
  tip.style.cursor = "pointer";
  tip.textContent = "发现新版本 " + latest + " · 点这里升级 →";
  tip.addEventListener("click", () => { if (typeof TCM !== "undefined") TCM.cmdUpdate([]); });
  txt.insertBefore(tip, txt.firstChild);
}
function startUpdateDotPoll() {
  if (updateDotTimer) return;
  updateDotTimer = setInterval(refreshUpdateDot, 15 * 60 * 1000);
  setTimeout(refreshUpdateDot, 800); // 进入后尽快复查（不再等 15 秒）
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState !== "visible") return;
    if (Date.now() - updateDotLastOk > 5 * 60 * 1000) refreshUpdateDot();
  });
  window.addEventListener("online", () => refreshUpdateDot());
}
// 每次通过锁屏/登录门进入系统：先渲染缓存，再启动轮询并立即检查。
function kickUpdateDot() {
  try {
    renderCachedUpdateDot();
    startUpdateDotPoll();
    refreshUpdateDot();
  } catch { /* noop */ }
}

async function startUpdate(force) {
  const tip = force && upAhead
    ? "警告：线上版本比本地旧，强制重装会把当前版本降级覆盖为线上版本（未发布的改动会被替换）。确定继续？"
    : force
      ? "将重新下载并校验安装站点上的最新程序文件（即使版本号相同），确定继续？"
      : "确定立即更新？更新期间服务会自动重启约 10 秒，任务数据与配置不受影响。";
  if (!window.confirm(tip)) return;
  const run = $("btn-up-run");
  run.disabled = true;
  try {
    await api("/api/update/run", { method: "POST", body: JSON.stringify({ force: !!force }) });
    toast("更新已开始，请勿关闭页面", "ok", 5000);
    beginProgress();
  } catch (e) {
    $("up-err").textContent = e.message;
    run.disabled = false;
  }
}

function beginProgress() {
  upActive = true;
  $("up-progress").hidden = false;
  $("up-log").textContent = "";
  upLastMsg = "";
  if (upTimer) clearInterval(upTimer);
  upTimer = setInterval(() => { refreshUpdateStatus().catch(() => {}); }, 1200);
  refreshUpdateStatus().catch(() => {});
}

function renderProgress(s) {
  if (!s) return;
  const pct = Math.max(0, Math.min(100, Number(s.percent) || 0));
  $("up-bar-i").style.width = pct + "%";
  const stage = s.stage === "restart" ? "" : `（${pct}%）`;
  $("up-stage").textContent = (s.message || "") + stage;
  if (s.message && s.message !== upLastMsg) {
    upLastMsg = s.message;
    const log = $("up-log");
    const line = "[" + new Date().toLocaleTimeString("zh-CN", { hour12: false }) + "] " + s.message;
    log.textContent += (log.textContent ? "\n" : "") + line;
    log.scrollTop = log.scrollHeight;
  }
}

async function refreshUpdateStatus() {
  let s;
  try {
    s = await api("/api/update/status");
  } catch {
    // 重启窗口期接口不可达，等下一轮轮询。
    return;
  }
  const live = s.running ? s : (s.last || s);
  renderProgress(live);
  if (s.running) return;
  if (upTimer) { clearInterval(upTimer); upTimer = null; }
  // 只有本次页面操作发起的更新才做收尾提示；事后打开页面不重复弹“完成”。
  if (!upActive) return;
  upActive = false;
  const last = s.last || s;
  if (last && last.ok === true) {
    waitHealthyThenReload(last);
  } else if (last && last.ok === false) {
    toast("更新失败：" + (last.error || "未知错误"), "err", 8000);
    $("btn-up-run").disabled = false;
    loadBackups().catch(() => {});
  }
}

function waitHealthyThenReload(last) {
  if (upHealthTimer) clearInterval(upHealthTimer);
  let n = 0;
  upHealthTimer = setInterval(async () => {
    n += 1;
    try {
      await api("/api/health");
      clearInterval(upHealthTimer);
      upHealthTimer = null;
      $("up-progress").hidden = true;
      toast("更新完成，当前版本 " + (last.to || last.latest || ""), "ok", 6000);
      checkUpdate(false).catch(() => {});
      loadBackups().catch(() => {});
    } catch {
      if (n > 45) {
        clearInterval(upHealthTimer);
        upHealthTimer = null;
        toast("服务重启时间较长，请稍后手动刷新页面", "warn", 8000);
      }
    }
  }, 1500);
}

/* ---------------- d332 远端强制更新门禁（不可关闭全屏遮罩） ---------------- */
const ForceGate = (() => {
  let pollTimer = null;
  let runTimer = null;
  let healthTimer = null;
  let shown = false;
  let busy = false;
  let lastMsg = "";
  let info = {};

  const $f = (id) => document.getElementById(id);
  function setText(id, t) { const n = $f(id); if (n) n.textContent = (t == null || t === "") ? "—" : t; }

  function show(force) {
    if (force && typeof force === "object") info = Object.assign({}, info, force);
    const mask = $f("force-mask");
    if (!mask) return;
    const firstShow = !shown;
    setText("fg-message", info.message || "检测到重要更新，请立即升级到最新版本后再继续使用。");
    setText("fg-current", info.current || "—");
    setText("fg-target", info.target || info.latest || "—");
    const err = $f("fg-err"); if (err) err.textContent = "";
    const reinstall = $f("fg-reinstall"); if (reinstall) reinstall.hidden = true;
    mask.hidden = false;
    shown = true;
    document.body.classList.add("force-locked");
    const btn = $f("fg-run");
    if (btn && !busy) {
      btn.disabled = false;
      btn.textContent = "立即更新到 " + (info.target || "最新版");
    }
    // 仅首次弹出时探测一次后台是否已有更新在跑（426 可能被高频轮询触发，避免重复请求）。
    if (firstShow) {
      api("/api/update/status").then((s) => { if (s && s.running) attachRun(); }).catch(() => {});
    }
  }

  function hide() {
    const mask = $f("force-mask");
    if (mask) mask.hidden = true;
    document.body.classList.remove("force-locked");
    shown = false;
    stopRunTimer();
  }

  // 会话过期时让开遮罩，把屏幕交给登录门；重登后 poll 会重新判定。
  function dismissForAuth() {
    const mask = $f("force-mask");
    if (mask) mask.hidden = true;
    document.body.classList.remove("force-locked");
  }

  async function poll() {
    try {
      const d = await api("/api/update/policy");
      if (d && d.required) {
        info = d;
        show(d);
      } else if (shown && !busy) {
        // 版本达标（通常是更新重启后）自动解除，无需远端手动关开关。
        hide();
      }
    } catch {
      // 401 已由全局处理；网络/5xx 一律 fail-open，不弹遮罩、不锁客户。
    }
  }

  function start() {
    if (pollTimer) clearInterval(pollTimer);
    poll();
    pollTimer = setInterval(poll, 60000);
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") poll();
    });
  }

  function stopRunTimer() {
    if (runTimer) { clearInterval(runTimer); runTimer = null; }
  }

  function attachRun() {
    busy = true;
    lastMsg = "";
    const prog = $f("fg-progress"); if (prog) prog.hidden = false;
    const btn = $f("fg-run");
    if (btn) { btn.disabled = true; btn.textContent = "更新进行中，请勿关闭页面…"; }
    const reinstall = $f("fg-reinstall"); if (reinstall) reinstall.hidden = true;
    stopRunTimer();
    runTimer = setInterval(refreshRun, 1200);
    refreshRun();
  }

  async function startRun(force) {
    const btn = $f("fg-run");
    if (busy) return;
    const err = $f("fg-err"); if (err) err.textContent = "";
    try {
      await api("/api/update/run", { method: "POST", body: JSON.stringify({ force: !!force }) });
      attachRun();
    } catch (e) {
      // 极端缓存不一致：后端认为已是最新但门禁仍在，兜底强制重装最新文件。
      if (!force && /已是最新|无需更新/.test(e.message || "")) {
        return startRun(true);
      }
      if (err) err.textContent = "启动更新失败：" + e.message;
      if (btn) { btn.disabled = false; btn.textContent = "重试更新"; }
      const reinstall = $f("fg-reinstall"); if (reinstall) reinstall.hidden = false;
      busy = false;
    }
  }

  function renderRun(s) {
    if (!s) return;
    const live = s.running ? s : (s.last || s);
    const pct = Math.max(0, Math.min(100, Number(live.percent) || 0));
    const bar = $f("fg-bar-i"); if (bar) bar.style.width = pct + "%";
    setText("fg-stage", (live.message || "") + (live.stage === "restart" ? "" : "（" + pct + "%）"));
    if (live.message && live.message !== lastMsg) {
      lastMsg = live.message;
      const log = $f("fg-log");
      if (log) {
        const line = "[" + new Date().toLocaleTimeString("zh-CN", { hour12: false }) + "] " + live.message;
        log.textContent += (log.textContent ? "\n" : "") + line;
        log.scrollTop = log.scrollHeight;
      }
    }
  }

  async function refreshRun() {
    let s;
    try {
      s = await api("/api/update/status");
    } catch {
      return; // 重启窗口期接口不可达，等下一轮轮询。
    }
    renderRun(s);
    if (s.running) return;
    stopRunTimer();
    const last = s.last || s;
    if (last && last.ok === true) {
      setText("fg-stage", "更新完成，正在重启服务…");
      waitHealthyReload();
    } else {
      busy = false;
      const err = $f("fg-err");
      if (err) err.textContent = "更新失败：" + ((last && last.error) || "未知错误") + "。可重试，或强制重装最新文件；更新前已自动备份。";
      const btn = $f("fg-run");
      if (btn) { btn.disabled = false; btn.textContent = "重试更新"; }
      const reinstall = $f("fg-reinstall"); if (reinstall) reinstall.hidden = false;
    }
  }

  function waitHealthyReload() {
    if (healthTimer) clearInterval(healthTimer);
    let n = 0;
    healthTimer = setInterval(async () => {
      n += 1;
      try {
        await api("/api/health");
        clearInterval(healthTimer); healthTimer = null;
        location.reload(); // 加载 d332+ 新前端；新版本 policy 判定达标后遮罩不再出现。
      } catch {
        if (n > 45) {
          clearInterval(healthTimer); healthTimer = null;
          setText("fg-stage", "服务重启时间较长，请手动刷新页面（Ctrl+F5）。");
        }
      }
    }, 1500);
  }

  function init() {
    const btn = $f("fg-run");
    if (btn) btn.addEventListener("click", () => startRun(false));
    const reinstall = $f("fg-reinstall");
    if (reinstall) reinstall.addEventListener("click", () => startRun(true));
  }

  return { start, poll, show, hide, dismissForAuth, init };
})();

async function loadBackups() {
  const d = await api("/api/update/backups");
  const box = $("up-backups");
  const backups = d.backups || [];
  box.innerHTML = backups.length
    ? backups.map((b) => `
      <div class="up-bak-row">
        <div class="up-bak-meta">
          <b>${esc(b.name)}</b>
          <span>${fmtSize(b.size)} · ${fmtTime(b.mtime)}</span>
        </div>
        <button class="mini" type="button" data-rollback="${esc(b.name)}">回滚</button>
      </div>`).join("")
    : '<div class="empty">暂无备份</div>';

  const hist = d.history || [];
  const h = $("up-history");
  h.innerHTML = hist.length ? hist.map((x) => {
    const badge = x.ok ? '<span class="up-ok">成功</span>' : '<span class="up-bad">失败</span>';
    const txt = x.action === "rollback"
      ? "回滚到 " + esc(x.to || x.backup || "")
      : "更新 " + esc(x.from || "") + " → " + esc(x.to || "");
    const err = x.error ? `<div class="up-err-line">${esc(x.error)}</div>` : "";
    return `<div class="up-hist-row">${badge}<span>${txt}</span><em>${fmtTime(x.ts)}</em>${err}</div>`;
  }).join("") : '<div class="empty">暂无更新记录</div>';
}

function bindUpdate() {
  $("btn-up-check").addEventListener("click", () => checkUpdate(true));
  $("btn-up-run").addEventListener("click", () => startUpdate(false));
  $("btn-up-reinstall").addEventListener("click", () => startUpdate(true));
  $("btn-up-bak-refresh").addEventListener("click", () => loadBackups().catch(() => {}));
  $("up-backups").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-rollback]");
    if (!btn) return;
    const name = btn.dataset.rollback;
    if (!window.confirm("确定回滚到备份 " + name + " ？\n当前版本会先自动备份，回滚后服务自动重启。")) return;
    btn.disabled = true;
    try {
      await api("/api/update/rollback", {
        method: "POST", body: JSON.stringify({ backup: name }),
      });
      toast("回滚已开始，服务将自动重启", "ok", 5000);
      beginProgress();
    } catch (err) {
      toast("回滚失败：" + err.message, "err", 7000);
      btn.disabled = false;
    }
  });
}

/* ---------------- d31 意见反馈 ---------------- */
function bindFeedback() {
  const content = $("fb-content");
  const count = $("fb-count");
  const err = $("fb-err");
  const ok = $("fb-ok");
  const btn = $("btn-fb-submit");
  if (!content || !btn) return;

  content.addEventListener("input", () => {
    count.textContent = content.value.length + " / 2000";
  });

  btn.addEventListener("click", async () => {
    err.textContent = "";
    ok.hidden = true;
    const kind = $("fb-kind").value;
    const text = content.value.trim();
    const contact = $("fb-contact").value.trim();
    if (text.length < 10) { err.textContent = "反馈内容至少 10 个字，便于站长定位问题"; return; }
    if (text.length > 2000) { err.textContent = "反馈内容最多 2000 字"; return; }
    if (contact.length > 100) { err.textContent = "联系方式最多 100 字"; return; }

    btn.disabled = true;
    const oldText = btn.textContent;
    btn.textContent = "提交中…";
    try {
      const data = await api("/api/feedback", {
        method: "POST",
        body: JSON.stringify({ kind, content: text, contact }),
      });
      if (data && data.ok) {
        ok.hidden = false;
        ok.textContent = data.id
          ? "提交成功，反馈编号 " + data.id + "，站长会尽快处理。"
          : "提交成功，感谢你的反馈！";
        content.value = "";
        $("fb-contact").value = "";
        count.textContent = "0 / 2000";
        toast("反馈已提交", "ok", 3500);
      } else {
        err.textContent = (data && data.error) || "提交失败，请稍后再试";
      }
    } catch (e) {
      err.textContent = (e && e.message) || "提交失败，请稍后再试";
      if (e.status === 429 && e.data && e.data.retry_after) {
        err.textContent += "（请 " + e.data.retry_after + " 秒后再试）";
      }
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
  });
}

/* ---------------- 初始化 ---------------- */
function tickClock() { $("clock").textContent = fmtClock(); }

async function init() {
  renderHeroLogo();
  renderCachedUpdateDot(); // d341：先用上次缓存点亮更新红点，解锁后再后台复查
  renderWelcome();
  bindNav();
  initMobileLayout();
  bindW3Dock();
  bindSettings();
  bindNotify();
  bindUpdate();
  ForceGate.init();
  bindFeedback();
  bindWizard();
  bindScan();
  bindAiScan();
  bindTasks();
  bindTools();
  bindReports();
  initTerminal();
  // 首设/登录门通过后才拉业务数据（后端 /api/* 已强制会话鉴权）。
  const lockReady = Lock.init();
  applyPane();
  initModalGuard();
  tickClock();
  setInterval(tickClock, 1000);

  await lockReady;
  Lock.booted = true;
  ForceGate.start();
  startUpdateDotPoll();
  ensureTcCommands().catch(() => {});
  ensureAiCatalog().catch(() => {});
  await loadConfig();
  try { initUiMode(); } catch (e) { /* 模式应用失败不阻塞 */ }
  try { await Onboard.maybeStart(); } catch (e) { /* 向导异常不阻塞进入 */ }
  loadTasks();
  loadReports();
  loadTools();
  loadNotifyConfig().catch(() => {});

  // 会话过期重新登录后，立即刷新一轮数据。
  Lock.onAuthed = () => {
    refreshUpdateDot().catch(() => {});
    loadConfig(true).catch(() => {});
    loadTasks();
    loadReports();
    loadTools();
    loadNotifyConfig().catch(() => {});
    // 重新登录后立即复核强制更新策略（会话过期期间遮罩已让开）。
    try { ForceGate.poll(); } catch { /* noop */ }
  };

  setInterval(() => {
    if (document.visibilityState === "visible") {
      loadTasks();
    }
  }, 8000);
  setInterval(() => loadConfig(true), 60000);
}

/* ================= 终端工作台 ================= */
const QUICK_GROUPS = [
  {
    title: "系统 / 网络",
    items: [
      { label: "whoami", cmd: "whoami" },
      { label: "uname -a", cmd: "uname -a" },
      { label: "ip a", cmd: "ip a" },
      { label: "ss -tlnp", cmd: "ss -tlnp" },
      { label: "ls -la", cmd: "ls -la" },
      { label: "pwd", cmd: "pwd" },
    ],
  },
  {
    title: "本机侦察（127.0.0.1）",
    items: [
      { label: "nmap -sV", cmd: "nmap -sV -Pn 127.0.0.1" },
      { label: "whatweb", cmd: "whatweb --color=never http://127.0.0.1" },
      { label: "ping -c4", cmd: "ping -c 4 127.0.0.1" },
      { label: "curl -I :8090", cmd: "curl -sS -I http://127.0.0.1:8090" },
    ],
  },
  {
    title: "安装 Kali 工具（apt）",
    items: [
      { label: "apt update", cmd: `echo "[pt] 检查软件源并更新…"; ${ptMirrorSh()}; timeout 120 apt-get update -o Acquire::http::Timeout=25 -o Acquire::Retries=1 2>&1 | sed -u "s/^/[apt] /"; echo "[pt] 软件源更新结束 rc=$?"` },
      { label: "nmap + whatweb", cmd: ptInstallCmd("nmap whatweb") },
      { label: "Web 套件 ffuf/sqlmap/nuclei", cmd: ptInstallCmd("ffuf sqlmap nuclei") },
      { label: "信息收集 subfinder/httpx", cmd: ptInstallCmd("subfinder httpx-toolkit") },
    ],
  },
];

/* 欢迎区网站风格小命令（.chip），完整分组仍在左侧面板 */
const WELCOME_CHIPS = [
  { label: "menu 菜单", cmd: "menu" },
  { label: "help 帮助", cmd: "help" },
  { label: "clear 清屏", cmd: "clear" },
  { label: "scan 自动渗透测试", cmd: "scan" },
  { label: "ai 自定义挖洞", cmd: "ai" },
  { label: "msf Metasploit", cmd: "msf" },
  { label: "findings 漏洞台账", cmd: "findings" },
  { label: "brute 弱口令", cmd: "brute" },
  { label: "wifi 无线审计", cmd: "wifi" },
  { label: "nmap", cmd: "nmap -sV -Pn 127.0.0.1" },
  { label: "whatweb", cmd: "whatweb --color=never http://127.0.0.1:8090" },
  { label: "ip a", cmd: "ip a" },
  { label: "ss -tlnp", cmd: "ss -tlnp" },
];

/* 编号主菜单：kind = url 待输入目标 / cmd 直接执行 / apt 子菜单 / view 切页 / help / menu */
const MENU_ROOT = [
  { n: 1, name: "自动渗透测试", desc: "AI 自动打法 / 爆破专项 / 自定义向导 / 存活探测 / 端口扫描 / Web 指纹，选完只填目标即开跑", cmd: "ai", kind: "ai" },
  { n: 2, name: "内网横向渗透测试", desc: "授权内网：横向本体 / 流量嗅探抓包 / ARP 劫持中间人，均以维护列表入口主机为跳板", cmd: "intranet", kind: "submenu", view: "intranet" },
  { n: 3, name: "系统信息速览", desc: "whoami / uname / ip / ss / ls", cmd: "whoami / ip / ss", kind: "cmd", run: "whoami; uname -a; ip a; ss -tlnp; ls -la" },
  { n: 4, name: "任务中心", desc: "任务列表 / 事件回放 / 停止 / 报告 / 通知", cmd: "tasks", kind: "cmd", run: "tasks" },
  { n: 5, name: "报告中心", desc: "HTML 九章报告新标签打开，MD 下载", cmd: "reports", kind: "cmd", run: "reports" },
  { n: 6, name: "Kali 工具库", desc: "7 类 56 工具，分类查看 / 常用组合一键装 / apt 安装 / 运行", cmd: "tools", kind: "cmd", run: "tools" },
  { n: 7, name: "状态总览", desc: "AI / Kali / 白名单 / 任务 / 报告", cmd: "status", kind: "cmd", run: "status" },
  { n: 8, name: "设置", desc: "AI 密钥 / 白名单 / 邮件 / 电话 / 更新 / 反馈 / 密码", cmd: "settings", kind: "cmd", run: "settings" },
  { n: 9, name: "使用说明", desc: "无障碍模式用法 / 二次渗透（自动·手动）/ 导航命令", cmd: "help", kind: "cmd", run: "help" },
  { n: 10, name: "无线审计", desc: "无线网卡自检 / 补固件与工具 / 扫附近 AP / 只给无线名称交给 AI（终端 wifi 同效）", cmd: "wifi", kind: "cmd", run: "wifi" },
  { n: 0, name: "重新显示编号菜单", desc: "清屏并回到菜单", cmd: "menu", kind: "menu" },
];

/* d358 内网横向子菜单：横向本体 + 流量嗅探 + ARP 劫持（后两者都需要二层邻接，统一以维护列表的入口主机为跳板执行） */
const MENU_INTRANET = [
  { n: 1, name: "内网横向渗透测试", desc: "存活与端口发现 / 域与共享枚举 / 凭据复用 / 传递哈希票据 / SMB·WMI·WinRM·SSH 横向与提权", cmd: "intranet-run", kind: "agent", tag: "HOST", prompt: "内网目标 IP / 网段 CIDR / 主机名（如 192.168.1.0/24）", def: "127.0.0.1", agent: { preset: "intranet", tier: "standard" } },
  { n: 2, name: "流量嗅探 / 抓包取证", desc: "入口主机上 tcpdump / bettercap 抓包，按主机与协议落盘取证，提取明文凭据线索与会话（限时限额，结束即停）", cmd: "sniff", kind: "agent", tag: "HOST", prompt: "入口主机（维护列表已确认）或内网网段，如 172.29.0.0/24", def: "", agent: { preset: "sniff", tier: "standard" } },
  { n: 3, name: "ARP 劫持 / 中间人", desc: "授权内网 ARP 欺骗做二层中间人：双向转发不断网、限时抓包、结束必须还原 ARP 表（只针对授权目标与网关）", cmd: "arp-mitm", kind: "agent", tag: "HOST", prompt: "入口主机 + 授权目标/网段（含网关，如 172.29.0.3 网关 172.29.0.1）", def: "", agent: { preset: "arp-mitm", tier: "standard" } },
  { n: 0, name: "返回主菜单", desc: "回到编号菜单", cmd: "back", kind: "back" },
];

const MENU_BRUTE = [
  { n: 1, name: "Web 登录表单爆破", desc: "ffuf 对登录接口做用户名/密码字典爆破", cmd: "brute-01", kind: "agent", tag: "URL", prompt: "登录页 URL（如 http://target/login）", def: "http://127.0.0.1:8090", agent: { preset: "brute-01", tier: "standard" } },
  { n: 2, name: "API / Token 认证爆破", desc: "REST/JSON 接口的 token、api_key 与口令枚举", cmd: "brute-02", kind: "agent", tag: "URL", prompt: "API 登录/鉴权 URL", def: "http://127.0.0.1:8090/api/login", agent: { preset: "brute-02", tier: "standard" } },
  { n: 3, name: "GraphQL 登录批量爆破", desc: "GraphQL mutation 登录接口限速与字典", cmd: "brute-03", kind: "agent", tag: "URL", prompt: "GraphQL 端点 URL", def: "http://127.0.0.1:8090/graphql", agent: { preset: "brute-03", tier: "standard" } },
  { n: 4, name: "网络服务爆破", desc: "SSH / FTP / Telnet / SMB / RDP（hydra + NSE）", cmd: "brute-04", kind: "agent", tag: "HOST", prompt: "目标主机 IP / 域名", def: "127.0.0.1", agent: { preset: "brute-04", tier: "standard" } },
  { n: 5, name: "数据库服务弱口令", desc: "MySQL / PostgreSQL / MongoDB / Redis", cmd: "brute-05", kind: "agent", tag: "HOST", prompt: "数据库主机 IP / 域名", def: "127.0.0.1", agent: { preset: "brute-05", tier: "standard" } },
  { n: 6, name: "默认与厂商凭据检测", desc: "常见设备/中间件默认口令与未改密", cmd: "brute-06", kind: "agent", tag: "URL", prompt: "目标 URL / 主机", def: "http://127.0.0.1:8090", agent: { preset: "brute-06", tier: "standard" } },
  { n: 7, name: "用户名枚举", desc: "登录/注册/找回密码接口差异枚举有效用户", cmd: "brute-07", kind: "agent", tag: "URL", prompt: "登录页 URL", def: "http://127.0.0.1:8090/login", agent: { preset: "brute-07", tier: "standard" } },
  { n: 8, name: "密码喷洒", desc: "单个弱口令对多用户，规避账户锁定", cmd: "brute-08", kind: "agent", tag: "URL", prompt: "登录页 URL / 服务主机", def: "http://127.0.0.1:8090/login", agent: { preset: "brute-08", tier: "standard" } },
  { n: 9, name: "凭据填充", desc: "泄露凭据库撞库（受控速率，仅授权目标）", cmd: "brute-09", kind: "agent", tag: "URL", prompt: "登录页 URL", def: "http://127.0.0.1:8090/login", agent: { preset: "brute-09", tier: "standard" } },
  { n: 10, name: "多步认证绕过", desc: "OTP/二次验证/重置流程绕过与爆破", cmd: "brute-10", kind: "agent", tag: "URL", prompt: "登录/认证流程 URL", def: "http://127.0.0.1:8090/login", agent: { preset: "brute-10", tier: "standard" } },
  { n: 11, name: "可预测 / 系统生成口令", desc: "时间/用户名/默认算法生成的弱口令", cmd: "brute-11", kind: "agent", tag: "URL", prompt: "目标 URL / 主机", def: "http://127.0.0.1:8090", agent: { preset: "brute-11", tier: "standard" } },
  { n: 12, name: "口令策略与弱随机评审", desc: "以分析为主：策略、哈希、随机数与锁定机制", cmd: "brute-12", kind: "agent", tag: "URL", prompt: "目标 URL / 主机", def: "http://127.0.0.1:8090", agent: { preset: "brute-12", tier: "standard" } },
  { n: 0, name: "返回主菜单", desc: "回到编号菜单", cmd: "back", kind: "back" },
];

/* d355：apt 安装统一走「先校镜像 → 再分步可见下载」。
   d354 只做了分步可见输出，但软件源仍可能停在 tuna/http.kali.org（镜像 baked 在旧镜像里、
   或 .env 还是旧值，OTA 不改 .env），tuna 拉 22MB Packages 能 2 分钟不动，客户看着就是“又卡住”。
   所以命令里先自愈：源里出现 tuna/aliyun/http.kali.org 就备份后改成 USTC，再 update；
   update 也给 120 秒上限，超时就打印说明继续用已有索引装，不让整条命令挂死。
   用函数声明（不是 const）以便在下面 QUICK 常量里提前调用。 */
function ptMirrorSh() {
  return 'for f in /etc/apt/sources.list.d/kali.sources /etc/apt/sources.list; do ' +
    '[ -f "$f" ] || continue; ' +
    'if grep -qE "mirrors\\.tuna\\.tsinghua\\.edu\\.cn/kali|http\\.kali\\.org/kali|mirrors\\.aliyun\\.com/kali" "$f"; then ' +
    'cp -f "$f" "/etc/apt/$(basename "$f").bak-ptmirror" 2>/dev/null || true; ' +
    "sed -i -E 's#https?://(mirrors\\.tuna\\.tsinghua\\.edu\\.cn|http\\.kali\\.org|mirrors\\.aliyun\\.com)/kali#http://mirrors.ustc.edu.cn/kali#g' \"$f\"; " +
    'echo "[pt] 软件源已自动切到 USTC（原源备份 /etc/apt/$(basename "$f").bak-ptmirror）"; fi; done';
}
function ptInstallCmd(pkgs) {
  const p = String(pkgs || "").trim();
  const first = (p.split(/\s+/)[0] || "").replace(/[^\w.+-]/g, "");
  const parts = [
    `echo "[pt] 安装开始：${p}"`,
    `echo "[pt] 0/2 检查软件源（tuna 拉 22MB 索引常 2 分钟不动，这里自动换 USTC）"`,
    ptMirrorSh(),
    `echo "[pt] 1/2 更新软件源（apt-get update，正常 5–20 秒，下面按行刷新）"`,
    `timeout 120 apt-get update -o Acquire::http::Timeout=25 -o Acquire::Retries=1 2>&1 | sed -u "s/^/[apt] /" || echo "[pt] 软件源更新超时或失败，改用本地已有索引继续安装"`,
    `echo "[pt] 2/2 下载并安装 ${p}（下载/解包阶段可能数十秒无新行，属正常）"`,
    `DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends -o Acquire::http::Timeout=25 ${p}`,
    `rc=$?`,
    `echo "[pt] 安装结束：rc=$rc"`,
    `if [ "$rc" = "0" ]; then mkdir -p /data; for pkg in ${p}; do grep -qxF "$pkg" /data/kali-packages.list 2>/dev/null || echo "$pkg" >> /data/kali-packages.list; done; echo "[pt] 已登记到 /data/kali-packages.list（容器重建后自动重装）"; fi`,
  ];
  if (first) {
    parts.push(`echo "[pt] 校验：$(command -v ${first} || echo 未找到 ${first}（包名可能是别名，可在工具库刷新查看）)"`);
  }
  // 结尾用 test 兜底退出码（不能 exit，否则外层负责打印 __PTM__ 元信息的语句会被跳过）
  parts.push(`test "$rc" = "0"`);
  return parts.join("; ");
}

const MENU_APT = [
  { n: 1, name: "nmap + whatweb", desc: "端口服务 + Web 指纹（常用）", cmd: "apt install nmap whatweb", kind: "cmd", run: ptInstallCmd("nmap whatweb") },
  { n: 2, name: "Web 套件", desc: "ffuf / sqlmap / nuclei", cmd: "apt install ffuf sqlmap nuclei", kind: "cmd", run: ptInstallCmd("ffuf sqlmap nuclei") },
  { n: 3, name: "信息收集", desc: "subfinder / httpx（Kali 包名 httpx-toolkit）", cmd: "apt install subfinder httpx-toolkit", kind: "cmd", run: ptInstallCmd("subfinder httpx-toolkit") },
  { n: 0, name: "返回主菜单", desc: "回到编号菜单", cmd: "back", kind: "back" },
];

// d42：[1] 先列出常用打法，选完只问目标即执行；完整配置走向导。
// d315：原主菜单 [2]自定义向导 / [3]nmap / [4]whatweb / [12]爆破 全部并入本菜单。
const MENU_AI = [
  { n: 1, name: "默认高价值打法（标准档）", desc: "最多 200 轮；SQLi/XSS/SSRF/IDOR/RCE/弱口令/JWT 等 10 项技能", cmd: "标准档", kind: "agent", tag: "URL", prompt: "授权目标 URL / 域名 / IP", def: "http://127.0.0.1:8090", agent: { tier: "standard", skills: AI_DEFAULT_SKILLS } },
  { n: 2, name: "轻量侦察（quick 档）", desc: "最多 80 轮，优先侦察、指纹与漏洞验证", cmd: "轻量档", kind: "agent", tag: "URL", prompt: "授权目标 URL / 域名 / IP", def: "http://127.0.0.1:8090", agent: { tier: "quick", skills: AI_DEFAULT_SKILLS } },
  { n: 3, name: "深度挖掘（deep 档）", desc: "最多 500 轮，利用 / Shell / 凭据 / PoC / 报告更完整", cmd: "深度档", kind: "agent", tag: "URL", prompt: "授权目标 URL / 域名 / IP", def: "http://127.0.0.1:8090", agent: { tier: "deep", skills: AI_DEFAULT_SKILLS } },
  { n: 4, name: "全部技能（93 项）", desc: "加载技能库全部打法，耗时与 token 消耗更多", cmd: "93 项", kind: "agent", tag: "URL", prompt: "授权目标 URL / 域名 / IP", def: "http://127.0.0.1:8090", agent: { tier: "standard", allSkills: true } },
  { n: 5, name: "弱口令爆破专项", desc: "12 个场景：Web 表单 / API / GraphQL / SSH / 数据库 / 喷洒 / 凭据填充…", cmd: "brute", kind: "brute" },
  { n: 6, name: "自定义技能挖洞向导", desc: "预设 / 全技能 / 自定义技能 ID，或进完整 9 步问答向导（目标 / 档位 / 回调等）", cmd: "scan", kind: "cmd", run: "scan" },
  { n: 7, name: "存活 / 连通探测", desc: "ping 4 包 + curl 响应头，先确认主机在线与 HTTP 可达", cmd: "ping / curl", kind: "url", tag: "HOST", prompt: "目标主机 / URL", def: "127.0.0.1", build: (v) => "ping -c 4 " + hostOnly(v) + "; curl -sS -I --max-time 6 " + ensureScheme(v) },
  { n: 8, name: "端口 / 服务扫描", desc: "nmap -sV -Pn，识别端口与服务版本", cmd: "nmap -sV -Pn <目标>", kind: "url", tag: "HOST", prompt: "扫描目标（IP / 域名）", def: "127.0.0.1", build: (v) => "nmap -sV -Pn " + hostOnly(v) },
  { n: 9, name: "Web 指纹识别", desc: "whatweb 识别 CMS / 框架 / 中间件", cmd: "whatweb <URL>", kind: "url", tag: "URL", prompt: "目标 URL", def: "http://127.0.0.1:8090", build: (v) => "whatweb --color=never " + ensureScheme(v) },
  { n: 0, name: "返回主菜单", desc: "回到编号菜单", cmd: "back", kind: "back" },
];

const TERM_HELP = [
  "SOOJOY//PT 实时终端 —— 已接入 Kali 容器（root）",
  "────────────────────────────────────────────────",
  "直接输入任意 Linux / Kali 命令，回车执行，例如：",
  "    nmap -sV -Pn 127.0.0.1",
  "    whatweb --color=never http://127.0.0.1",
  "    apt-get install -y ffuf sqlmap nuclei",
  "",
  "快捷键：",
  "    Tab            自动补全 命令 / 工具 / apt 包 / 参数 / 路径",
  "    ↑ / ↓          翻历史命令",
  "    Ctrl + C       中断当前命令（输入行有选中文字时为复制）",
  "    Ctrl + L       清屏",
  "    主页按钮        输入行末尾小房子：取消输入并返回主菜单（等同 menu）",
  "    clock / lock   锁屏：全屏大字时钟，点击屏幕或按任意键后输登录密码解锁",
  "",
  "内置命令：menu 编号菜单（也可直接输序号）· help 帮助 · clear 清屏 · history 历史 · clock 锁屏",
  "    ai / 序号 1   AI 菜单：标准 / 轻量 / 深度 / 全技能 / 爆破 / 自定义向导 / 存活探测 / nmap / whatweb",
  "    scan          完整 9 步自定义向导 · ai <URL> 带目标直接按默认打法开跑 · brute 弱口令 12 专项",
  "    kb <关键词>   检索本地技能库（789 个/攻防 251，只读不执行）：kb all 全库 · kb cat 分类 · kb show 名称",
  "    wifi / WiFi   无线审计（大小写均可）：wifi 自检网卡与工具 · wifi prepare 补固件和工具 ·",
  "                  wifi scan 扫附近 AP · wifi <无线名称> 只给名称，AI 接管抓握手+踢线+GPU 掩码",
  "选定打法后输入目标时可 Tab 补全 URL（白名单 + 历史）。",
  "",
  "说明：目标加入白名单即视为授权全部操作，AI 可直接爆破/利用/反弹 shell 并把明文凭据、",
  "PoC 与 shell 命令写入客户报告，不再二次确认；删根目录/格式化/写块设备/关机等毁灭本机的命令仍硬拦截。",
].join("\n");

const TYPE_CN = { cmd: "命令", pkg: "软件包", flag: "参数", dir: "目录", file: "文件", url: "目标" };

const TC = {
  sid: "",
  cwd: "",
  running: false,
  auto: true,
  history: [],
  histIdx: -1,
  draft: "",
  commands: null,
  comp: { items: [], active: -1, open: false },
  menuItems: MENU_ROOT,
  menuView: "root",
  pending: null,
};

function shortCwd(c) {
  if (!c) return "~";
  if (c === "/root") return "~";
  if (c.startsWith("/root/")) return "~" + c.slice(5);
  return c;
}
function tcPromptText() { return `pentest@soojoy.net:${shortCwd(TC.cwd)}$`; }
function updateTcPrompt() {
  const p = $("tc-prompt");
  if (p) {
    if (state.scanRunning) {
      // AI 任务执行中：把常驻 shell 提示符换成明确的运行态，避免误以为已回到空闲 shell。
      p.textContent = "▶ AI 执行中…";
      p.classList.add("running");
    } else {
      p.classList.remove("running");
      p.textContent = (typeof TCM !== "undefined" && TCM.wz)
        ? ("[" + (TCM.wz.tag || "输入") + "]>")
        : TC.pending ? ("[" + (TC.pending.tag || "URL") + "]>") : tcPromptText();
    }
  }
  const c = $("tc-cwd");
  if (c) { c.textContent = TC.cwd || "~"; c.title = TC.cwd || ""; }
}
function tcScroll() { tcFollowBottom(); }
function tcAppend(node) { ($("tc-flow") || $("tc-screen")).appendChild(node); tcScroll(); return node; }
function tcSys(text, cls) { const d = el("div", cls || "tc-sys"); d.textContent = text; return tcAppend(d); }
function tcBlock(text) { const d = el("div", "tc-block"); d.textContent = text; return tcAppend(d); }

let curOut = null;
let curStream = null;
function tcResetOut() { curOut = null; curStream = null; }
// 兜底剥离 ANSI 转义（后端已过滤；AI 事件流等其他来源也可能带颜色码）。
function stripAnsi(s) {
  return String(s == null ? "" : s).replace(
    /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g, ""
  );
}
function tcOut(stream, chunk) {
  const flow = $("tc-flow") || $("tc-screen");
  if (!curOut || curStream !== stream) {
    curOut = el("pre", "tc-out" + (stream === "stderr" ? " stderr" : ""));
    curStream = stream;
    flow.appendChild(curOut);
  }
  curOut.appendChild(document.createTextNode(stripAnsi(chunk).replace(/\r+\n?/g, "\n")));
  tcScroll();
}
function tcEcho(cmd) {
  const row = el("div", "tc-cmd");
  row.appendChild(el("span", "tc-prompt", tcPromptText()));
  row.appendChild(el("span", "tc-cmd-text", cmd));
  tcAppend(row);
}
function tcMeta(text, isErr) { return tcAppend(el("div", "tc-meta" + (isErr ? " err" : ""), text)); }

// 终端内按钮复制（Clipboard API + execCommand 兜底），按钮文案短暂反馈。
function copyPlainText(text, btn, okText) {
  const old = btn ? btn.textContent : "";
  const done = () => {
    if (!btn) return;
    btn.textContent = okText || "已复制";
    setTimeout(() => { btn.textContent = old; }, 1500);
  };
  const fallback = () => {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); done(); } catch { /* noop */ }
    document.body.removeChild(ta);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done).catch(fallback);
  } else {
    fallback();
  }
}

function saveTcHist() {
  try { localStorage.setItem("pt_term_hist", JSON.stringify(TC.history.slice(-200))); } catch { /* noop */ }
}

/* ================= clock 锁屏（d23） =================
 * 复刻网页端 games.js 的 ASCII 大字时钟；终端输入 clock/lock 或点「🔒 锁屏」进入。
 * 首次使用引导设置登录密码（/api/auth/setup，PBKDF2 哈希存 /data/auth.json）；
 * 点击屏幕或按任意键唤出密码框，/api/auth/verify 校验。d343 起会话 Cookie 有效时刷新直接进入，
 * 仅首次登录 / 会话失效 / 重开浏览器需密码；sessionStorage 的 pt_locked 仅作界面状态标记。 */
const Lock = {
  configured: null, // null=未知，true/false
  authed: false,    // 后端会话是否有效
  locked: false,
  mandatory: false, // 启动/过期导致的强制门：不允许取消，必须通过
  expired: false,  // 本次解锁是否由会话过期触发（显示提示文案）
  entryHint: "",   // d341 每次进入强制解锁时的中性提示（过期文案优先）
  booted: false,   // 首次业务数据是否已加载（用于区分首登与过期重登）
  needRefresh: false, // 过期/退出后重新登录，需要立即刷新一轮数据
  mode: "idle", // idle=时钟等待唤醒 | unlock=输密码 | setup=首次设密码
  timer: null,
  idleTimer: null, // 密码面板闲置自动退回时钟
  fsEntered: false, // 已成功进入元素全屏（与原站 enteredFs 对应）
  fsRetry: null,    // 无用户手势导致全屏失败时，挂在下一次点击/按键上的重试
  lastFocus: null,
  ready: null,
  resolveReady: null,
  onAuthed: null,
  idleWatchBound: false,
  idleLast: 0,

  init() {
    this.bind();
    this.ready = new Promise((resolve) => { this.resolveReady = resolve; });
    this.startIdleWatch();
    this.boot();
    return this.ready;
  },

  // 启动状态机：未设置→强制首设；未登录（无有效会话）→强制登录；会话有效→直接放行（d343 刷新不弹门）。
  async boot() {
    let st = null;
    for (let i = 0; i < 40; i++) {
      try {
        st = await api("/api/auth/status");
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
    if (!st) {
      this.configured = true;
      this.authed = false;
      this.mandatory = true;
      this.show("unlock");
      const err = $("lock-err");
      if (err) err.textContent = "后端未就绪，正在自动重试…";
      setTimeout(() => this.boot(), 2000);
      return;
    }
    this.configured = !!st.configured;
    this.authed = !!st.authenticated;
    this.renderAuthCard();
    if (!this.configured) {
      this.mandatory = true;
      this.expired = false;
      this.entryHint = "";
      this.show("setup");
      // d334：首次安装由全屏向导接管（向导第 1 步即设置密码，成功后复用 Lock.close 放行）。
      try { Onboard.start({ needPassword: true, first: true }); } catch (e) { /* 向导异常时保留旧密码卡片兜底 */ }
    } else if (!this.authed) {
      this.mandatory = true;
      this.expired = false;
      this.entryHint = "";
      this.show("unlock");
    } else {
      // d343：会话 Cookie 有效时，刷新（F5/Ctrl+R）或同浏览器新开标签直接进入，
      // 不再每次强制输密码。仅首次设置密码、无有效会话（完全退出浏览器后会话 Cookie
      // 被清除、12h 空闲过期、主动退出或改密轮换）才走上面的 !authed 登录门；
      // 页面内闲置自动锁屏与手动 clock / 🔒 锁屏仍然保留。
      this.mandatory = false;
      this.expired = false;
      this.entryHint = "";
      this.authed = true;
      this.close(true);
    }
  },

  finishGate() {
    this.mandatory = false;
    if (this.resolveReady) {
      const resolve = this.resolveReady;
      this.resolveReady = null;
      resolve();
    }
    if (this.booted && this.needRefresh && this.onAuthed) {
      this.needRefresh = false;
      try { this.onAuthed(); } catch { /* noop */ }
    }
    // d341：每次通过密码门进入系统，立即用缓存点亮并复查更新红点。
    try { if (typeof kickUpdateDot === "function") kickUpdateDot(); } catch { /* noop */ }
  },

  // 任意 API 返回 401：统一回到登录门（去重，避免轮询反复弹）。
  handleExpired() {
    // 首设尚未完成或状态未知时，预登录请求的 401 不切换到“登录过期”态。
    if (this.configured === null) return;
    if (this.configured === false) {
      if (!this.locked || this.mode !== "setup") {
        this.mandatory = true;
        this.expired = false;
        this.show("setup");
      }
      return;
    }
    // 已停在登录门（含手动退出）时，轮询 401 不再覆盖当前提示文案。
    if (this.locked && this.mode === "unlock") return;
    this.authed = false;
    this.expired = true;
    this.mandatory = true;
    this.needRefresh = true;
    this.show("unlock");
    const err = $("lock-err");
    if (err) err.textContent = "登录已过期，请重新输入密码";
    try { sessionStorage.setItem("pt_locked", "1"); } catch { /* noop */ }
  },

  async logout() {
    try { await api("/api/auth/logout", { method: "POST" }); } catch { /* 本地仍要清门 */ }
    this.authed = false;
    this.expired = false;
    this.mandatory = true;
    this.needRefresh = true;
    try { sessionStorage.removeItem("pt_locked"); } catch { /* noop */ }
    this.show("unlock");
    const err = $("lock-err");
    if (err) err.textContent = "已退出登录，请重新输入密码";
  },

  // 闲置自动锁屏（分钟数存 localStorage，0=关闭）；只锁界面，扫描任务在服务端继续。
  startIdleWatch() {
    if (this.idleWatchBound) return;
    this.idleWatchBound = true;
    this.idleLast = Date.now();
    const bump = () => { this.idleLast = Date.now(); };
    ["pointerdown", "keydown", "touchstart", "mousemove", "wheel"].forEach((ev) =>
      document.addEventListener(ev, bump, { passive: true }));
    setInterval(() => {
      let min = 30;
      try { min = parseInt(localStorage.getItem("pt_idle_lock_min") || "30", 10); } catch { /* noop */ }
      if (!min || min <= 0 || this.locked || !this.authed) return;
      if (Date.now() - this.idleLast >= min * 60000) {
        this.idleLast = Date.now();
        this.mandatory = false;
        this.expired = false;
        this.show("idle");
      }
    }, 15000);
  },

  bind() {
    $("lock-overlay").addEventListener("click", (e) => {
      if (!this.locked) return;
      if (this.mode === "idle") {
        this.revealUnlock();
      } else if (this.mode === "unlock" && !$("lock-unlock").contains(e.target)) {
        this.toIdle();
      }
    });
    document.addEventListener("keydown", (e) => this.onKey(e), true);
    window.addEventListener("resize", () => this.renderClock());
    document.addEventListener("fullscreenchange", () => this.onFsChange());
    document.addEventListener("webkitfullscreenchange", () => this.onFsChange());

    $("lock-ok").addEventListener("click", () => this.submitUnlock());
    $("lock-pwd").addEventListener("keydown", (e) => { if (e.key === "Enter") this.submitUnlock(); });
    $("lock-setup-ok").addEventListener("click", () => this.submitSetup(false));
    $("lock-setup-cancel").addEventListener("click", () => this.toIdle());
    $("lock-pwd1").addEventListener("keydown", (e) => { if (e.key === "Enter") $("lock-pwd2").focus(); });
    $("lock-pwd2").addEventListener("keydown", (e) => { if (e.key === "Enter") this.submitSetup(false); });
    ["lock-pwd", "lock-pwd1", "lock-pwd2"].forEach((id) => {
      $(id).addEventListener("input", () => this.armIdle());
    });

    const tcLock = $("tc-lock");
    if (tcLock) tcLock.addEventListener("click", () => this.request());
    const tcLogout = $("tc-logout");
    if (tcLogout) tcLogout.addEventListener("click", () => this.logout());
    const b1 = $("btn-auth-lock");
    if (b1) b1.addEventListener("click", () => this.request());
    const b2 = $("btn-auth-lock2");
    if (b2) b2.addEventListener("click", () => this.request());
    const bs = $("btn-auth-setup-save");
    if (bs) bs.addEventListener("click", () => this.submitSetup(true));
    const bc = $("btn-auth-change");
    if (bc) bc.addEventListener("click", () => this.submitChange());
    const bl = $("btn-auth-logout");
    if (bl) bl.addEventListener("click", () => this.logout());
    const idleSel = $("set-idle-lock");
    if (idleSel) {
      try { idleSel.value = localStorage.getItem("pt_idle_lock_min") || "30"; } catch { /* noop */ }
      idleSel.addEventListener("change", () => {
        try { localStorage.setItem("pt_idle_lock_min", idleSel.value); } catch { /* noop */ }
        toast(idleSel.value === "0" ? "已关闭闲置自动锁屏" : `闲置 ${idleSel.value} 分钟自动锁屏`, "ok");
      });
    }
  },

  async request() {
    if (this.locked) return;
    if (this.configured === null) {
      try {
        const r = await api("/api/auth/status");
        this.configured = !!r.configured;
      } catch { /* 后端不可用时仍允许进入时钟，解锁会报网络错误 */ }
    }
    this.mandatory = false;
    this.expired = false;
    this.show(this.configured === false ? "setup" : "idle");
  },

  show(mode) {
    this.locked = true;
    this.mode = mode;
    this.lastFocus = document.activeElement;
    const ov = $("lock-overlay");
    ov.hidden = false;
    document.body.classList.add("lock-active");
    try { sessionStorage.setItem("pt_locked", "1"); } catch { /* noop */ }
    const cancel = $("lock-setup-cancel");
    if (cancel) cancel.hidden = !!this.mandatory;
    const title = $("lock-unlock-t");
    if (title) {
      // 正常登录页不显示大标题（按需求删除“登录 soojoy-pt”）；过期 / 强制登录时给一行提示。
      title.textContent = this.expired
        ? "登录已过期，请重新输入密码"
        : (this.entryHint || "");
    }
    this.setPanels(mode);
    this.renderClock();
    if (!this.timer) this.timer = setInterval(() => this.renderClock(), 1000);
    if (mode === "unlock") setTimeout(() => $("lock-pwd").focus(), 40);
    if (mode === "setup") setTimeout(() => {
      // 安装向导接管首设时，焦点交给向导，不要抢到被盖住的 Lock 密码框。
      const ob = $("onboard-mask");
      if (ob && !ob.hidden) return;
      $("lock-pwd1").focus();
    }, 40);
    // 手动时钟锁屏复刻原站自动全屏；强制登录/首设门不抢占浏览器全屏。
    if (!this.mandatory) this.requestFs();
  },

  fsElement() {
    return document.fullscreenElement || document.webkitFullscreenElement || null;
  },

  requestFs() {
    if (this.mandatory) return; // 强制登录/首设门不抢占全屏
    const ov = $("lock-overlay");
    if (!ov || !this.locked) return;
    if (this.fsElement() === ov) { this.fsEntered = true; return; }
    const fn = ov.requestFullscreen || ov.webkitRequestFullscreen;
    if (!fn) return; // 不支持元素全屏的环境（如部分手机浏览器）保持页面内覆盖
    try {
      const p = fn.call(ov, { navigationUI: "hide" });
      if (p && typeof p.then === "function") {
        p.then(() => { this.fsEntered = true; this.disarmFsGesture(); })
          .catch(() => this.armFsGesture());
      } else {
        this.fsEntered = true;
      }
    } catch {
      this.armFsGesture();
    }
  },

  // requestFullscreen 必须由用户手势触发；异步状态请求可能耗尽激活态，
  // 失败后挂到下一次点击/按键，用户任意操作时自动补进全屏。
  armFsGesture() {
    if (this.fsRetry) return;
    const retry = () => {
      if (!this.locked || this.fsElement()) { this.disarmFsGesture(); return; }
      this.requestFs();
    };
    this.fsRetry = retry;
    document.addEventListener("pointerdown", retry, true);
    document.addEventListener("keydown", retry, true);
  },

  disarmFsGesture() {
    if (!this.fsRetry) return;
    document.removeEventListener("pointerdown", this.fsRetry, true);
    document.removeEventListener("keydown", this.fsRetry, true);
    this.fsRetry = null;
  },

  onFsChange() {
    const ov = $("lock-overlay");
    const el = this.fsElement();
    if (el === ov) {
      this.fsEntered = true;
      this.renderClock();
      return;
    }
    // 已进入过全屏、现在退出（浏览器 ESC 退出全屏等）：
    // 与原站不同，pt 是密码锁屏，退出全屏不能解除锁定，回到时钟待机。
    if (this.locked && this.fsEntered) {
      this.fsEntered = false;
      this.disarmFsGesture();
      if (this.configured === false) {
        this.mode = "setup";
        this.setPanels("setup");
        setTimeout(() => $("lock-pwd1").focus(), 30);
      } else {
        this.toIdle();
      }
    }
  },

  setPanels(mode) {
    $("lock-unlock").hidden = mode !== "unlock";
    $("lock-setup").hidden = mode !== "setup";
    $("lock-overlay").classList.toggle("is-idle", mode === "idle");
    if (mode === "unlock") {
      $("lock-err").textContent = "";
      this.armIdle();
    } else if (mode === "setup") {
      $("lock-setup-err").textContent = "";
      this.armIdle();
    } else {
      this.disarmIdle();
    }
    this.renderClock();
  },

  // 密码面板打开后，连续 15 秒没有输入则自动退回时钟界面；
  // 强制首设/登录门必须停留，不自动收起。
  armIdle() {
    this.disarmIdle();
    if (this.mandatory) return;
    this.idleTimer = setTimeout(() => this.toIdle(), 15000);
  },

  disarmIdle() {
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
  },

  toIdle() {
    if (this.mandatory) return; // 强制门不允许退回时钟待机
    this.mode = "idle";
    $("lock-pwd").value = "";
    $("lock-err").textContent = "";
    $("lock-pwd1").value = "";
    $("lock-pwd2").value = "";
    $("lock-setup-err").textContent = "";
    this.setPanels("idle");
  },

  revealUnlock() {
    if (this.mode !== "idle") return;
    this.mode = "unlock";
    this.setPanels("unlock");
    setTimeout(() => $("lock-pwd").focus(), 30);
  },

  onKey(e) {
    if (!this.locked) return;
    // d344：首次安装向导 #onboard-mask 是盖在锁屏之上的独立强制流程（授权/密码/AI/邮件/白名单/模式）。
    // 向导打开期间键盘完全交给它；否则下面的“焦点囚禁”会在 document 捕获阶段吞掉向导输入、
    // 把焦点强抢到被盖住的 #lock-pwd1，表现为向导密码框点了也输不进字、Enter 也不跳转。
    const obMask = $("onboard-mask");
    if (obMask && !obMask.hidden) return;
    // 放行浏览器组合键与功能键（Ctrl+R 刷新后锁态仍在，F12 等不拦截）
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (["F5", "F11", "F12"].includes(e.key)) return;

    if (this.mode === "idle") {
      e.preventDefault();
      e.stopPropagation();
      // 仅 ESC 唤出密码框；其他按键不响应（点击屏幕同样可以）
      if (e.key === "Escape") this.revealUnlock();
      return;
    }

    // 面板打开时 ESC 返回时钟；强制门（首设/登录过期）不允许收起表单。
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      if (this.mandatory) {
        const pwd = this.mode === "setup" ? $("lock-pwd1") : $("lock-pwd");
        if (pwd) pwd.focus();
        return;
      }
      this.toIdle();
      return;
    }

    const panel = this.mode === "unlock" ? $("lock-unlock") : $("lock-setup");
    if (panel && !panel.contains(e.target)) {
      e.preventDefault();
      e.stopPropagation();
      const pwd = this.mode === "unlock"
        ? $("lock-pwd")
        : (document.activeElement === $("lock-pwd2") ? $("lock-pwd2") : $("lock-pwd1"));
      pwd.focus();
      if (e.key.length === 1) pwd.value += e.key;
      else if (e.key === "Backspace") pwd.value = pwd.value.slice(0, -1);
      else if (e.key === "Enter") {
        if (this.mode === "unlock") this.submitUnlock();
        else this.submitSetup(false);
      }
    }
  },

  shake(node) {
    if (!node) return;
    node.classList.remove("shake");
    void node.offsetWidth;
    node.classList.add("shake");
  },

  async submitUnlock() {
    const pwd = $("lock-pwd");
    const err = $("lock-err");
    const btn = $("lock-ok");
    const value = pwd.value;
    const oldBtnText = btn.textContent;
    if (!value) {
      err.textContent = "请输入密码";
      this.shake($("lock-unlock"));
      return;
    }
    btn.disabled = true;
    btn.textContent = "验证中…";
    try {
      const r = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ password: value }),
      });
      if (r.ok) {
        this.authed = true;
        this.expired = false;
        this.close(false);
      } else {
        err.textContent = (r && r.error) || "密码不正确，请重试";
        this.shake($("lock-unlock"));
        pwd.value = "";
        pwd.focus();
        this.armIdle();
      }
    } catch (e) {
      err.textContent = (e && e.message) ? e.message : "验证失败，请重试";
      this.shake($("lock-unlock"));
      pwd.value = "";
      pwd.focus();
      this.armIdle();
    } finally {
      btn.disabled = false;
      btn.textContent = oldBtnText || "登录 / 解锁";
    }
  },

  async submitSetup(fromSettings) {
    const p1 = $(fromSettings ? "auth-setup-new1" : "lock-pwd1");
    const p2 = $(fromSettings ? "auth-setup-new2" : "lock-pwd2");
    const err = $(fromSettings ? "auth-setup-err" : "lock-setup-err");
    const btn = $(fromSettings ? "btn-auth-setup-save" : "lock-setup-ok");
    const box = fromSettings ? p1.closest(".auth-form") : $("lock-setup");
    const a = p1.value;
    const b = p2.value;
    err.textContent = "";
    if (a.length < 6) {
      err.textContent = "密码至少 6 位";
      this.shake(box);
      return;
    }
    if (a !== b) {
      err.textContent = "两次输入的密码不一致";
      this.shake(box);
      return;
    }
    const oldText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "保存中…";
    try {
      await api("/api/auth/setup", {
        method: "POST",
        body: JSON.stringify({ password: a }),
      });
      this.configured = true;
      this.authed = true;
      this.expired = false;
      this.renderAuthCard();
      p1.value = "";
      p2.value = "";
      toast("登录密码已设置", "ok");
      if (!fromSettings) this.close(true); // 首次设置完成，直接进入控制台
    } catch (e) {
      err.textContent = e.message || "设置失败";
      this.shake(box);
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
  },

  async submitChange() {
    const oldP = $("auth-old");
    const n1 = $("auth-new");
    const n2 = $("auth-new2");
    const err = $("auth-change-err");
    const btn = $("btn-auth-change");
    err.textContent = "";
    if (!oldP.value) { err.textContent = "请输入原密码"; return; }
    if (n1.value.length < 6) { err.textContent = "新密码至少 6 位"; return; }
    if (n1.value !== n2.value) { err.textContent = "两次输入的新密码不一致"; return; }
    const oldText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "保存中…";
    try {
      await api("/api/auth/change", {
        method: "POST",
        body: JSON.stringify({ old_password: oldP.value, new_password: n1.value }),
      });
      oldP.value = "";
      n1.value = "";
      n2.value = "";
      toast("登录密码已修改");
      this.renderAuthCard();
    } catch (e) {
      err.textContent = e.message || "修改失败";
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
  },

  renderAuthCard() {
    const status = $("auth-status");
    const sf = $("auth-setup-form");
    const cf = $("auth-change-form");
    if (!status || !sf || !cf) return;
    if (this.configured === null) {
      status.textContent = "密码状态检测失败（后端可能未就绪），可稍后刷新重试。";
      sf.hidden = true;
      cf.hidden = true;
      return;
    }
    if (this.configured) {
      status.innerHTML = '✅ 已设置登录密码：刷新页面保持登录，完全退出浏览器后重新打开需登录；闲置自动锁屏、<code>clock</code> 锁屏 / 🔒 手动锁屏与登录共用此密码。PBKDF2 哈希存于 <code>/data/auth.json</code>（权限 600），登录态为 HttpOnly 会话 Cookie，后端 <code>/api/*</code> 已强制鉴权。';
      sf.hidden = true;
      cf.hidden = false;
    } else {
      status.innerHTML = '⚠️ 尚未设置密码：首次打开控制台会强制设置（6–128 位），设置并登录后才能进入。';
      sf.hidden = false;
      cf.hidden = true;
    }
  },

  close(quiet) {
    this.locked = false;
    this.mode = "idle";
    this.entryHint = "";
    this.disarmIdle();
    this.disarmFsGesture();
    this.fsEntered = false;
    if (this.fsElement()) {
      try {
        const ex = document.exitFullscreen || document.webkitExitFullscreen;
        if (ex) ex.call(document);
      } catch { /* noop */ }
    }
    $("lock-overlay").hidden = true;
    document.body.classList.remove("lock-active");
    try { sessionStorage.removeItem("pt_locked"); } catch { /* noop */ }
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    $("lock-pwd").value = "";
    $("lock-err").textContent = "";
    const lf = this.lastFocus;
    const ov = $("lock-overlay");
    if (lf && lf !== document.body && lf !== document.documentElement
        && typeof lf.focus === "function" && !ov.contains(lf)) {
      try { lf.focus(); } catch { /* noop */ }
    } else {
      const ti = $("tc-input");
      if (ti) ti.focus();
    }
    this.finishGate();
    if (!quiet) {
      try { tcSys("🔓 密码正确，已解锁。"); } catch { /* noop */ }
    }
  },

  renderClock() {
    const pre = $("lock-clock");
    if (!pre || !window.CLOCK_FONT || !window.clockGlyphs) return;
    const d = new Date();
    const two = (n) => (n < 10 ? "0" : "") + n;
    const hh = two(d.getHours());
    const mm = two(d.getMinutes());
    const ss = two(d.getSeconds());
    const big = window.innerWidth >= 560;
    const f = big
      ? { num: window.CLOCK_FONT.big, colon: window.CLOCK_FONT.bigColon }
      : { num: window.CLOCK_FONT.small, colon: window.CLOCK_FONT.smallColon };
    pre.textContent = window.clockGlyphs(hh + ":" + mm + ":" + ss, f);
    const cols = 6 * (f.num[0].length / 10) + 2 * f.colon[0].length;
    const rows = f.num.length;
    // 与原站 games.js clock 完全一致的字号公式；面板打开时为其预留高度，避免溢出。
    const pad = big ? 8 : 12;
    const panel = this.mode === "unlock" ? $("lock-unlock")
      : this.mode === "setup" ? $("lock-setup") : null;
    const panelH = panel && !panel.hidden ? panel.offsetHeight + 10 : 0;
    const availW = window.innerWidth - pad;
    const availH = window.innerHeight - pad - panelH;
    const fs = big
      ? Math.min(availW / (cols * 0.6), availH / (rows * 1.02))
      : Math.min(18, availW / (cols * 0.6), availH / (rows * 1.02));
    pre.style.fontSize = Math.max(5, Math.floor(fs * 10) / 10) + "px";
    pre.style.lineHeight = "1";
  },
};

/* ================= d34 全模块终端命令化（TCM） =================
 * 导航按钮 = 在主终端执行命令；状态/渗透/任务/工具/报告/设置全部在终端内完成，
 * 复杂配置走交互式向导（select/confirm/text/password/multiline），报告新标签打开。
 * 视觉与交互对齐 https://www.soojoy.net/ 主页：输出行 + 输入行 + 底部胶囊。 */
const APP_VERSION = "20261230d348";
const DEFAULT_CHIPS = [
  { t: "状态", cmd: "status" },
  { t: "渗透", fn: () => printTcMenu("ai") },
  { t: "Metasploit", cmd: "msf" },
  { t: "任务", cmd: "tasks" },
  { t: "报告", cmd: "reports" },
  { t: "工具", cmd: "tools" },
  { t: "设置", cmd: "settings" },
  { t: "帮助", cmd: "help" },
  { t: "清屏", cmd: "clear" },
];
/* d36 工具示例库：bin -> [[命令, 中文说明], ...]，<目标>/<文件> 为需替换的占位符 */
const TOOL_EXAMPLES = {
  /* 信息收集 */
  nmap: [
    [`nmap -sV -Pn <目标>`, `端口与服务版本扫描，-Pn 跳过主机存活探测`],
    [`nmap -sC -sV -oN nmap.txt <目标>`, `默认 NSE 脚本加版本探测，结果存 nmap.txt`],
    [`nmap -p- --min-rate 5000 -Pn <目标>`, `全 65535 端口快速扫描（速率 5000）`],
  ],
  naabu: [
    [`naabu -host <目标> -p - -silent`, `全端口快速发现，-silent 只输出结果`],
    [`naabu -host <目标> -p 22,80,443,3306 -silent`, `只探指定端口`],
  ],
  masscan: [
    [`masscan <目标网段> -p1-65535 --rate=10000`, `大范围超高速端口扫描，需 root，如 192.168.1.0/24`],
    [`masscan <目标> -p22,80,443 --rate=2000`, `指定端口、限速 2000 包/秒`],
  ],
  rustscan: [
    [`rustscan -a <目标> -- -sV -sC`, `快速扫端口后自动接 nmap 做版本和脚本识别`],
    [`rustscan -a <目标> -p 80,443,22`, `只扫指定端口`],
  ],
  subfinder: [
    [`subfinder -d <域名> -all -silent`, `被动枚举子域名，-all 用全部数据源`],
    [`subfinder -dL domains.txt -o subs.txt`, `批量域名枚举并保存到 subs.txt`],
  ],
  amass: [
    [`amass enum -d <域名>`, `主动+被动收集子域与资产`],
    [`amass intel -org <公司名>`, `按组织名反查关联域名和网段`],
  ],
  whatweb: [
    [`whatweb --color=never -a 1 https://<目标>`, `快速识别 CMS、框架、中间件与版本（默认级别，通常几秒）`],
    [`whatweb --color=never -a 3 https://<目标>`, `激进模式，插件全跑约 1–2 分钟，期间无进度输出属正常，结束才打印结果；可点中断`],
    [`whatweb --color=never -i urls.txt`, `批量识别 urls.txt 里的站点`],
  ],
  dig: [
    [`dig <域名> A`, `查询 A 记录（IPv4）`],
    [`dig @8.8.8.8 <域名> MX`, `指定 DNS 查 MX 邮件记录`],
    [`dig <域名> ANY`, `查询全部常见记录类型`],
  ],
  whois: [
    [`whois <域名>`, `查注册商、注册时间、NS 服务器等信息`],
  ],
  theharvester: [
    [`theHarvester -d <域名> -b all -f out.html`, `汇总邮箱、子域、主机，结果存 HTML`],
  ],
  traceroute: [
    [`traceroute <目标>`, `追踪到目标的路由跳数与延迟`],
    [`mtr -rwzbc 100 <目标>`, `连续探测并统计每跳丢包（mtr 未装可先 apt install mtr）`],
  ],
  /* Web 扫描与利用 */
  ffuf: [
    [`ffuf -u https://<目标>/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,403`, `目录爆破，FUZZ 为字典占位，只看 200/301/403`],
    [`ffuf -u https://<目标>/FUZZ -w words.txt -H "Host: FUZZ.<域名>"`, `虚拟主机爆破，Host 头随字典变化`],
  ],
  gobuster: [
    [`gobuster dir -u https://<目标> -w /usr/share/wordlists/dirb/common.txt -x php,html,txt`, `目录/文件爆破，追加 php/html/txt 后缀`],
    [`gobuster dns -d <域名> -w subdomains.txt`, `DNS 子域爆破`],
  ],
  dirb: [
    [`dirb https://<目标>/ /usr/share/wordlists/dirb/common.txt`, `经典目录扫描，可加 -X php,html`],
  ],
  nikto: [
    [`nikto -h https://<目标>`, `扫描 Web 服务器危险配置与已知漏洞`],
    [`nikto -h <目标> -p 8080`, `指定端口扫描`],
  ],
  wfuzz: [
    [`wfuzz -c -w words.txt --sc 404 https://<目标>/FUZZ`, `目录模糊测试，--sc 404 过滤不存在页面`],
    [`wfuzz -u "https://<目标>/?id=FUZZ" -w numbers.txt`, `对 id 参数做数字模糊`],
  ],
  sqlmap: [
    [`sqlmap -u "https://<目标>/page.php?id=1" --batch --dbs`, `自动检测注入并列出所有数据库`],
    [`sqlmap -u "<URL>" --batch -D <库名> -T <表名> --dump`, `导出指定库表数据（授权测试）`],
    [`sqlmap -r request.txt --batch --dbs`, `用 Burp 保存的请求包测试注入`],
  ],
  nuclei: [
    [`nuclei -u https://<目标>`, `用全部模板扫描已知漏洞与暴露面`],
    [`nuclei -l urls.txt -t cves/ -o hits.txt`, `批量 URL 只跑 CVE 模板，结果存文件`],
  ],
  httpx: [
    [`httpx -u https://<目标> -title -tech-detect -status-code`, `探测存活、标题、技术栈、状态码`],
    [`httpx -l urls.txt -o alive.txt -sc -title`, `批量探测并把存活站点写入文件`],
  ],
  katana: [
    [`katana -u https://<目标> -d 3 -jc -o crawl.txt`, `爬虫深度 3 层并解析 JS 中的链接`],
  ],
  dalfox: [
    [`dalfox url "https://<目标>/?q=test" --silence`, `对参数做 XSS 扫描`],
    [`dalfox file urls.txt -o xss.txt`, `批量 URL 扫描，结果存 xss.txt`],
  ],
  arjun: [
    [`arjun -u https://<目标>/page.php -m GET,POST`, `发现 GET/POST 隐藏参数`],
  ],
  feroxbuster: [
    [`feroxbuster -u https://<目标> -w /usr/share/wordlists/dirb/common.txt -x php,html -t 50`, `递归目录爆破，50 线程，带后缀`],
  ],
  dirsearch: [
    [`dirsearch -u https://<目标> -e php,html,txt -t 30`, `路径与文件爆破，指定扩展名和线程`],
  ],
  wafw00f: [
    [`wafw00f https://<目标>`, `识别站点前面的 WAF/防护设备`],
  ],
  wpscan: [
    [`wpscan --url https://<目标> --enumerate u,ap,t`, `枚举 WordPress 用户、插件、主题`],
    [`wpscan --url <URL> -U users.txt -P /usr/share/wordlists/rockyou.txt`, `对后台做字典爆破（需授权）`],
  ],
  /* 口令与哈希 */
  hydra: [
    [`hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://<目标>`, `SSH 单用户字典爆破`],
    [`hydra -L users.txt -P pass.txt ftp://<目标>`, `FTP 用户名字典加密码字典`],
    [`hydra -l admin -P pass.txt <目标> http-post-form "/login:user=^USER^&pass=^PASS^:F=密码错误"`, `HTTP 表单爆破，F= 为登录失败特征`],
  ],
  medusa: [
    [`medusa -h <目标> -u admin -P /usr/share/wordlists/rockyou.txt -M ssh`, `并行 SSH 爆破`],
  ],
  john: [
    [`john --wordlist=/usr/share/wordlists/rockyou.txt hash.txt`, `用字典破解 hash.txt 中的哈希`],
    [`john --format=raw-md5 hash.txt`, `指定 MD5 格式破解`],
    [`john --show hash.txt`, `查看已经破解出的明文`],
  ],
  hashcat: [
    [`hashcat -m 0 hash.txt /usr/share/wordlists/rockyou.txt`, `MD5 字典破解（-m 100 SHA1，1000 NTLM，1800 sha512crypt）`],
    [`hashcat -m 0 -a 3 hash.txt ?l?l?l?l?d?d`, `掩码爆破：4 位小写字母加 2 位数字`],
    [`hashcat -m 0 hash.txt --show`, `查看已破解结果`],
    [`hashcat --help`, `查看全部哈希模式与参数`],
  ],
  "hash-identifier": [
    [`hash-identifier`, `交互模式：粘贴哈希自动识别 MD5/SHA/NTLM 等类型`],
  ],
  cewl: [
    [`cewl -d 2 -m 5 -w dict.txt https://<目标>`, `爬 2 层页面，提取 5 位以上单词生成字典`],
  ],
  crunch: [
    [`crunch 6 8 -t abc123@@@ -o dict.txt`, `生成 6 到 8 位、前缀 abc123 的字典`],
    [`crunch 8 8 -t ?l?l?l?l?d?d?d?d -o mask.txt`, `生成 4 字母加 4 数字的 8 位字典`],
  ],
  /* 漏洞利用与检索 */
  searchsploit: [
    [`searchsploit <软件名>`, `在本地 Exploit-DB 检索漏洞利用`],
    [`searchsploit -m <编号>`, `把对应 exploit 复制到当前目录`],
  ],
  msfconsole: [
    [`msfconsole -q`, `进入 Metasploit 控制台（search/use/set RHOSTS/exploit）`],
    [`msfconsole -q -x "search eternalblue; exit"`, `非交互执行搜索后退出`],
  ],
  /* 后渗透与运维 */
  nc: [
    [`nc -lvnp 4444`, `本机监听 4444 端口，等待反弹 shell`],
    [`nc <目标> 80`, `连接目标 80 端口，可手工输入 HTTP 请求`],
  ],
  socat: [
    [`socat file:$(tty),raw,echo=0 tcp-listen:4444,reuseaddr`, `稳定的反弹 shell 监听（配合目标端 socat 连接）`],
    [`socat TCP-LISTEN:8080,fork TCP:<目标>:80`, `把本机 8080 转发到目标 80`],
  ],
  "impacket-smbclient": [
    [`impacket-smbclient <域>/<用户>:<密码>@<目标>`, `交互式访问 SMB 共享`],
    [`impacket-smbclient -hashes :<NTLM哈希> <用户>@<目标>`, `哈希传递登录 SMB`],
  ],
  "enum4linux-ng": [
    [`enum4linux-ng -A <目标>`, `枚举 SMB 用户、共享、组、策略等全部信息`],
  ],
  smbclient: [
    [`smbclient -L //<目标> -N`, `匿名列出目标共享`],
    [`smbclient //<目标>/<共享名> -U <用户>`, `登录指定共享，用 ls/get/put 操作文件`],
  ],
  ldapsearch: [
    [`ldapsearch -x -h <目标> -b "dc=example,dc=com" "(objectClass=user)" sAMAccountName`, `匿名/简单认证查询 AD 用户列表`],
  ],
  responder: [
    [`responder -I eth0 -wrf`, `内网 LLMNR/NBT-NS 投毒抓取哈希（仅授权内网，谨慎使用）`],
  ],
  "evil-winrm": [
    [`evil-winrm -i <目标> -u <用户> -p <密码>`, `登录 Windows WinRM 交互 shell`],
    [`evil-winrm -i <目标> -u <用户> -H <NTLM哈希>`, `哈希传递登录 WinRM`],
  ],
  python3: [
    [`python3 -m http.server 8000`, `在当前目录起 8000 端口临时文件服务`],
    [`python3 -c "print('hello')"`, `执行一行 Python 代码`],
  ],
  curl: [
    [`curl -i https://<目标>/`, `查看响应状态码、响应头和正文`],
    [`curl -k -I https://<目标>`, `忽略证书错误，只看响应头`],
    [`curl -X POST -d 'a=1&b=2' https://<目标>/api`, `发送 POST 表单请求`],
  ],
  wget: [
    [`wget -c https://<目标>/file.zip`, `断点续传下载文件`],
    [`wget -r -np -nH https://<目标>/path/`, `镜像下载某个目录（不爬父目录）`],
  ],
  /* 无线与抓包 */
  "aircrack-ng": [
    [`airmon-ng start wlan0`, `把无线网卡切到监听模式（需支持监听的网卡）`],
    [`airodump-ng wlan0mon`, `扫描 AP 与客户端，抓握手包`],
    [`aircrack-ng cap-01.cap -w /usr/share/wordlists/rockyou.txt`, `用字典破解抓到的握手包`],
  ],
  reaver: [
    [`reaver -i wlan0mon -b <BSSID> -c <信道> -vv`, `对指定 AP 发起 WPS PIN 攻击`],
  ],
  tshark: [
    [`tshark -i eth0 -c 100`, `在 eth0 抓 100 个包后退出`],
    [`tshark -r capture.pcap -Y "http.request" -T fields -e http.host`, `从 pcap 中提取 HTTP 访问的主机名`],
  ],
  /* 基础与系统 */
  ping: [
    [`ping -c 4 <目标>`, `发送 4 个 ICMP 包测试连通性`],
  ],
  ip: [
    [`ip a`, `查看所有网卡与 IP 地址`],
    [`ip route`, `查看路由表与默认网关`],
  ],
  ss: [
    [`ss -tlnp`, `查看所有 TCP 监听端口和进程`],
    [`ss -tnp | grep <目标>`, `查看与指定目标的 TCP 连接`],
  ],
  netstat: [
    [`netstat -tlnp`, `经典版查看 TCP 监听端口`],
  ],
  ssh: [
    [`ssh <用户>@<目标>`, `登录远程主机`],
    [`ssh -L 8080:127.0.0.1:80 <用户>@<目标>`, `本地 8080 端口经跳板转发到目标 80`],
  ],
  xxd: [
    [`xxd file.bin | head`, `十六进制查看文件前若干行`],
    [`xxd -r hexdump.txt out.bin`, `把十六进制转储还原成二进制文件`],
  ],
  git: [
    [`git clone https://<目标>/repo.git`, `克隆远程仓库`],
    [`git log --oneline -20`, `查看最近 20 条提交`],
  ],
};

const TCM = {
  wz: null,        // 交互式向导状态
  pick: null,      // 编号列表选择 {items,onPick}
  chipsBar: null,
  VIEW_CMD: {
    dash: "status", scan: "ai", intranet: "intranet", hosts: "hosts", tasks: "tasks", tools: "tools", proxy: "proxy",
    reports: "reports", followup: "followup", help: "help", ask: "ask", settings: "settings",
    "notify-mail": "mail", "notify-call": "call", update: "update", feedback: "feedback",
    donate: "donate", md5: "md5",
  },

  /* ---------- 基础输出 ---------- */
  section(title, sub) {
    const d = el("div", "tc-section");
    d.appendChild(el("span", "ts-title", title));
    if (sub) d.appendChild(el("span", "ts-sub", sub));
    return tcAppend(d);
  },
  kv(rows) {
    const box = el("div", "tc-kv");
    rows.forEach(([k, v]) => {
      box.appendChild(el("div", "tc-kv-k", k));
      const dv = el("div", "tc-kv-v");
      if (v instanceof Node) dv.appendChild(v);
      else dv.textContent = (v == null || v === "") ? "-" : String(v);
      box.appendChild(dv);
    });
    return tcAppend(box);
  },
  ok(t) { return tcSys(t, "tc-ok"); },
  err(t) { return tcBlock(t); },
  row2(o) {
    const row = el("div", "tc-row2" + (o.onClick ? " clickable" : "") + (o.wrap ? " wrap" : ""));
    if (o.n != null) row.appendChild(el("span", "tr-n", "[" + o.n + "]"));
    const main = el("div", "tr-main");
    const l1 = el("div", "tr-l1");
    l1.appendChild(el("span", "tr-title" + (o.mono ? " mono" : ""), o.title || ""));
    if (o.tagText) l1.appendChild(el("span", "tc-tag " + (o.tagCls || "off"), o.tagText));
    main.appendChild(l1);
    if (o.meta) main.appendChild(el("div", "tr-l2", o.meta));
    row.appendChild(main);
    if (o.actions && o.actions.length) {
      const acts = el("span", "tr-acts");
      o.actions.forEach((a) => {
        const b = el("button", "mini" + (a.primary ? " primary" : ""), a.label);
        b.type = "button";
        b.addEventListener("click", (e) => { e.stopPropagation(); a.onClick(); });
        acts.appendChild(b);
      });
      row.appendChild(acts);
    }
    if (o.onClick) row.addEventListener("click", o.onClick);
    return tcAppend(row);
  },

  /* ---------- 底部胶囊 ---------- */
  init() {
    this.chipsBar = $("tc-chips");
    this.defaultChips();
    const input = $("tc-input");
    if (input) input.addEventListener("paste", (e) => this.onPaste(e));
  },
  setChips(items) {
    const bar = $("tc-chips");
    if (!bar) return;
    bar.innerHTML = "";
    (items || []).forEach((it) => {
      const b = el("button", "tc-chip2", it.t);
      b.type = "button";
      b.title = it.cmd || it.t;
      b.addEventListener("click", () => {
        if (it.fn) it.fn();
        else if (it.cmd) tcExecute(it.cmd);
        setTimeout(() => $("tc-input") && $("tc-input").focus(), 30);
      });
      bar.appendChild(b);
    });
  },
  defaultChips() { this.setChips(DEFAULT_CHIPS); },

  /* ---------- 编号列表选择 ---------- */
  setPick(items, onPick) { this.pick = { items, onPick }; },
  clearPick() { this.pick = null; },
  pickDigit(n) {
    if (!this.pick) return;
    const idx = this.pick.items.findIndex((x) => x.n === n);
    const it = idx >= 0 ? this.pick.items[idx] : this.pick.items[n - 1];
    if (!it) return;
    const cb = this.pick.onPick;
    const itemIdx = idx >= 0 ? idx : n - 1;
    this.clearPick();
    cb(it, itemIdx);
  },
  actionMenu(title, items, opts) {
    this.section(title);
    if (opts && opts.hint) tcSys(opts.hint, opts.hintCls || "tc-warn");
    const box = el("div", "tc-menu");
    items.forEach((it) => {
      const b = el("button", "tm-row" + (it.n === 0 ? " tm-back" : "") + (it.tag ? " has-update" : ""));
      b.type = "button";
      b.innerHTML =
        '<span class="tm-n">[' + it.n + ']</span>' +
        '<span class="tm-name">' + esc(it.name) + "</span>" +
        (it.desc ? '<span class="tm-desc">' + esc(it.desc) + "</span>" : "") +
        (it.tag ? '<span class="tm-tag">' + esc(it.tag) + "</span>" : "");
      b.addEventListener("click", () => { it.run(); setTimeout(focusTcInput, 0); });
      box.appendChild(b);
    });
    tcAppend(box);
    this.setPick(items, (it) => it.run());
    this.setChips(items.filter((i) => i.n <= 9).map((i) => ({ t: i.n + " " + i.name, fn: i.run })));
  },

  /* ---------- 交互式向导 ---------- */
  wzStart(o) {
    this.clearPick();
    this.wz = Object.assign({ idx: 0, answers: {}, buf: [] }, o);
    TC.pending = null;
    updateTcPrompt();
    this.wzRender();
  },
  wzVisible() {
    const w = this.wz;
    return w.steps.filter((s) => !s.when || s.when(w.answers));
  },
  wzStep() { return this.wzVisible()[this.wz.idx]; },
  wzRender() {
    const w = this.wz;
    if (!w) return;
    const s = this.wzStep();
    if (!s) { this.wzAdvance(); return; }
    // 已翻过的选项组禁用，避免点历史选项误答当前步骤。
    document.querySelectorAll(".tc-wz-opts").forEach((box) => {
      if (!box.dataset.active) box.querySelectorAll("button").forEach((b) => { b.disabled = true; b.classList.add("is-done"); });
    });
    if (w.idx === 0) this.section(w.title || "向导");
    const q = el("div", "tc-wz-q");
    q.textContent = "[" + (w.idx + 1) + "/" + this.wzVisible().length + "] " + s.q;
    tcAppend(q);
    if (s.hint) tcSys(s.hint, "tc-wz-hint");
    const input = $("tc-input");
    if (s.type === "select") {
      document.querySelectorAll(".tc-wz-opts").forEach((b) => { delete b.dataset.active; });
      const box = el("div", "tc-menu tc-wz-opts");
      box.dataset.active = "1";
      s.options.forEach((o, i) => {
        const b = el("button", "tm-row");
        b.type = "button";
        b.innerHTML =
          '<span class="tm-n">[' + (i + 1) + "]</span>" +
          '<span class="tm-name">' + esc(o.label) + "</span>" +
          (o.desc ? '<span class="tm-desc">' + esc(o.desc) + "</span>" : "");
        b.addEventListener("click", () => this.wzChoose(o.v));
        box.appendChild(b);
      });
      tcAppend(box);
      this.setChips(s.options.slice(0, 9).map((o, i) => ({ t: (i + 1) + " " + o.label, fn: () => this.wzChoose(o.v) })));
    } else if (s.type === "confirm") {
      tcSys("回车＝" + (s.def === false ? "否" : "是") + "；也可输入 y / n。");
      this.setChips([
        { t: "是 Y", fn: () => this.wzChoose(true) },
        { t: "否 N", fn: () => this.wzChoose(false) },
        { t: "取消", fn: () => this.wzCancel() },
      ]);
    } else if (s.type === "multiline") {
      tcSys("逐行输入，单独一行输入 .end 结束；也可直接粘贴多行文本。");
      this.setChips([
        { t: "结束输入 .end", fn: () => this.wzFeed(".end") },
        { t: "取消", fn: () => this.wzCancel() },
      ]);
    } else {
      input.type = s.type === "password" ? "password" : "text";
      input.placeholder = (s.def != null && s.def !== "") ? ("回车用默认：" + s.def) : (s.placeholder || "");
      this.setChips([{ t: "取消", fn: () => this.wzCancel() }]);
    }
    setTimeout(() => input.focus(), 40);
  },
  wzChoose(v) { this.wzAnswer(v); },
  submit(raw) {
    const w = this.wz;
    if (!w) return;
    const s = this.wzStep();
    const val = raw == null ? "" : String(raw);
    if (s.type === "multiline") { tcEcho(val); this.wzFeed(val); return; }
    if (s.type === "password") tcEcho(val ? "•".repeat(Math.min(24, val.length)) : "(空)");
    else tcEcho(val);
    this.wzAnswer(val);
  },
  wzFeed(line) {
    const w = this.wz, s = this.wzStep();
    if (line.trim() === ".end") {
      const text = w.buf.join("\n").trim();
      w.buf = [];
      if (!text) { this.err("内容为空，请先输入内容，再单独一行输入 .end。"); return; }
      w.answers[s.key] = text;
      this.wzAdvance();
    } else {
      w.buf.push(line);
    }
  },
  wzAnswer(val) {
    const w = this.wz, s = this.wzStep();
    let v;
    if (s.type === "confirm") {
      const t = String(val).trim().toLowerCase();
      if (t === "") v = s.def !== false;
      else if (["y", "yes", "是", "1", "true"].includes(t)) v = true;
      else if (["n", "no", "否", "0", "false"].includes(t)) v = false;
      else { this.err("请输入 y（是）或 n（否），或直接回车用默认。"); return; }
    } else if (s.type === "select") {
      let t = String(val).trim();
      if (!t && s.def != null) t = String(s.def);
      let o = s.options.find((x) => String(x.v) === t || x.label === t);
      if (!o && /^\d+$/.test(t)) o = s.options[Number(t) - 1];
      if (!o) { this.err("请输入序号，或直接输入选项名称。"); return; }
      v = o.v;
    } else {
      v = String(val).trim();
      if (!v && s.def != null) v = s.def;
      if (s.type === "password") {
        if (!v && !s.allowEmpty) { this.err("该项不能为空。"); return; }
      } else if (s.required !== false && (!v || !String(v).trim())) {
        this.err("此项不能为空（有默认值时直接回车）。");
        return;
      }
    }
    if (s.validate) {
      const msg = s.validate(v, w.answers);
      if (msg) { this.err(msg); return; }
    }
    w.answers[s.key] = v;
    this.wzAdvance();
  },
  wzAdvance() {
    const w = this.wz;
    w.idx += 1;
    if (w.idx >= this.wzVisible().length) {
      const done = w.onDone;
      this.wz = null;
      this.restoreInput();
      this.defaultChips();
      updateTcPrompt();
      // d42：最后一步用鼠标点选后，选项按钮被移除，补焦以便继续输入/中断。
      setTimeout(focusTcInput, 0);
      Promise.resolve(done ? done(w.answers) : null).catch((e) => this.err("操作失败：" + (e.message || e)));
    } else {
      this.wzRender();
    }
  },
  wzCancel() {
    if (!this.wz) return;
    tcSys("已取消本次操作。");
    this.wz = null;
    this.restoreInput();
    this.defaultChips();
    updateTcPrompt();
  },
  restoreInput() {
    const input = $("tc-input");
    if (input) { input.type = "text"; input.placeholder = ""; }
  },
  onPaste(e) {
    if (!this.wz) return;
    const s = this.wzStep();
    if (!s || s.type !== "multiline") return;
    e.preventDefault();
    const text = (e.clipboardData || window.clipboardData).getData("text") || "";
    text.split(/\r?\n/).forEach((l) => {
      if (l.trim() === ".end") this.wzFeed(".end");
      else { tcEcho(l); this.wzFeed(l); }
    });
  },
  confirm(title, text, onYes) {
    this.wzStart({
      tag: "CONFIRM", title,
      steps: [{ key: "ok", q: text, type: "confirm", def: false }],
      onDone: (a) => { if (a.ok) onYes(); },
    });
  },

  /* ---------- 路由 ---------- */
  handle(raw) {
    const line = (raw || "").trim();
    if (!line) return false;
    const toks = line.split(/\s+/);
    const ALIAS = {
      "状态": "status", "仪表盘": "status", "仪表": "status",
      "渗透": "ai", "扫描": "ai", "挖洞": "ai",
      "内网": "intranet", "横向": "intranet", "内网横向": "intranet", "横向渗透": "intranet",
      "嗅探": "sniff", "抓包": "sniff", "流量嗅探": "sniff", "监听流量": "sniff",
      "arp": "arp-mitm", "arp劫持": "arp-mitm", "中间人": "arp-mitm", "mitm": "arp-mitm", "arp欺骗": "arp-mitm",
      "主机": "hosts", "运维": "hosts", "权限维持": "hosts", "菜刀": "hosts", "webshell": "hosts", "维护列表": "hosts", "主机运维": "hosts",
      "任务": "tasks", "工具": "tools", "报告": "reports",
      "二次渗透": "followup", "续测": "followup", "复测": "followup", "报告续打": "followup", "续打": "followup",
      "使用说明": "help", "帮助": "help", "说明": "help", "指南": "help",
      "设置": "settings", "配置": "settings",
      "邮件": "mail", "电话": "call", "更新": "update", "反馈": "feedback",
      "白名单": "allow", "密码": "passwd",
      "md5破解": "md5", "md5反查": "md5", "破解md5": "md5", "哈希破解": "md5", "hash破解": "md5",
      "打赏": "donate", "赞助": "donate", "赞赏": "donate", "支持作者": "donate",
    };
    const hit = ALIAS[toks[0].toLowerCase()] || ALIAS[toks[0]];
    if (hit) toks[0] = hit;
    const cmd = toks[0].toLowerCase();
    const args = toks.slice(1);
    switch (cmd) {
      case "status": case "dash": this.cmdStatus(); return true;
      case "tasks": case "task": this.cmdTasks(args); return true;
      case "tools": case "tool": case "kali": this.cmdTools(args); return true;
      case "examples": case "ex": case "示例": this.cmdTools(args); return true;
      case "reports": case "report": this.cmdReports(args); return true;
      case "followup": case "retest": case "follow-up": {
        const a0 = (args[0] || "").toLowerCase();
        if (a0 === "auto" || a0 === "manual") openFollowupView("", a0);
        else openFollowupView(args[0] || "", "auto");
        return true;
      }
      case "help": case "guide": openHelpView(); return true;
      case "scan": this.cmdScan(args); return true;
      // d42/d315：裸 ai 先出 AI 子菜单（像爆破专项一样自己选）；带 URL 仍直接开跑。
      case "ai":
        if (args.length) this.cmdScan(args);
        else printTcMenu("ai");
        return true;
      case "intranet": startIntranet(args.join(" ")); return true;
      case "sniff": startIntranetModule("sniff", args.join(" ")); return true;
      case "arp-mitm": startIntranetModule("arp-mitm", args.join(" ")); return true;
      case "ask": openAskView(); return true;
      case "hosts": openHostsView(); return true;
      case "settings": this.cmdSettings(args); return true;
      case "mail": this.wizMail(); return true;
      case "call": case "phone": this.wizCall(); return true;
      case "update": case "upgrade": this.cmdUpdate(args); return true;
      case "feedback": case "fb": this.wizFeedback(); return true;
      case "allow": case "whitelist": this.cmdAllow(args); return true;
      case "passwd": case "password": this.wizPasswd(); return true;
      case "md5": case "hash": case "md5sum": this.cmdMd5(args); return true;
      case "s": case "donate": case "reward": case "tip": this.cmdDonate(); return true;
      case "proxy": case "netproxy": case "vpn": this.cmdProxy(args); return true;
      case "findings": case "finding": case "ledger": case "台账": this.cmdFindings(args); return true;
      case "msf": case "metasploit": this.cmdMsf(args); return true;
      default: return false;
    }
  },
  viewCmd(v) { const c = this.VIEW_CMD[v]; if (c) tcExecute(c); },
  async cmdProxy(args) {
    const sub = (args || []).map((x) => String(x).toLowerCase()).join(" ");
    if (sub === "status" || sub === "list") return ProxyView.terminalStatus();
    if (sub === "on" || sub === "start") return ProxyView.setMode("proxy", true);
    if (sub === "off" || sub === "stop" || sub === "direct") return ProxyView.setMode("direct", true);
    if (sub === "test" || sub === "check") return ProxyView.checkNow();
    if (sub === "refresh" || sub === "free") return ProxyView.refreshFree();
    ProxyView.open();
  },
  // ---- d357：Metasploit（msfrpcd RPC）终端入口，和 AI 的 msf_* 工具共用后端实现 ----
  async msfTool(name, args) {
    try {
      const r = await api("/api/msf/tool", { method: "POST", body: JSON.stringify({ name, args: args || {} }) });
      if (r && r.ok && r.text) return r.text;
      return "[MSF] " + ((r && r.error) || "无输出");
    } catch (e) {
      return "[MSF] 调用失败：" + (e && e.message ? e.message : e);
    }
  },
  async msfPrint(text) { tcBlock(String(text || "").trim() || "[MSF] 无输出"); },
  msfKv(args) {
    const out = {};
    for (const t of args || []) {
      const s = String(t);
      const i = s.indexOf("=");
      if (i > 0) out[s.slice(0, i).toUpperCase()] = s.slice(i + 1);
    }
    return out;
  },
  msfSub(args) {
    const a = (args || []).map((x) => String(x));
    const sub = (a.shift() || "").toLowerCase();
    return { sub, a };
  },
  async cmdMsf(args) {
    const { sub, a } = this.msfSub(args);
    const rest = a.join(" ").trim();
    this.section("MSF", "Metasploit 框架 · msfrpcd RPC（AI 也会自动调用）");
    if (!sub || sub === "status") {
      tcSys("正在检查 Metasploit 环境（首次会按需安装 metasploit-framework，约 1~2 分钟）…");
      await this.msfPrint(await this.msfTool("msf_status", {}));
      this.setChips([
        { t: "搜索模块", cmd: "msf search eternalblue" },
        { t: "查看模块", cmd: "msf info exploit/windows/smb/ms17_010_eternalblue" },
        { t: "会话列表", cmd: "msf sessions" },
        { t: "起监听", cmd: "msf listener windows/x64/meterpreter/reverse_tcp LHOST=127.0.0.1" },
        { t: "控制台", cmd: "msf console sessions -l" },
      ]);
      return;
    }
    if (sub === "search") {
      const q = rest;
      if (!q) return tcSys("用法：msf search <关键词>，例如 msf search smb");
      return this.msfPrint(await this.msfTool("msf_search", { query: q }));
    }
    if (sub === "info" || sub === "show") {
      if (!rest) return tcSys("用法：msf info <模块名>，例如 msf info exploit/multi/http/log4shell_header_injection");
      return this.msfPrint(await this.msfTool("msf_info", { module: rest }));
    }
    if (sub === "check") {
      if (!a.length) return tcSys("用法：msf check <模块名> RHOSTS=1.2.3.4[:端口] [RPORT=443]");
      const opts = this.msfKv(a);
      return this.msfPrint(await this.msfTool("msf_check", { module: a[0], options: opts }));
    }
    if (sub === "run" || sub === "exploit") {
      if (!a.length) return tcSys("用法：msf run <模块名> RHOSTS=1.2.3.4 LHOST=.. LPORT=.. [PAYLOAD=..]（需确认）");
      const mod = a[0];
      const opts = this.msfKv(a);
      const go = async () => {
        this.section("MSF", `执行 ${mod}`);
        tcSys("正在下发模块并执行，输出会分段回显…");
        await this.msfPrint(await this.msfTool("msf_run", { module: mod, options: opts, confirm: true }));
      };
      if (a.includes("--yes") || a.includes("-y")) return go();
      this.confirm("确认执行 Metasploit 模块", `模块 ${mod} 会对目标发起真实利用，确认继续？`, go);
      return;
    }
    if (sub === "sessions" || sub === "session") {
      return this.msfPrint(await this.msfTool("msf_sessions", {}));
    }
    if (sub === "shell" || sub === "cmd") {
      const id = a[0];
      const cmd = a.slice(1).join(" ");
      if (!id || !cmd) return tcSys("用法：msf shell <会话ID> <命令>，例如 msf shell 1 whoami");
      this.section("MSF", `会话 ${id} 执行命令`);
      return this.msfPrint(await this.msfTool("msf_session_cmd", { session_id: id, command: cmd }));
    }
    if (sub === "listener" || sub === "listen") {
      const l0 = (a[0] || "").toLowerCase();
      if (!a.length || l0 === "list" || l0 === "status") {
        return this.msfPrint(await this.msfTool("msf_listener", { action: "list" }));
      }
      if (l0 === "stop" || l0 === "kill") {
        if (!a[1]) return tcSys("用法：msf listener stop <job_id>");
        return this.msfPrint(await this.msfTool("msf_listener", { action: "stop", job_id: a[1] }));
      }
      const opts = this.msfKv(a);
      const payload = a.find((x) => x.includes("/")) || "linux/x64/meterpreter/reverse_tcp";
      return this.msfPrint(await this.msfTool("msf_listener", {
        action: "start", payload, lhost: opts.LHOST || "", lport: opts.LPORT || "",
      }));
    }
    if (sub === "console" || sub === "c") {
      if (!rest) return tcSys("用法：msf console <msfconsole 命令>，例如 msf console db_status");
      return this.msfPrint(await this.msfTool("msf_console", { command: rest, wait: 12 }));
    }
    if (sub === "install" || sub === "fix") {
      tcSys("正在安装/修复 Metasploit（apt 走 USTC 源，首次约 1~2 分钟，后续秒级）…");
      return this.msfPrint(await this.msfTool("msf_status", {}));
    }
    tcSys("msf 子命令：status | search <词> | info <模块> | check <模块> RHOSTS=.. | run <模块> RHOSTS=.. | sessions | shell <ID> <命令> | listener <payload> LHOST=.. | console <命令>");
  },
  // ---- d358：漏洞台账 / 资产覆盖（AI 用 record_finding 落账，这里人工查看与复测） ----
  async cmdFindings(args) {
    const a = (args || []).map((x) => String(x));
    const sub = (a.shift() || "").toLowerCase();
    if (!sub || sub === "list" || sub === "show") {
      this.section("台账", "漏洞台账 · 每条 finding 绑定真实请求/响应与逐字证据");
      try {
        const r = await api("/api/findings?all=1");
        if (!r || !r.ok) return tcSys("[台账] " + ((r && r.error) || "读取失败"));
        if (!r.items || !r.items.length) {
          tcSys("暂无落账记录。AI 在测到东西时会自动 record_finding；也可让它把已有证据补录。");
          return;
        }
        const lines = ["| ID | 级别 | 状态 | 复测 | 标题 | 目标 |", "| --- | --- | --- | --- | --- | --- |"];
        for (const it of r.items.slice(-40)) {
          lines.push(`| ${it.id} | ${it.severity || "-"} | ${it.status || "-"} | ${it.retest || "未复测"} | ${(it.title || "").slice(0, 40)} | ${it.target || "-"} |`);
        }
        tcBlock(lines.join("\n"));
      } catch (e) {
        return tcSys("[台账] 读取失败：" + (e && e.message ? e.message : e));
      }
      this.setChips([
        { t: "资产覆盖", cmd: "findings coverage" },
        { t: "复测已修", cmd: "findings retest F0001 fixed 复测已不复现" },
        { t: "看报告", cmd: "reports" },
      ]);
      return;
    }
    if (sub === "coverage" || sub === "cov" || sub === "覆盖") {
      this.section("台账", "资产覆盖 · 测了什么、没测什么");
      try {
        const r = await api("/api/graph/coverage?tid=");
        if (r && r.ok) tcBlock(String(r.text || "（暂无资产记录）").trim());
        else tcSys("[台账] " + ((r && r.error) || "读取失败"));
      } catch (e) {
        tcSys("[台账] 读取失败：" + (e && e.message ? e.message : e));
      }
      return;
    }
    if (sub === "retest" || sub === "复测") {
      const id = a.shift();
      if (!id) return tcSys("用法：findings retest <编号> <still_reproducible|fixed|cannot_confirm> [说明]");
      const result = (a.shift() || "").toLowerCase();
      if (!result) return tcSys("要给出复测结论：still_reproducible / fixed / cannot_confirm");
      const note = a.join(" ").trim();
      try {
        const r = await api(`/api/findings/${encodeURIComponent(id)}/retest`, {
          method: "POST", body: JSON.stringify({ result, note }),
        });
        if (r && r.ok) {
          tcBlock(`已记录复测：${r.item.id} → ${r.item.retest}（${r.item.status}）\n原始证据保留，复测结论写入历史。`);
        } else tcSys("[台账] " + ((r && r.error) || "记录失败"));
      } catch (e) {
        tcSys("[台账] 记录失败：" + (e && e.message ? e.message : e));
      }
      return;
    }
    if (sub === "verify" || sub === "验证") {
      const id = a.shift();
      if (!id) return tcSys("用法：findings verify <编号> <poe0-3> [证据原文]");
      const poe = parseInt(a.shift() || "0", 10) || 0;
      const evidence = a.join(" ").trim();
      try {
        const r = await api(`/api/findings/${encodeURIComponent(id)}/verify`, {
          method: "POST", body: JSON.stringify({ poe, evidence }),
        });
        if (r && r.ok) tcBlock(`已更新：${r.item.id} 状态=${r.item.status}，POE=${r.item.poe}`);
        else tcSys("[台账] " + ((r && r.error) || "更新失败"));
      } catch (e) {
        tcSys("[台账] 更新失败：" + (e && e.message ? e.message : e));
      }
      return;
    }
    tcSys("findings 子命令：findings | findings coverage | findings retest <编号> <结论> [说明] | findings verify <编号> <poe> [证据]");
  },
  runNav(v) {    this.wzCancel();
    this.clearPick();
    closeOverlays();
    setNavActive(v);
    if (v === "terminal") {
      // 从问答/主机等弹层返回：只关弹层、保留终端输出；已在终端且有命令输出时再点“终端”，
      // 等同于点“主终端”主页按钮，清屏并恢复 logo + 根菜单，避免用户停在结果页回不去。
      const hadOverlay = document.body.classList.contains("overlay-open") ||
        (state.overlayStack && state.overlayStack.length > 0);
      if (!hadOverlay && !$("tc-welcome")) { goTcHome(); return; }
      setTimeout(() => {
        const i = $("tc-input");
        if (i) i.focus();
        if (typeof tcFollowBottom === "function") tcFollowBottom();
      }, 30);
      return;
    }
    // d359：每个有独立页面（section#view-xxx）的导航按钮，点击直接开交互页（透明叠在主站 GIF 上），
    // 不再把菜单塞进终端；终端里手动输入的同类命令（tasks/reports/settings…）功能完全保留。
    if ($("view-" + v) && v !== "terminal") { renderOverlay(v); return; }
    // 只读问答是独立页面：不占终端、不受扫描任务运行态（TC.running）阻塞，也不在终端回显命令。
    if (v === "proxy") { renderOverlay("proxy"); return; }
    if (v === "ask") { renderOverlay("ask"); return; }
    if (v === "hosts") { renderOverlay("hosts"); return; }
    if (v === "followup") { renderOverlay("followup"); return; }
    if (v === "help") { renderOverlay("help"); return; }
    const c = this.VIEW_CMD[v];
    if (c) tcExecute(c);
  },

  /* ---------- MD5 在线反查（后端代理 www.soojoy.net/tools/md5/api.php） ---------- */
  async cmdMd5(args) {
    let h = (args || []).join(" ").trim();
    const eq = h.match(/^md5\s*=\s*(.+)$/i);
    if (eq) h = eq[1].trim();
    h = h.replace(/\s+/g, "").toLowerCase();

    if (!h) {
      this.section("MD5 反查", "公开字典 · Gromweb · 远端缓存（在线接口）");
      tcSys("用法：md5 <16 或 32 位哈希>，例如 md5 21232f297a57a5a743894a0e4a801fc3");
      tcSys("也可点下方示例，或把哈希粘贴到输入框后回车。");
      this.setChips([
        { t: "示例 admin", cmd: "md5 21232f297a57a5a743894a0e4a801fc3" },
        { t: "123456", cmd: "md5 e10adc3949ba59abbe56e057f20f883e" },
        { t: "password", cmd: "md5 5f4dcc3b5aa765d61d8327deb882cf99" },
        { t: "16位 admin", cmd: "md5 7a57a5a743894a0e" },
      ]);
      setTimeout(() => {
        const inp = $("tc-input");
        if (inp && !this.wz) {
          inp.value = "md5 ";
          try { inp.focus(); inp.setSelectionRange(4, 4); } catch { inp.focus(); }
        }
      }, 0);
      return;
    }

    if (!/^[a-f0-9]{16}$|^[a-f0-9]{32}$/.test(h)) {
      this.err("哈希格式不正确：需要 16 位或 32 位十六进制（0-9 a-f）。收到：" + h.slice(0, 40));
      return;
    }

    this.section("MD5 反查", h);
    const loading = tcSys("正在查询在线接口…");
    let d;
    try {
      d = await api("/api/tools/md5?hash=" + encodeURIComponent(h));
    } catch (e) {
      if (loading && loading.parentNode) loading.remove();
      this.err("查询失败：" + ((e && e.message) || e) + "（可稍后重试，或打开网页版 /tools/md5/）");
      this.md5WebLink(h);
      return;
    }
    if (loading && loading.parentNode) loading.remove();
    if (!d || d.ok === false) {
      this.err((d && d.error) || "在线接口返回异常。");
      this.md5WebLink(h);
      return;
    }

    if (d.found && d.plain) {
      const box = el("div", "tc-md5-hit");
      box.appendChild(el("div", "tmh-label", "PLAINTEXT · 明文"));
      box.appendChild(el("div", "tmh-plain", d.plain));
      const acts = el("div", "tmh-acts");
      const copyBtn = el("button", "mini primary", "复制明文");
      copyBtn.type = "button";
      copyBtn.addEventListener("click", () => copyPlainText(d.plain, copyBtn, "已复制"));
      acts.appendChild(copyBtn);
      const web = el("a", "mini tmh-link", "网页完整结果 ↗");
      web.href = "https://www.soojoy.net/tools/md5/?hash=" + encodeURIComponent(h);
      web.target = "_blank"; web.rel = "noopener";
      acts.appendChild(web);
      box.appendChild(acts);
      tcAppend(box);

      this.kv([
        ["哈希", h],
        ["命中来源", d.hit_source || ((d.hit_sources || []).join(" + ")) || "-"],
        ["耗时", d.hit_ms != null ? d.hit_ms + " s" : "-"],
        ["缓存", d.cached ? "是（远端缓存）" : "否（实时查询）"],
      ]);
    } else {
      this.md5MissPanel(h, d);
      this.kv([
        ["哈希", h],
        ["状态", "未命中"],
        ["后台爆破", d.rainbow_pending ? "排队 / 进行中" : "可留邮箱继续跑"],
      ]);
    }

    this.md5Sources(d.sources);
    tcSys("提示：结果来自公开字典、Gromweb 与远端缓存，仅可用于自己数据的完整性校验、密码恢复或授权测试。", "tc-sys tc-dim");
    this.defaultChips();
  },

  md5Sources(list) {
    if (!Array.isArray(list) || !list.length) return;
    this.section("查询来源");
    const box = el("div", "tc-md5-sources");
    const STATE_TXT = {
      ok: "命中", empty: "未命中", unsupported: "不支持",
      timeout: "超时", blocked: "被拦截", fail: "失败", pending: "排队中", running: "查询中",
    };
    list.forEach((s) => {
      const row = el("div", "tms-row tms-" + (s.state || "unknown"));
      const head = el("div", "tms-head");
      head.appendChild(el("span", "tms-name", (s.label || s.key || "来源") + (s.region ? " · " + s.region : "")));
      head.appendChild(el("span", "tms-state", STATE_TXT[s.state] || s.state || "-"));
      row.appendChild(head);
      const meta = [];
      if (s.note) meta.push(s.note);
      if (s.plain) meta.push("明文：" + s.plain);
      if (s.ms != null && s.ms !== "") meta.push(s.ms + "s");
      if (s.site) meta.push(s.site);
      if (meta.length) row.appendChild(el("div", "tms-meta", meta.join("　·　")));
      box.appendChild(row);
    });
    tcAppend(box);
  },

  md5WebLink(h) {
    const a = el("a", "tc-link", "在网页版打开：https://www.soojoy.net/tools/md5/?hash=" + h);
    a.href = "https://www.soojoy.net/tools/md5/?hash=" + encodeURIComponent(h);
    a.target = "_blank"; a.rel = "noopener";
    tcAppend(a);
  },

  /* 未命中：1:1 对齐网页版 /tools/md5/ 的“留邮箱 → 后台爆破 → 队列轮询”交互。 */
  md5MissPanel(h, d) {
    const wrap = el("div", "tc-md5-miss");
    wrap.appendChild(el("div", "tmm-warn", "远端缓存里没有这个值，已经准备好转后台继续算。"));

    const existingJob = d && (d.job || d.rainbow_job);
    if (existingJob) {
      wrap.appendChild(this.md5QueueCard(h, existingJob));
    } else {
      wrap.appendChild(el("div", "tmm-hint",
        "要不要留个邮箱，让后台继续跑？查到了会发邮件通知你，没查到也会告诉你。"));
      const form = el("form", "tmm-notify");
      form.noValidate = true; // 用终端内自定义校验（红框 + 错误行），不弹浏览器原生气泡
      const email = document.createElement("input");
      email.type = "email";
      email.className = "tmm-email";
      email.placeholder = "留一个邮箱，后台跑完通知你";
      email.required = true;
      email.autocomplete = "email";
      const btn = el("button", "mini primary tmm-submit", "提交后台继续跑");
      btn.type = "submit";
      form.appendChild(email);
      form.appendChild(btn);
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const em = (email.value || "").trim();
        if (!/^[^@\s]+@[^@\s]+\.[A-Za-z]{2,24}$/.test(em)) {
          email.classList.add("invalid");
          email.focus();
          this.err("请输入正确的邮箱地址。");
          return;
        }
        email.classList.remove("invalid");
        btn.disabled = true;
        const oldText = btn.textContent;
        btn.textContent = "提交中…";
        try {
          const r = await api("/api/tools/md5/notify", {
            method: "POST",
            body: JSON.stringify({ hash: h, email: em }),
          });
          const card = this.md5QueueCard(h, r.job);
          form.replaceWith(card);
          this.md5Poll(h, r.job, card);
        } catch (err) {
          btn.disabled = false;
          btn.textContent = oldText;
          this.err((err && err.message) || "提交失败，请稍后重试。");
        }
      });
      wrap.appendChild(form);
    }

    const web = el("a", "mini tmh-link tmm-web", "在网页版打开完整结果 ↗");
    web.href = "https://www.soojoy.net/tools/md5/?hash=" + encodeURIComponent(h);
    web.target = "_blank";
    web.rel = "noopener";
    wrap.appendChild(web);

    const home = el("button", "mini tmh-link tmm-home", "⌂ 返回主终端");
    home.type = "button";
    home.addEventListener("click", () => goTcHome());
    wrap.appendChild(home);

    tcAppend(wrap);
  },

  md5QueueCard(h, job) {
    const card = el("div", "queue-card tmm-queue");
    const head = el("div", "queue-head");
    const title = el("div", "queue-title", "后台任务");
    const badge = el("span", "queue-badge pending", "排队中");
    title.appendChild(badge);
    const counts = el("span", "queue-counts", "队列：0 个等待 · 0 个处理中");
    head.appendChild(title);
    head.appendChild(counts);
    const main = el("div", "queue-main", "正在提交后台任务…");
    const note = el("p", "queue-note",
      "破解完成后结果会发到你留下的邮箱；即使没有命中，也会发邮件通知。");
    card.appendChild(head);
    card.appendChild(main);
    card.appendChild(note);
    card._els = { badge, counts, main, note };
    return card;
  },

  md5Poll(h, job, card) {
    const ui = card._els;
    let timer = null;
    let fails = 0;
    const setBadge = (text, cls) => {
      ui.badge.textContent = text;
      ui.badge.className = "queue-badge" + (cls ? " " + cls : "");
    };
    const stop = () => { if (timer) { clearInterval(timer); timer = null; } };

    const render = (j) => {
      const s = j.status || "pending";
      if (s === "pending") {
        setBadge("排队中", "pending");
        ui.main.textContent = "前面还有 " + (j.ahead || 0) + " 个任务，当前排在第 " + (j.position || 1) + " 位。";
        ui.counts.textContent = "队列：" + (j.queue_pending || 0) + " 个等待 · " + (j.queue_running || 0) + " 个处理中";
        ui.note.textContent = "破解完成后结果会发到你留下的邮箱；即使没有命中，也会发邮件通知。";
      } else if (s === "running") {
        setBadge("处理中", "running");
        ui.main.textContent = "正在后台查询这个哈希。";
        ui.counts.textContent = "队列：" + (j.queue_pending || 0) + " 个等待 · " + (j.queue_running || 0) + " 个处理中";
        ui.note.textContent = "完成后结果会发到你留下的邮箱；未命中也会通知。";
      } else if (s === "done") {
        stop();
        ui.counts.textContent = "后台已完成";
        ui.main.innerHTML = "";
        if (j.found) {
          setBadge("已完成 · 已命中", "");
          ui.main.appendChild(document.createTextNode("已找到明文："));
          ui.main.appendChild(el("strong", "tmm-plain", j.plain || ""));
          const copyBtn = el("button", "mini tmm-copy", "复制明文");
          copyBtn.type = "button";
          copyBtn.addEventListener("click", () => copyPlainText(j.plain || "", copyBtn, "已复制"));
          ui.main.appendChild(copyBtn);
        } else {
          setBadge("已完成 · 未命中", "miss");
          ui.main.textContent = "后台也没有覆盖这个哈希。";
        }
        ui.note.textContent = j.mail_ok
          ? "结果已发送到你留下的邮箱。"
          : "结果邮件发送失败，请稍后重新提交或联系管理员。";
      }
    };

    const tick = async () => {
      if (!card.isConnected) { stop(); return; }
      try {
        const d = await api("/api/tools/md5/status?job=" + encodeURIComponent(job) +
          "&hash=" + encodeURIComponent(h));
        fails = 0;
        if (d && d.ok && d.job) {
          render(d.job);
        } else if (d && d.ok === false) {
          stop();
          setBadge("任务已结束", "miss");
          ui.main.textContent = "后台任务已过期或已完成，请重新查询。";
        }
      } catch (e) {
        fails += 1;
        if (fails >= 5) {
          stop();
          ui.note.textContent = "状态刷新连续失败，可稍后在网页版查看，或重新提交邮箱。";
        }
      }
    };
    tick();
    timer = setInterval(tick, 4000);
  },

  /* ---------- 打赏：对齐线上终端 s 命令，在输出流并排打印微信 / 支付宝二维码 ---------- */
  cmdDonate() {
    const wrap = el("div", "tc-qr-wrap");

    wrap.appendChild(el("div", "tc-qr-tip dim", "打赏 · 扫下面任意一张即可（微信 / 支付宝）"));

    const grid = el("div", "tc-qr-grid");
    const qrs = [
      { name: "微信", src: "/static/assets/donate-wechat.jpg" },
      { name: "支付宝", src: "/static/assets/donate-alipay.jpg" },
    ];
    qrs.forEach((q) => {
      const card = el("div", "tc-qr-card");
      const img = document.createElement("img");
      img.src = q.src + "?v=" + encodeURIComponent(APP_VERSION);
      img.alt = q.name + "打赏二维码";
      img.loading = "lazy";
      const fb = el("a", "tc-qr-fb", "二维码加载失败，点此打开打赏页 ↗");
      fb.href = "https://www.soojoy.net/s/";
      fb.target = "_blank";
      fb.rel = "noopener";
      fb.style.display = "none";
      img.addEventListener("error", () => {
        img.style.display = "none";
        fb.style.display = "inline-block";
      });
      card.appendChild(img);
      card.appendChild(el("div", "tc-qr-cap", q.name));
      card.appendChild(fb);
      grid.appendChild(card);
    });
    wrap.appendChild(grid);

    const note = el("div", "tc-qr-note dim");
    note.appendChild(document.createTextNode("扫不出来就点 "));
    const link = document.createElement("a");
    link.href = "https://www.soojoy.net/s/";
    link.target = "_blank";
    link.rel = "noopener";
    link.textContent = "/s/";
    note.appendChild(link);
    note.appendChild(document.createTextNode(" 用手机相机扫，或直接打开打赏页。"));
    wrap.appendChild(note);

    tcAppend(wrap);
    this.defaultChips();
  },

  /* ---------- 状态总览 ---------- */
  async cmdStatus() {
    this.section("STATUS", "系统状态总览");
    const [cR, tR, kR, rR] = await Promise.allSettled([
      api("/api/config"), api("/api/tasks"), api("/api/tools"), api("/api/reports"),
    ]);
    const cfg = cR.status === "fulfilled" ? cR.value : null;
    const s = (cfg && cfg.settings) || {};
    const active = s.active_provider || "";
    const pp = (s.providers || {})[active] || {};
    const preset = (cfg?.providers || []).find((p) => p.id === active) || {};
    const tasks = tR.status === "fulfilled" ? (tR.value.tasks || []) : [];
    const reps = rR.status === "fulfilled" ? (rR.value.reports || []) : [];
    const tools = kR.status === "fulfilled" ? kR.value : null;
    const running = tasks.filter((t) => ["running", "queued"].includes(t.status)).length;
    this.kv([
      ["版本", APP_VERSION],
      ["AI 提供商", s.configured
        ? (preset.label || active || "未选择") + " · " + (pp.model || "") + (pp.key_tail ? " · 密钥 " + pp.key_tail : "")
        : "未配置（settings ai）"],
      ["Kali 执行器", tools ? "在线 · 工具 " + (tools.installed || 0) + "/" + (tools.total || 0) : "离线或探测失败（tools refresh）"],
      ["授权白名单", (s.allowlist || []).length + " 项" + ((s.allowlist || []).length ? "：" + s.allowlist.join("、") : "")],
      ["任务", tasks.length + " 个 · 运行/排队 " + running + " 个"],
      ["报告", reps.length + " 份（reports 查看）"],
    ]);
    if (tasks.length) {
      tcSys("最近任务（tasks 查看全部，tasks <序号> 看详情）：");
      tasks.slice(0, 5).forEach((t, i) => this.taskRow(t, i + 1, false));
    }
    this.defaultChips();
  },

  /* ---------- 任务 ---------- */
  async fetchTasks() {
    const r = await api("/api/tasks");
    state.tasks = r.tasks || [];
    return state.tasks;
  },
  taskRow(t, n, withActions) {
    const active = ["running", "queued"].includes(t.status);
    const meta = [
      (t.id || "").slice(-6), fmtTime(t.created_at),
      t.mode === "scan" ? "扫描" : "AI",
      t.tokens ? "◈ " + fmtNum(t.tokens) : "",
      t.report_ready ? "报告" : "",
    ].filter(Boolean).join(" · ");
    this.row2({
      n, title: t.target || t.command || "AI 任务", meta,
      tagText: STATUS_CN[t.status] || t.status, tagCls: statusBadge(t.status),
      actions: withActions ? [
        { label: t.report_ready ? "报告" : "生成报告", onClick: () => this.reportTask(t.id) },
        ...(active ? [{ label: "停止", onClick: () => this.stopTask(t.id) }] : []),
      ] : undefined,
      onClick: () => this.taskDetail(t.id),
    });
  },
  async cmdTasks(args) {
    if (args[0]) return this.taskDetail(args[0]);
    let tasks;
    try { tasks = await this.fetchTasks(); }
    catch (e) { this.err("任务列表加载失败：" + e.message); return; }
    if (!tasks.length) {
      tcSys("暂无任务。输入 scan <目标> 开始一次 AI 黑盒渗透。");
      this.defaultChips();
      return;
    }
    this.section("TASKS", "任务中心 · 共 " + tasks.length + " 个 · 点行或输序号看详情");
    tasks.forEach((t, i) => this.taskRow(t, i + 1, true));
    this.setPick(tasks, (t) => this.taskDetail(t.id));
    this.setChips([
      { t: "刷新", cmd: "tasks" },
      { t: "报告 1", cmd: "tasks report 1" },
      { t: "停止 1", cmd: "tasks stop 1" },
      { t: "通知 1", cmd: "tasks notify 1" },
      { t: "状态", cmd: "status" },
    ]);
  },
  async taskDetail(key) {
    let tasks = state.tasks || [];
    if (!tasks.length) { try { tasks = await this.fetchTasks(); } catch { /* ignore */ } }
    let t = /^\d+$/.test(String(key)) ? tasks[Number(key) - 1] : tasks.find((x) => x.id === key);
    if (!t) { this.err("找不到任务：" + key); return; }
    state.taskId = t.id;
    this.section("TASK " + t.id.slice(-6), t.target || "AI 任务");
    this.kv([
      ["状态", STATUS_CN[t.status] || t.status],
      ["模式", t.mode === "scan" ? "一键扫描" : "AI 助手"],
      ["创建时间", fmtTime(t.created_at)],
      ["Token", t.tokens ? fmtNum(t.tokens) : "-"],
      ["报告", t.report_ready ? "已生成" : "未生成"],
    ]);
    if (t.prompt) tcSys("指令：" + t.prompt);
    const active = ["running", "queued"].includes(t.status);
    const menu = [
      { name: "回放事件流", desc: "在终端打印完整执行过程", run: () => this.replayTask(t.id) },
    ];
    if (active) menu.push({ name: "停止任务", desc: "运行中可停止", run: () => this.stopTask(t.id) });
    menu.push(
      { name: t.report_ready ? "打开 HTML 报告" : "生成并打开报告", desc: "新浏览器标签打开", run: () => this.reportTask(t.id) },
      { name: "发送邮件+电话通知", desc: "按通知配置发送", run: () => this.notifyTask(t.id) },
    );
    menu.forEach((it, i) => { it.n = i + 1; });
    menu.push({ n: 0, name: "返回任务列表", run: () => this.cmdTasks([]) });
    this.actionMenu("任务操作 · 输序号或点行", menu);
  },
  async stopTask(tid) {
    try {
      await api("/api/tasks/" + tid + "/stop", { method: "POST" });
      tcSys("已请求停止任务 " + tid.slice(-6) + "，终态事件会打印在终端。");
    } catch (e) { this.err("停止失败：" + e.message); }
    this.fetchTasks().catch(() => {});
  },
  async notifyTask(tid) {
    tcSys("发送通知中…");
    try {
      const r = await api("/api/tasks/" + tid + "/notify", {
        method: "POST", body: JSON.stringify({ force: true }),
      });
      const res = r.results || {};
      if (res.mail) tcSys(res.mail.ok ? "✉ 邮件已发送" : "✉ 邮件未发：" + (res.mail.detail || res.mail.skipped || "失败"));
      if (res.call) tcSys(res.call.ok ? "☎ 电话已接通" : "☎ 电话未拨：" + (res.call.detail || res.call.skipped || "失败"));
      if (!res.mail && !res.call) tcSys("通知已触发。");
    } catch (e) { this.err("通知失败：" + e.message); }
  },
  async replayTask(tid) {
    this.section("REPLAY", "回放任务 " + tid.slice(-6) + " 的完整事件流");
    let d;
    try { d = await api("/api/tasks/" + tid); }
    catch (e) { this.err("读取任务失败：" + e.message); return; }
    const evs = (d.task && d.task.events) || [];
    tcScanTerm.seen.clear();
    tcScanTerm.outEl = null;
    dismissWelcome();
    evs.forEach((ev, i) => tcScanTerm.render(ev.seq ? ev : Object.assign({}, ev, { seq: "replay-" + i })));
    tcMeta("[回放 " + evs.length + " 个事件]");
    this.defaultChips();
  },
  async reportTask(tid) {
    await loadReports().catch(() => {});
    let rp = (state.reports || []).find((r) => r.id === tid);
    if (rp) { this.openReport(rp); return; }
    tcSys("报告生成中（已停止的任务也会整理已执行过程），完成后自动打开…");
    try { await api("/api/tasks/" + tid + "/report", { method: "POST" }); }
    catch (e) { this.err("生成报告失败：" + e.message); return; }
    const t0 = Date.now();
    const timer = setInterval(async () => {
      await loadReports().catch(() => {});
      const r = (state.reports || []).find((x) => x.id === tid);
      if (r) {
        clearInterval(timer);
        this.ok("报告已生成，新标签打开：" + (r.host || r.id));
        this.openReport(r);
      } else if (Date.now() - t0 > 180000) {
        clearInterval(timer);
        this.err("生成超时，可稍后输入 reports 查看。");
      }
    }, 3000);
  },
  openReport(rp) {
    const u = rp.html_url + (rp.html_url.includes("?") ? "&" : "?") + "inline=1";
    window.open(u, "_blank", "noopener");
    tcSys("已在新标签打开报告：" + (rp.host || rp.id));
  },
  downloadUrl(u) {
    const a = document.createElement("a");
    a.href = u; a.download = ""; a.target = "_blank"; a.rel = "noopener";
    document.body.appendChild(a); a.click(); a.remove();
  },

  /* ---------- 工具 ---------- */
  async cmdTools(args) {
    if (args[0]) {
      const a = String(args[0]).toLowerCase();
      if (a === "refresh" || a === "r") return this.cmdTools([]);
      if (a === "all") return this.installJob({ all: true }, "全部精选工具");
      if (a === "large") return this.installJob({ kali_large: true }, "kali-linux-large 完整大合集（约 10GB+）");
      if (a === "install-cat" || a === "cat") return this.installCat(Number(args[1]));
      if (a === "install") return this.installPkg(args.slice(1).join(" "));
      if (a === "run") return this.runBin(args.slice(1).join(" "));
      if (/^\d+$/.test(a)) return this.toolsCat(Number(a));
      const hit = await this.findTool(a);
      if (hit) return this.toolExamples(hit);
      this.err("没找到工具「" + args[0] + "」，输入 tools 查看 7 类 56 个工具；tools install <包名> 可安装。");
      return;
    }
    // 原主菜单「安装 Kali 工具」(MENU_APT) 合并进工具库：常用跨分类组合一键安装。
    // 用不带编号的操作行，避免占用下方分类的数字序号（分类仍从 1 开始，toolsCat 按下标取）。
    this.section("TOOLS · 常用一键安装", "常用组合点击即装；下方按 7 大分类浏览 / 安装 / 运行，也可 tools install <包名>");
    MENU_APT.filter((it) => it.n !== 0).forEach((it) => {
      this.row2({
        title: it.name,
        meta: it.desc + " · " + it.cmd,
        actions: [{ label: "安装", primary: true, onClick: () => tcExecute(it.run) }],
      });
    });
    let d;
    try { d = await api("/api/tools"); }
    catch (e) { this.err("Kali 工具分类加载失败：" + e.message + "（上方组合安装仍可用；或确认 kali 容器已启动）"); return; }
    toolsData = d;
    const cats = d.categories || [];
    this.section("TOOLS · 分类工具", "已装 " + (d.installed || 0) + "/" + (d.total || 0) + " · 输序号看分类，tools install <包名> 安装");
    cats.forEach((c, i) => {
      const on = c.tools.filter((t) => t.installed).length;
      const pkgs = c.tools.map((t) => t.pkg).filter(Boolean);
      this.row2({
        n: i + 1, title: c.name,
        meta: c.id + " · " + on + "/" + c.tools.length + " 已装 · 包：" + pkgs.slice(0, 3).join("、") + (pkgs.length > 3 ? " …" : ""),
        onClick: () => this.toolsCat(i + 1),
      });
    });
    this.setPick(cats, (c, i) => this.toolsCat(i + 1));
    this.setChips([
      { t: "刷新", cmd: "tools refresh" },
      { t: "全部精选", cmd: "tools all" },
      { t: "大合集 10GB", cmd: "tools large" },
      { t: "状态", cmd: "status" },
    ]);
  },
  toolsCat(n) {
    const d = toolsData;
    if (!d) return this.cmdTools([]);
    const c = (d.categories || [])[n - 1];
    if (!c) { this.err("分类序号不存在。"); return; }
    this.clearPick();
    this.section("TOOLS / " + c.name, c.tools.length + " 个工具 · 点工具行或序号看示例，示例可填入或直接运行");
    c.tools.forEach((t, i) => {
      this.row2({
        n: i + 1,
        title: t.name + (t.installed ? "  ✓" : ""),
        meta: t.bin + " · apt:" + t.pkg + (t.desc ? " · " + t.desc : ""),
        tagText: t.installed ? "已装" : "未装", tagCls: t.installed ? "ok" : "off",
        onClick: () => this.toolExamples(t),
        actions: [
          { label: "示例", primary: true, onClick: () => this.toolExamples(t) },
          t.installed
            ? { label: "运行", onClick: () => this.runBin(t.bin) }
            : { label: "安装", onClick: () => this.installPkg(t.pkg) },
        ],
      });
    });
    this.setPick(c.tools.map((t, i) => Object.assign({ n: i + 1 }, t)), (t) => this.toolExamples(t));
    this.setChips([
      ...c.tools.slice(0, 9).map((t, i) => ({ t: (i + 1) + " " + (t.name.length > 7 ? t.name.slice(0, 7) : t.name), fn: () => this.toolExamples(t) })),
      { t: "安装本类", fn: () => this.installCat(n) },
      { t: "返回分类", cmd: "tools" },
    ]);
  },
  async findTool(q) {
    if (!toolsData) {
      try { toolsData = await api("/api/tools"); } catch { return null; }
    }
    const all = (toolsData?.categories || []).flatMap((c) => c.tools);
    const ql = String(q || "").toLowerCase();
    return all.find((t) => t.bin.toLowerCase() === ql || t.name.toLowerCase() === ql || t.pkg.toLowerCase() === ql)
      || all.find((t) => t.bin.toLowerCase().includes(ql) || t.name.toLowerCase().includes(ql));
  },
  toolExamples(t) {
    if (!t) return;
    this.clearPick();
    const curated = TOOL_EXAMPLES[t.bin] || [];
    const ex = curated.map(([cmd, note]) => ({ cmd, note }));
    if (!ex.length) {
      ex.push({ cmd: t.bin + " --help", note: "查看帮助与参数说明" });
      ex.push({ cmd: "which " + t.bin, note: "确认二进制实际路径" });
    }
    this.section("EXAMPLE · " + t.name,
      (t.installed ? "已安装 · " : "未安装，可先点安装 · ") + t.bin +
      " · 点示例行填入输入框，替换 <目标> 后回车；点运行直接执行");
    if (!t.installed) {
      this.row2({
        title: "安装 " + t.name + "（apt:" + t.pkg + "）",
        meta: "apt-get update && apt-get install -y " + t.pkg,
        actions: [{ label: "安装", primary: true, onClick: () => this.installPkg(t.pkg) }],
      });
    }
    ex.forEach((e, i) => {
      this.row2({
        n: i + 1, mono: true, wrap: true, title: e.cmd, meta: e.note,
        onClick: () => this.fillExample(e),
        actions: [
          { label: "填入", onClick: () => this.fillExample(e) },
          { label: "运行", onClick: () => this.runExample(e) },
        ],
      });
    });
    this.setPick(ex.map((e, i) => Object.assign({ n: i + 1 }, e)), (e) => this.fillExample(e));
    this.setChips([
      ...ex.slice(0, 9).map((e, i) => ({ t: (i + 1) + " 示例", fn: () => this.fillExample(e) })),
      { t: "返回工具列表", cmd: "tools" },
    ]);
  },
  fillExample(e) {
    const input = $("tc-input");
    if (!input) return;
    input.value = e.cmd;
    input.focus();
    const m = e.cmd.match(/<[^>]+>/);
    if (m) {
      const s = m.index;
      input.setSelectionRange(s, s + m[0].length);
    }
    toast("已填入示例，替换尖括号里的目标后回车", "info", 2600);
  },
  runExample(e) {
    if (/<[^>]+>/.test(e.cmd)) {
      this.fillExample(e);
      tcSys("该示例含 <目标> 占位符，已填入并选中，请替换后回车，不会直接执行。");
      return;
    }
    tcExecute(e.cmd);
  },
  installPkg(pkg) {
    pkg = String(pkg || "").trim();
    if (!pkg) { this.err("用法：tools install <apt 包名或工具名>"); return; }
    tcSys("安装：" + pkg);
    return tcExecute(ptInstallCmd(pkg));
  },
  installCat(n) {
    const c = (toolsData?.categories || [])[n - 1];
    if (!c) { this.err("分类序号不存在。"); return; }
    const pkgs = [...new Set(c.tools.map((t) => t.pkg).filter(Boolean))];
    if (!pkgs.length) { this.err("该分类没有可安装包。"); return; }
    this.confirm("安装本类工具", "将通过 apt 安装「" + c.name + "」全部 " + pkgs.length + " 个包，继续？", () => {
      tcExecute(ptInstallCmd(pkgs.join(" ")))
        .then(() => loadTools().catch(() => {}));
    });
  },
  async installJob(payload, label) {
    tcSys("已提交后端安装任务：" + label);
    try { await api("/api/tools/install", { method: "POST", body: JSON.stringify(payload) }); }
    catch (e) { this.err("提交安装失败：" + e.message); return; }
    let lastKey = "";
    const timer = setInterval(async () => {
      const r = await api("/api/tools/install/status").catch(() => null);
      const j = r && r.job;
      if (!j) { clearInterval(timer); return; }
      const done = (j.ok || 0) + (j.fail || 0);
      const key = j.state + "|" + done + "|" + (j.current || "");
      if (key !== lastKey) {
        lastKey = key;
        tcSys("[安装] " + j.state + " " + done + "/" + (j.total || 0) +
          " · 成功 " + (j.ok || 0) + " · 失败 " + (j.fail || 0) + (j.current ? " · 当前 " + j.current : ""));
      }
      if (j.state !== "running") {
        clearInterval(timer);
        if (j.fail) this.err("安装结束，有 " + j.fail + " 个失败，可重试或单独安装。");
        else this.ok("安装完成。");
        loadTools().catch(() => {});
      }
    }, 2500);
  },
  runBin(bin) {
    bin = String(bin || "").trim();
    if (!bin) return;
    const input = $("tc-input");
    input.value = bin + " ";
    input.focus();
    toast("已填入 " + bin + "，补充参数后回车执行", "info", 2600);
  },

  /* ---------- 报告 ---------- */
  async cmdReports(args) {
    if (args[0] === "open") return this.openByIndex(Number(args[1]));
    if (args[0] === "md") return this.downloadByIndex(Number(args[1]), "md");
    if (args[0] === "gen") return this.reportTask(args[1]);
    let reps;
    try {
      const r = await api("/api/reports");
      reps = r.reports || [];
      state.reports = reps;
    } catch (e) { this.err("报告列表加载失败：" + e.message); return; }
    if (!reps.length) {
      tcSys("暂无报告。完成一次 AI 渗透后自动生成；也可输入 tasks report <序号> 为历史任务补生成。");
      this.defaultChips();
      return;
    }
    this.section("REPORTS", "报告中心 · 共 " + reps.length + " 份 · 点行在新标签打开 HTML");
    reps.forEach((rp, i) => {
      this.row2({
        n: i + 1, title: rp.host || rp.id,
        meta: rp.id + " · " + fmtTime(rp.created) + " · " + fmtSize(rp.size),
        tagText: "HTML", tagCls: "ok",
        actions: [
          { label: "打开", primary: true, onClick: () => this.openReport(rp) },
          { label: "HTML", onClick: () => this.downloadUrl(rp.html_url) },
          { label: "MD源文件", onClick: () => this.downloadUrl(rp.md_url) },
        ],
        onClick: () => this.openReport(rp),
      });
    });
    this.setPick(reps, (rp) => this.openReport(rp));
    this.setChips([
      { t: "刷新", cmd: "reports" },
      { t: "打开 1", cmd: "reports open 1" },
      { t: "任务", cmd: "tasks" },
      { t: "状态", cmd: "status" },
    ]);
  },
  async openByIndex(n) {
    if (!state.reports || !state.reports.length) await this.cmdReports([]);
    const rp = (state.reports || [])[n - 1];
    if (!rp) { this.err("报告序号不存在。"); return; }
    this.openReport(rp);
  },
  async downloadByIndex(n, fmt) {
    if (!state.reports || !state.reports.length) await this.cmdReports([]);
    const rp = (state.reports || [])[n - 1];
    if (!rp) { this.err("报告序号不存在。"); return; }
    this.downloadUrl(fmt === "md" ? rp.md_url : rp.html_url);
  },

  /* ---------- AI 渗透向导 ---------- */
  async cmdScan(args) {
    if (args.length) {
      const target = args.join(" ");
      $("scan-url").value = target;
      await ensureAiCatalog().catch(() => {});
      startAiScan();
      return;
    }
    await ensureAiCatalog().catch(() => {});
    const cats = state.aiCatalog?.groups || [];
    const presets = [];
    cats.filter((g) => g.group === "专项指令" || g.group.startsWith("弱口令")).forEach((g) => {
      g.items.filter((i) => i.id !== "convergence").forEach((i) => {
        presets.push({ v: i.id, label: i.cn, desc: g.group + (i.desc ? " · " + i.desc : "") });
      });
    });
    const allSkills = [];
    cats.forEach((g) => g.items.forEach((i) => allSkills.push(i)));
    const defaultTarget = $("scan-url").value || (state.tasks && state.tasks[0] && state.tasks[0].target) || "http://127.0.0.1:8090";
    this.wzStart({
      tag: "SCAN",
      title: "[SCAN] 自动渗透测试向导 · 白名单内全权执行，过程实时打印到终端",
      steps: [
        { key: "target", q: "授权目标 URL / 域名 / IP", def: defaultTarget, validate: (v) => v ? "" : "请填写目标" },
        {
          key: "mode", q: "打法选择", type: "select", def: "default",
          options: [
            { v: "default", label: "默认高价值打法（10 项）", desc: "SQLi/XSS/SSRF/IDOR/RCE/弱口令/JWT/信息泄露/路径穿越/文件上传" },
            { v: "preset", label: "专项预设", desc: "弱口令爆破 12 场景 / 专项指令" },
            { v: "all", label: "全部技能（93 项）", desc: "加载技能库全部打法，耗时与 token 更多" },
            { v: "custom", label: "手动指定技能 ID", desc: "逗号分隔，如 sql_injection,xss" },
          ],
        },
        {
          key: "preset", q: "选择专项预设", type: "select", when: (a) => a.mode === "preset",
          options: presets.length ? presets : [{ v: "", label: "（无可用预设）" }], def: presets[0] ? presets[0].v : "",
        },
        { key: "skills", q: "手动技能 ID（逗号分隔）", type: "text", when: (a) => a.mode === "custom", placeholder: "sql_injection,xss,ssrf", validate: (v) => v ? "" : "请填写至少一个技能 ID" },
        {
          key: "tier", q: "扫描档位", type: "select", def: state.aiTier || "standard",
          options: [
            { v: "quick", label: "轻量（最多 80 轮）" },
            { v: "standard", label: "标准（最多 200 轮）" },
            { v: "deep", label: "深度（最多 500 轮）" },
          ],
        },
        { key: "prompt", q: "补充指令（可空，直接回车跳过）", type: "text", def: "", required: false },
        { key: "lhost", q: "反弹 Shell 回调 LHOST（可空，自动探测 Kali 地址）", type: "text", def: "", required: false },
        { key: "lport", q: "反弹 Shell 端口（可空，默认自动）", type: "text", def: "", required: false },
        { key: "confirm", q: "确认开始？", type: "confirm", def: true },
      ],
      onDone: async (a) => {
        if (!a.confirm) { tcSys("已取消。"); return; }
        $("scan-url").value = a.target;
        $("ai-prompt").value = a.prompt || "";
        $("ai-lhost").value = a.lhost || "";
        $("ai-lport").value = a.lport || "";
        state.aiTier = a.tier;
        $$("#ai-tier button").forEach((b) => b.classList.toggle("active", b.dataset.t === a.tier));
        const set = new Set();
        if (a.mode === "default") AI_DEFAULT_SKILLS.forEach((s) => set.add(s));
        else if (a.mode === "all") allSkills.forEach((i) => set.add(i.id));
        else if (a.mode === "custom") a.skills.split(/[\s,，;；]+/).filter(Boolean).forEach((s) => set.add(s));
        else if (a.mode === "preset") {
          AI_DEFAULT_SKILLS.forEach((s) => set.add(s));
          const p = findAiEntry(a.preset);
          (p && p.skills || []).forEach((s) => set.add(s));
        }
        state.aiSkills = set;
        if (a.mode === "preset") { $("ai-preset").value = a.preset || ""; updateAiPresetHint(); }
        else { $("ai-preset").value = ""; }
        renderAiSkillList();
        tcSys("▶ 启动：" + a.target + " · " + a.tier + " · 技能 " + set.size + " 项" + (a.mode === "preset" ? " · 预设 " + a.preset : ""));
        await startAiScan();
      },
    });
  },

  /* ---------- 设置总菜单 ---------- */
  cmdSettings(args) {
    const sub = args[0] ? args[0].toLowerCase() : "";
    const map = {
      ai: () => this.wizAi(), allow: () => this.wizAllow(), whitelist: () => this.wizAllow(),
      scan: () => this.wizScanPref(), mail: () => this.wizMail(), call: () => this.wizCall(),
      update: () => this.cmdUpdate([]), feedback: () => this.wizFeedback(),
      passwd: () => this.wizPasswd(), password: () => this.wizPasswd(),
    };
    if (map[sub]) return map[sub]();
    // d355：设置菜单里直接标出「有新版本」，并给一行可照做的引导。
    // 之前只有左侧导航/设置卡片上有个红点，进到终端菜单这一步看不出哪个入口能升级。
    const _upd = readUpdateDotCache() || {};
    const hasUpd = !!(_upd.on && _upd.latest);
    this.actionMenu("SETTINGS 设置 · 输序号或点行", [
      { n: 1, name: "AI 提供商与密钥", desc: "厂商 / Base URL / 模型 / API Key / 连接测试", run: () => this.wizAi() },
      { n: 2, name: "授权白名单", desc: "增删目标，白名单内全权免确认", run: () => this.wizAllow() },
      { n: 3, name: "扫描偏好", desc: "档位 / Web 检查 / 漏洞脚本 / AI 总结", run: () => this.wizScanPref() },
      { n: 4, name: "邮件通知", desc: "SMTP / 收件人 / 附件 / 测试邮件", run: () => this.wizMail() },
      { n: 5, name: "电话通知（SIP）", desc: "SIP 服务器 / 分机 / 被叫号码 / 测试呼叫", run: () => this.wizCall() },
      { n: 6, name: "系统更新", desc: "检查 / 更新 / 强制重装 / 备份回滚", run: () => this.cmdUpdate([]), tag: hasUpd ? "有新版本 " + _upd.latest : "" },
      { n: 7, name: "意见反馈", desc: "分类 / 内容 / 联系方式，提交给站长", run: () => this.wizFeedback() },
      { n: 8, name: "锁屏 / 登录安全", desc: "修改密码、闲置自动锁屏、立即锁屏、退出登录", run: () => this.wizPasswd() },
      { n: 0, name: "返回终端", run: () => this.defaultChips() },
    ], hasUpd ? {
      hint: `发现新版本 ${_upd.latest}（当前 ${_upd.current || "较低版本"}）：按 [6] 进入系统更新 → 立即更新；`
        + "也可直接输入 update now。升级期间服务自动重启约 10 秒，任务数据与配置不受影响。",
    } : null);
  },
  async wizAi() {
    const cfg = await api("/api/config");
    state.cfg = cfg;
    const provs = cfg.providers || [];
    const active = cfg.settings.active_provider || (provs[0] && provs[0].id) || "";
    const cur = (cfg.settings.providers || {})[active] || {};
    const preset = provs.find((p) => p.id === active) || {};
    this.wzStart({
      tag: "AI", title: "[SETTINGS] AI 提供商与密钥",
      steps: [
        { key: "pid", q: "选择提供商", type: "select", def: active, options: provs.map((p) => ({ v: p.id, label: p.label, desc: p.hint || "" })) },
        { key: "base", q: "Base URL（回车用当前/默认）", def: cur.base_url || preset.base_url || "" },
        { key: "model", q: "模型名（回车用当前/默认）", def: cur.model || ((preset.models || [])[0]) || "" },
        { key: "key", q: "API Key（密码输入；留空表示不修改）", type: "password", allowEmpty: true, def: "" },
        { key: "test", q: "保存后立即测试连接？", type: "confirm", def: false },
      ],
      onDone: async (a) => {
        const body = { active_provider: a.pid, provider_id: a.pid, base_url: a.base, model: a.model };
        if (a.key) body.api_key = a.key;
        const r = await api("/api/settings", { method: "PUT", body: JSON.stringify(body) });
        applyConfig(Object.assign({}, state.cfg, { settings: r.settings }), true);
        this.ok("AI 设置已保存并立即生效。");
        if (a.test) {
          tcSys("测试连接中…");
          try {
            const t = await api("/api/settings/test", {
              method: "POST",
              body: JSON.stringify({ provider: Object.assign({ id: a.pid, base_url: a.base, model: a.model }, a.key ? { api_key: a.key } : {}) }),
            });
            this.ok(t.message || "连接成功");
          } catch (e) { this.err("测试失败：" + e.message); }
        }
      },
    });
  },
  async wizAllow() {
    const cfg = state.cfg || await api("/api/config");
    const cur = (cfg.settings.allowlist || []).slice();
    this.wzStart({
      tag: "ALLOW", title: "[SETTINGS] 授权白名单 · 当前 " + cur.length + " 项",
      steps: [
        {
          key: "act", q: "操作", type: "select", def: "add",
          options: [
            { v: "add", label: "追加目标（自动关联子域 + C 段旁站）" },
            { v: "replace", label: "整体替换" },
            { v: "del", label: "删除目标" },
            { v: "list", label: "只查看" },
          ],
        },
        {
          key: "items", q: "目标（多个用逗号/空格/换行分隔，如 127.0.0.1 example.com）",
          type: "text", when: (a) => a.act !== "list", def: "",
          validate: (v, a) => (a.act === "del" || v) ? "" : "请输入目标",
        },
      ],
      onDone: async (a) => {
        if (a.act === "list") { this.kv([["白名单", cur.join("、") || "(空)"]]); return; }
        const items = String(a.items || "").split(/[\s,，;；]+/).filter(Boolean);
        if (a.act === "add") {
          // 追加时默认自动关联全部子域与同 C 段旁站。
          try {
            const r = await expandAllowlist(items.join("\n"), { subdomains: true, c_segment: true });
            this.ok("智能添加完成：共 " + r.allowlist.length + " 项，新增 " + (r.added || []).length + " 项");
            if (r.added && r.added.length) tcSys("新增：" + r.added.join("、"));
            (r.warnings || []).forEach((w) => this.err("⚠ " + w));
            (r.blocked || []).forEach((b) => this.err("⛔ " + b.reason));
          } catch (e) { this.err("添加失败：" + e.message); }
          return;
        }
        let next = cur.slice();
        if (a.act === "replace") next = items;
        else if (a.act === "del") next = next.filter((x) => !items.includes(x));
        const r = await api("/api/allowlist", { method: "PUT", body: JSON.stringify({ items: next }) });
        state.cfg.settings.allowlist = r.allowlist;
        applyConfig(state.cfg, false);
        this.ok("白名单已保存：" + r.allowlist.length + " 项");
        tcSys(r.allowlist.join("、") || "(空)");
      },
    });
  },
  async cmdAllow(args) {
    if (!args.length) return this.wizAllow();
    const act = String(args[0]).toLowerCase();
    if (act === "list") {
      const cfg = state.cfg || await api("/api/config");
      this.kv([["白名单", (cfg.settings.allowlist || []).join("、") || "(空)"]]);
      return;
    }
    const rawItems = args.slice(1).join(" ").split(/[\s,，;；]+/).filter(Boolean);
    if (!rawItems.length) { this.err("用法：allow add <目标> [--no-sub] [--no-c] | allow del <目标> | allow list"); return; }
    const cfg = state.cfg || await api("/api/config");
    const cur = (cfg.settings.allowlist || []).slice();

    if (act === "add") {
      // 默认自动关联全部子域与同 C 段旁站；--no-sub / --no-c 可关闭。
      const flags = new Set(rawItems.filter((x) => x.startsWith("--")));
      const targets = rawItems.filter((x) => !x.startsWith("--"));
      if (!targets.length) { this.err("请提供目标，如 allow add example.com"); return; }
      try {
        const r = await expandAllowlist(targets.join("\n"), {
          subdomains: !flags.has("--no-sub"),
          c_segment: !flags.has("--no-c") && !flags.has("--no-expand-c"),
        });
        this.ok("白名单已更新：共 " + r.allowlist.length + " 项，本次新增 " + (r.added || []).length + " 项");
        if (r.added && r.added.length) tcSys("新增：" + r.added.join("、"));
        if (r.skipped && r.skipped.length) tcSys("已覆盖/已存在：" + r.skipped.join("、"));
        if (r.resolved && Object.keys(r.resolved).length) {
          tcSys("解析：" + Object.entries(r.resolved)
            .map(([h, ips]) => h + "→" + ips.join(",")).join("；"));
        }
        (r.warnings || []).forEach((w) => this.err("⚠ " + w));
        (r.notes || []).forEach((n) => tcSys(n));
        (r.blocked || []).forEach((b) => this.err("⛔ " + b.reason));
      } catch (e) { this.err("添加失败：" + e.message); }
      return;
    }

    const items = rawItems.filter((x) => !x.startsWith("--"));
    let next;
    if (act === "del" || act === "rm") next = cur.filter((x) => !items.includes(x));
    else { this.err("未知操作：" + act); return; }
    const r = await api("/api/allowlist", { method: "PUT", body: JSON.stringify({ items: next }) });
    state.cfg.settings.allowlist = r.allowlist;
    applyConfig(state.cfg, false);
    this.ok("白名单已保存：" + r.allowlist.length + " 项");
  },
  async wizScanPref() {
    const cfg = state.cfg || await api("/api/config");
    const sc = cfg.settings.scan || {};
    this.wzStart({
      tag: "SCANPREF", title: "[SETTINGS] 扫描偏好",
      steps: [
        {
          key: "depth", q: "默认档位", type: "select", def: sc.depth || "standard",
          options: [
            { v: "quick", label: "轻量（Top100 端口，最快）" },
            { v: "standard", label: "标准（Top1000 + 漏洞脚本）" },
            { v: "deep", label: "深度（全端口 -p- + 漏洞脚本，最久）" },
          ],
        },
        { key: "web_checks", q: "启用 Web 检查？", type: "confirm", def: sc.web_checks !== false },
        { key: "vuln_scripts", q: "启用漏洞脚本（nuclei/sqlmap 等）？", type: "confirm", def: !!sc.vuln_scripts },
        { key: "ai_summary", q: "启用 AI 总结？", type: "confirm", def: sc.ai_summary !== false },
      ],
      onDone: async (a) => {
        const scan = { depth: a.depth, web_checks: a.web_checks, vuln_scripts: a.vuln_scripts, ai_summary: a.ai_summary };
        const r = await api("/api/settings", { method: "PUT", body: JSON.stringify({ scan }) });
        state.cfg.settings.scan = r.settings.scan;
        syncScanControls(r.settings.scan);
        this.ok("扫描偏好已保存。");
      },
    });
  },
  async wizMail() {
    const n = await api("/api/notify/config");
    notifyData = n.notify || {};
    const m = notifyData.mail || {};
    this.wzStart({
      tag: "MAIL", title: "[SETTINGS] 邮件通知（SMTP）",
      steps: [
        { key: "enabled", q: "启用邮件通知？", type: "confirm", def: !!m.enabled },
        { key: "to", q: "收件邮箱（客户报告发送地址）", def: m.to || "", validate: (v, a) => (a.enabled && !v) ? "启用邮件时必须填写收件邮箱" : "" },
        { key: "cc", q: "抄送（可空）", def: m.cc || "", required: false },
        { key: "from_name", q: "发件人名称（可空）", def: m.from_name || "", required: false },
        { key: "subject_prefix", q: "邮件标题前缀（可空）", def: m.subject_prefix || "", required: false },
        { key: "host", q: "SMTP 服务器", def: m.smtp_host || "", validate: (v, a) => (a.enabled && !v) ? "启用邮件时必须填写 SMTP 服务器" : "" },
        { key: "port", q: "SMTP 端口", def: String(m.smtp_port || 587) },
        { key: "user", q: "SMTP 用户名", def: m.smtp_user || "", validate: (v, a) => (a.enabled && !v) ? "启用邮件时必须填写 SMTP 用户名" : "" },
        { key: "from", q: "发件邮箱", def: m.smtp_from || "", validate: (v, a) => (a.enabled && !v) ? "启用邮件时必须填写发件邮箱" : "" },
        { key: "pass", q: "SMTP 授权码/密码（留空不修改；环境变量优先）", type: "password", allowEmpty: true, def: "" },
        { key: "html", q: "附件包含 HTML 报告？", type: "confirm", def: m.attach_html !== false },
        { key: "md", q: "附件包含 Markdown 报告？", type: "confirm", def: m.attach_md !== false },
        { key: "auto", q: "报告生成后自动发送？", type: "confirm", def: n.auto_on_report !== false },
        { key: "test", q: "保存后发一封测试邮件？", type: "confirm", def: false },
      ],
      onDone: async (a) => {
        const mail = {
          enabled: a.enabled, to: a.to, cc: a.cc, from_name: a.from_name, subject_prefix: a.subject_prefix,
          attach_html: a.html, attach_md: a.md,
          smtp_host: a.host, smtp_port: Number(a.port) || 587, smtp_user: a.user, smtp_from: a.from, smtp_pass: a.pass,
        };
        const r = await api("/api/notify/config", { method: "PUT", body: JSON.stringify({ notify: { auto_on_report: a.auto, mail } }) });
        notifyData = r.notify || {};
        this.ok("邮件配置已保存。");
        if (a.test) {
          if (!a.to) { this.err("未填收件邮箱，无法测试。"); return; }
          try {
            const t = await api("/api/notify/test-mail", { method: "POST", body: JSON.stringify({ to: a.to }) });
            if (t.ok) this.ok("测试邮件已发送至 " + a.to);
            else this.err(t.detail || t.error || "发送失败");
          } catch (e) { this.err("测试失败：" + e.message); }
        }
      },
    });
  },
  async wizCall() {
    const n = await api("/api/notify/config");
    notifyData = n.notify || {};
    const c = notifyData.call || {};
    this.wzStart({
      tag: "CALL", title: "[SETTINGS] 电话通知（客户自建 SIP / PBX）",
      steps: [
        { key: "enabled", q: "启用电话通知？", type: "confirm", def: !!c.enabled },
        { key: "host", q: "SIP 服务器地址", def: c.sip_host || "", validate: (v, a) => (a.enabled && !v) ? "启用电话时必须填写 SIP 服务器" : "" },
        { key: "port", q: "SIP 端口", def: String(c.sip_port || 5060) },
        { key: "transport", q: "传输协议", type: "select", def: c.transport || "udp", options: [
          { v: "udp", label: "UDP" }, { v: "tcp", label: "TCP" }, { v: "tls", label: "TLS" }] },
        { key: "user", q: "SIP 用户名/分机", def: c.sip_user || "", validate: (v, a) => (a.enabled && !v) ? "启用电话时必须填写 SIP 用户名/分机" : "" },
        { key: "pass", q: "SIP 密码（留空不修改）", type: "password", allowEmpty: true, def: "" },
        { key: "caller_id", q: "主叫号码（可空）", def: c.caller_id || "", required: false },
        { key: "number", q: "被叫号码（客户手机/分机）", def: c.called_number || "", validate: (v, a) => (a.enabled && !v) ? "启用电话时必须填写被叫号码" : "" },
        { key: "register", q: "启动时注册到 SIP 服务器？", type: "confirm", def: c.register !== false },
        { key: "timeout", q: "呼叫超时秒数", def: String(c.call_timeout || 75) },
        { key: "voice", q: "TTS 音色（可空，用默认）", def: c.tts_voice || "", required: false },
        { key: "cluster", q: "TTS 集群（可空）", def: c.tts_cluster || "", required: false },
        { key: "speak", q: "播报文案（可空，用默认结论模板；直接回车跳过）", type: "text", def: "", required: false },
        { key: "auto", q: "报告生成后自动拨打？", type: "confirm", def: n.auto_on_report !== false },
        { key: "test", q: "保存后立即测试呼叫？（会真实拨打，最长约 2 分钟）", type: "confirm", def: false },
      ],
      onDone: async (a) => {
        const call = {
          enabled: a.enabled, sip_host: a.host, sip_port: Number(a.port) || 5060, transport: a.transport,
          sip_user: a.user, sip_pass: a.pass, caller_id: a.caller_id, called_number: a.number,
          register: a.register, call_timeout: Number(a.timeout) || 75,
          tts_voice: a.voice, tts_cluster: a.cluster, speak_text: a.speak || "",
        };
        const r = await api("/api/notify/config", { method: "PUT", body: JSON.stringify({ notify: { auto_on_report: a.auto, call } }) });
        notifyData = r.notify || {};
        this.ok("电话配置已保存。");
        if (a.test) {
          if (!a.host || !a.number) { this.err("请先填写 SIP 服务器与被叫号码。"); return; }
          tcSys("正在呼叫，最长约 2 分钟…");
          try {
            const t = await api("/api/notify/test-call", { method: "POST", body: "{}" });
            if (t.ok) this.ok("测试呼叫已接通并播放语音。");
            else this.err(t.detail || t.error || "呼叫失败");
          } catch (e) { this.err("测试呼叫失败：" + e.message); }
        }
      },
    });
  },
  async cmdUpdate(args) {
    if (args[0] === "now" || args[0] === "force") return this.runUpdate(args[0] === "force");
    if (args[0] === "backups" || args[0] === "rollback") return this.updateBackups(args[1]);
    this.section("UPDATE", "系统更新");
    let st = null;
    try { st = await api("/api/update/status"); } catch { /* 重启窗口 */ }
    const d = await api("/api/update/check").catch((e) => ({ ok: false, error: e.message }));
    this._upAhead = !!(d && d.ahead);
    if (!d.ok) {
      this.err("更新源不可用：" + (d.error || "未知错误"));
    } else {
      this.kv([
        ["当前版本", d.current || "-"],
        ["线上最新版本", d.latest || "-"],
        ["发布时间", d.released_at || "-"],
      ]);
      if (d.notes) tcSys("线上更新说明：" + d.notes);
      if (d.mode === "files" && d.file_count) {
        tcSys("增量通道：共 " + d.file_count + " 个程序文件"
          + (d.has_update ? "，本次仅下载 " + (d.changed_count || 0) + " 个变更文件"
            + (d.changed_bytes ? "（约 " + fmtSize(d.changed_bytes) + "）" : "") : "，本地已与清单一致") + "。");
      }
      tcSys(d.has_update ? "有新版本 " + d.latest + "，输入 update now 更新（约 10 秒自动重启）。"
        : d.ahead ? "本地版本 " + d.current + " 高于线上 " + d.latest + "，是尚未发布的开发版，无需更新；该版本发布后其他客户端才会收到。"
        : (d.same_version ? "已是最新版本。" : "暂无更新。"));
    }
    if (st && st.running) tcSys("更新正在进行：" + (st.message || "") + "（" + (st.percent || 0) + "%）");
    this.setChips([
      { t: "检查更新", cmd: "update" },
      { t: "立即更新", cmd: "update now" },
      { t: "强制重装", cmd: "update force" },
      { t: "备份/回滚", cmd: "update backups" },
    ]);
  },
  runUpdate(force) {
    const aheadWarn = force && this._upAhead
      ? "警告：线上版本比本地旧，强制重装会把当前版本降级覆盖为线上版本（本地未发布的改动会被替换，可先用备份回滚）。确定继续？"
      : null;
    this.confirm("系统更新", aheadWarn || (force
      ? "将重新下载并校验安装站点上的最新程序文件（即使版本号相同），确定继续？"
      : "确定立即更新？更新期间服务自动重启约 10 秒，任务数据与配置不受影响。"), async () => {
      try { await api("/api/update/run", { method: "POST", body: JSON.stringify({ force }) }); }
      catch (e) { this.err("启动更新失败：" + e.message); return; }
      tcSys("更新已开始，请勿关闭页面…");
      let last = "";
      const timer = setInterval(async () => {
        let s = null;
        try { s = await api("/api/update/status"); } catch { return; }
        if (s.message && s.message !== last) {
          last = s.message;
          tcSys("[更新] " + s.message + (s.percent != null ? "（" + s.percent + "%）" : ""));
        }
        if (!s.running) {
          clearInterval(timer);
          const last2 = s.last || s;
          if (last2 && last2.ok === false) this.err("更新失败：" + (last2.error || "未知错误"));
          else { this.ok("更新完成，3 秒后刷新页面…"); setTimeout(() => location.reload(), 3000); }
        }
      }, 1500);
    });
  },
  async updateBackups(name) {
    if (name) return this.rollback(name);
    let d;
    try { d = await api("/api/update/backups"); }
    catch (e) { this.err("备份列表加载失败：" + e.message); return; }
    const backups = d.backups || [];
    this.section("UPDATE / BACKUPS", "本地备份 · 回滚后服务自动重启");
    if (!backups.length) tcSys("暂无备份。");
    backups.forEach((b, i) => {
      this.row2({
        n: i + 1, title: b.name, meta: fmtSize(b.size) + " · " + fmtTime(b.mtime),
        actions: [{ label: "回滚", primary: true, onClick: () => this.rollback(b.name) }],
      });
    });
    this.setPick(backups, (b) => this.rollback(b.name));
    const hist = d.history || [];
    if (hist.length) {
      tcSys("最近更新记录：");
      hist.slice(0, 6).forEach((x) => {
        tcSys((x.ok ? "✓ " : "✗ ") + (x.action === "rollback" ? "回滚到 " + (x.to || x.backup || "") : "更新 " + (x.from || "") + " → " + (x.to || "")) + " · " + fmtTime(x.ts), x.ok ? "tc-ok" : "tc-err");
      });
    }
    this.setChips([{ t: "返回更新", cmd: "update" }, { t: "检查更新", cmd: "update" }]);
  },
  rollback(name) {
    this.confirm("回滚备份", "确定回滚到备份 " + name + "？当前版本会先自动备份，回滚后服务自动重启。", async () => {
      try {
        await api("/api/update/rollback", { method: "POST", body: JSON.stringify({ backup: name }) });
        tcSys("回滚已开始，服务将自动重启…");
        setTimeout(() => location.reload(), 8000);
      } catch (e) { this.err("回滚失败：" + e.message); }
    });
  },
  wizFeedback() {
    this.wzStart({
      tag: "FEEDBACK", title: "[FEEDBACK] 意见反馈（提交到站长后台）",
      steps: [
        { key: "kind", q: "反馈类型", type: "select", def: "bug", options: [
          { v: "bug", label: "缺陷 / Bug" }, { v: "idea", label: "功能建议" }, { v: "other", label: "其他" }] },
        { key: "content", q: "反馈内容（至少 10 字；多行可逐行输入，单独一行 .end 结束）", type: "multiline" },
        { key: "contact", q: "联系方式（可空：邮箱 / 微信 / 电话）", def: "", required: false },
      ],
      onDone: async (a) => {
        if (!a.content || a.content.trim().length < 10) throw new Error("反馈内容至少 10 个字");
        if (a.content.length > 2000) throw new Error("反馈内容最多 2000 字");
        const data = await api("/api/feedback", {
          method: "POST",
          body: JSON.stringify({ kind: a.kind, content: a.content.trim(), contact: a.contact || "" }),
        });
        if (data && data.ok) this.ok(data.id ? "提交成功，反馈编号 " + data.id + "，站长会尽快处理。" : "提交成功，感谢你的反馈！");
        else throw new Error((data && data.error) || "提交失败，请稍后再试");
      },
    });
  },
  async wizPasswd() {
    const st = await api("/api/auth/status").catch(() => ({ configured: false }));
    if (!st.configured) { this.wizSetupPasswd(); return; }
    const idle = (() => { try { return localStorage.getItem("pt_idle_lock_min") || "30"; } catch { return "30"; } })();
    const idleLabel = { "15": "15 分钟", "30": "30 分钟", "60": "60 分钟", "0": "关闭" }[idle] || (idle + " 分钟");
    this.wzStart({
      tag: "SEC", title: "[SECURITY] 锁屏 / 密码 / 登录",
      steps: [{
        key: "act", q: "选择要执行的操作", type: "select", def: "change",
        options: [
          { v: "change", label: "修改登录密码" },
          { v: "idle", label: "闲置自动锁屏（当前：" + idleLabel + "）" },
          { v: "lock", label: "立即锁屏（大字时钟，输密码解锁）" },
          { v: "logout", label: "退出登录（回到登录门）" },
        ],
      }],
      onDone: async (a) => {
        if (a.act === "change") return this.wizChangePasswd();
        if (a.act === "idle") return this.wizIdleLock();
        if (a.act === "lock") { Lock.request(); this.ok("已锁屏，输入密码即可解锁。"); return; }
        if (a.act === "logout") { this.ok("已退出登录。"); return Lock.logout(); }
      },
    });
  },
  wizSetupPasswd() {
    this.wzStart({
      tag: "PASSWD", title: "[SECURITY] 首次设置锁屏密码",
      steps: [
        { key: "n1", q: "设置密码（至少 6 位）", type: "password", validate: (v) => v.length >= 6 ? "" : "密码至少 6 位" },
        { key: "n2", q: "确认密码", type: "password", validate: (v, a) => v === a.n1 ? "" : "两次输入不一致" },
      ],
      onDone: async (a) => {
        await api("/api/auth/setup", { method: "POST", body: JSON.stringify({ password: a.n1 }) });
        Lock.configured = true;
        Lock.authed = true;
        this.ok("锁屏密码已设置。");
      },
    });
  },
  wizChangePasswd() {
    this.wzStart({
      tag: "PASSWD", title: "[SECURITY] 修改登录密码",
      steps: [
        { key: "old", q: "原密码", type: "password", allowEmpty: false },
        { key: "n1", q: "新密码（至少 6 位）", type: "password", validate: (v) => v.length >= 6 ? "" : "新密码至少 6 位" },
        { key: "n2", q: "确认新密码", type: "password", validate: (v, a) => v === a.n1 ? "" : "两次输入的新密码不一致" },
      ],
      onDone: async (a) => {
        await api("/api/auth/change", { method: "POST", body: JSON.stringify({ old_password: a.old, new_password: a.n1 }) });
        this.ok("登录密码已修改，其他标签页需重新登录。");
      },
    });
  },
  wizIdleLock() {
    const cur = (() => { try { return localStorage.getItem("pt_idle_lock_min") || "30"; } catch { return "30"; } })();
    this.wzStart({
      tag: "SEC", title: "[SECURITY] 闲置自动锁屏",
      steps: [{
        key: "min", q: "无操作多久后自动锁屏（扫描任务在服务端继续运行）", type: "select", def: cur,
        options: [
          { v: "15", label: "15 分钟无操作" },
          { v: "30", label: "30 分钟无操作" },
          { v: "60", label: "60 分钟无操作" },
          { v: "0", label: "关闭（仅手动锁屏）" },
        ],
      }],
      onDone: async (a) => {
        try { localStorage.setItem("pt_idle_lock_min", a.min); } catch { /* noop */ }
        this.ok(a.min === "0" ? "已关闭闲置自动锁屏。" : "已设置：无操作 " + a.min + " 分钟后自动锁屏。");
      },
    });
  },
};

function handleBuiltin(cmd) {
  if (typeof TCM !== "undefined" && TCM.handle(cmd)) return true;
  const low = cmd.toLowerCase();
  if (low === "clear" || low === "cls") { tcClearAll(); return true; }
  if (low === "menu" || low === "m") { printTcMenu("root"); return true; }
  if (low === "help" || low === "?") { tcSys(TERM_HELP); printTcMenu("root"); return true; }
  if (low === "clock" || low === "lock" || low === "screenlock") { Lock.request(); return true; }
  if (low === "logout" || low === "signout" || low === "退出登录") { Lock.logout(); return true; }
  if (low === "history") {
    tcSys(TC.history.map((c, i) => String(i + 1).padStart(3, " ") + "  " + c).join("\n") || "(空)");
    return true;
  }
  let m = cmd.match(/^scan\s+(.+)$/i);
  if (m) {
    // d33：带目标直接在终端启动，过程打印回终端，不弹扫描页。
    $("scan-url").value = m[1].trim();
    toast("已填入目标，开始自动渗透测试（默认打法，目标需在白名单内）。", "info", 5200);
    startAiScan();
    return true;
  }
  if (/^scan$/i.test(cmd)) { switchView("scan", { reset: true }); return true; }
  let am = cmd.match(/^ai(?:\s+(.+))?$/i);
  if (am) {
    if (am[1] && am[1].trim()) {
      $("scan-url").value = am[1].trim();
      startAiScan();
    } else {
      switchView("scan", { reset: true });
      toast("已打开「自动渗透测试」：填目标、选技能/专项预设后开始，过程会打印回终端。", "info", 4600);
    }
    return true;
  }
  if (/^brute(\s|$)/i.test(cmd)) { printTcMenu("brute"); return true; }
  return false;
}

function setTcRunningUI(run) {
  $("tc-stop").disabled = !run;
  $("tc-run").disabled = run;
  $("tc-state").textContent = run ? "执行中…" : "";
  try { updateTcPrompt(); } catch { /* 提示符尚未就绪时忽略 */ }
}

// d41：点左侧导航/编号菜单/胶囊等按钮后，焦点统一回到终端输入框。
// 内置命令在 tcExecute 内提前 return、不走 shell 的 finally 聚焦，故在此统一补焦。
function focusTcInput() {
  const inp = $("tc-input");
  if (!inp || inp.disabled) return;
  const lock = $("lock-overlay");
  if (lock && !lock.hidden && getComputedStyle(lock).display !== "none") return; // 锁屏时由密码框接管
  const ov = document.querySelector(".view.overlay-layer");
  const ae = document.activeElement;
  if (ov && ae && ov.contains(ae) && /^(INPUT|TEXTAREA|SELECT)$/.test(ae.tagName)) return; // 旧弹层表单不抢焦
  try { inp.focus({ preventScroll: true }); } catch { inp.focus(); }
}

async function tcExecute(raw) {
  const cmd = (raw || "").trim();
  if (!cmd) return;
  if (TC.running) {
    tcBlock("上一条命令仍在执行（顶栏有计时），可点「中断」或按 Ctrl+C；输出会实时滚动。");
    setTimeout(focusTcInput, 0);
    return;
  }

  const welcome = $("tc-welcome");
  if (welcome) welcome.remove();
  tcEcho(cmd);
  tcResetOut();

  if (TC.history[TC.history.length - 1] !== cmd) {
    TC.history.push(cmd);
    if (TC.history.length > 200) TC.history.shift();
    saveTcHist();
  }
  TC.histIdx = -1;
  TC.draft = "";

  if (handleBuiltin(cmd)) { setTimeout(focusTcInput, 0); return; }

  TC.running = true;
  TC.stopping = false;
  setTcRunningUI(true);
  const runT0 = Date.now();
  const fmtRun = (ms) => {
    const s = Math.floor(ms / 1000);
    return String(Math.floor(s / 60)).padStart(2, "0") + ":" + String(s % 60).padStart(2, "0");
  };
  const isApt = /apt(-get)?\s+(update|install)|dpkg\s+-i|aptitude/.test(cmd);
  const tickRun = () => {
    if (TC.stopping) return;
    const st = $("tc-state");
    if (st) {
      st.textContent = "执行中 " + fmtRun(Date.now() - runT0) +
        (isApt ? " · 安装中（下载/解包阶段可能数十秒无新行）" : " · 实时输出中，无输出多为扫描");
      st.title = isApt
        ? "apt 安装：软件源更新与包下载会逐行输出，dpkg 解包阶段可能数十秒无新行，属正常；可点「中断」或按 Ctrl+C"
        : "命令正在执行：输出会实时滚动；长时间没有新内容通常是工具在扫描或计算（如 whatweb -a 3 约 1–2 分钟），可点「中断」或按 Ctrl+C";
    }
  };
  tickRun();
  TC.runTimer = setInterval(tickRun, 1000);
  try {
    const resp = await fetch("/api/terminal/exec", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sid: TC.sid, command: cmd, cwd: TC.cwd }),
    });
    if (!resp.ok) {
      let msg = "HTTP " + resp.status;
      try { const j = await resp.json(); msg = j.error || msg; } catch { /* noop */ }
      if (resp.status === 401) { try { Lock.handleExpired(); } catch { /* noop */ } }
      tcBlock((resp.status === 403 ? "⛔ 安全拦截：" : "✗ ") + msg);
      return;
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    let endEv = null;

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        if (!line.trim()) continue;
        let ev;
        try { ev = JSON.parse(line); } catch { continue; }
        if (ev.type === "out") tcOut(ev.stream, ev.data);
        else if (ev.type === "end") endEv = ev;
        else if (ev.type === "error") tcBlock("✗ " + ev.error);
      }
    }

    if (endEv) {
      if (endEv.cwd) { TC.cwd = endEv.cwd; updateTcPrompt(); }
      const flags = [];
      if (endEv.killed) flags.push("KILLED");
      if (endEv.timed_out) flags.push("TIMEOUT");
      const rc = endEv.rc;
      tcMeta(`[exit=${rc}${endEv.duration != null ? " · " + endEv.duration + "s" : ""}` +
        `${flags.length ? " · " + flags.join("/") : ""}]`, rc !== 0 && !endEv.killed);
      if (/\bapt(-get)?\b/.test(cmd) && rc === 0) loadTools();
    } else {
      tcMeta("[连接已结束]");
    }
  } catch (e) {
    tcBlock("✗ 请求失败：" + e.message);
  } finally {
    if (TC.runTimer) { clearInterval(TC.runTimer); TC.runTimer = null; }
    TC.stopping = false;
    TC.running = false;
    setTcRunningUI(false);
    tcResetOut();
    $("tc-input").focus();
  }
}

async function tcStop() {
  // d33：AI 渗透任务在终端打印时，中断按钮走任务停止接口（终态事件会复位 UI）。
  if (state.scanRunning && state.scanTid) {
    $("tc-state").textContent = "正在停止 AI 任务…";
    try { await api("/api/tasks/" + state.scanTid + "/stop", { method: "POST" }); }
    catch { /* 停止尽力而为 */ }
    return;
  }
  if (!TC.running) return;
  TC.stopping = true;
  $("tc-state").textContent = "正在中断…";
  try { await api("/api/terminal/stop", { method: "POST", body: JSON.stringify({ sid: TC.sid }) }); }
  catch { /* 中断尽力而为 */ }
}

/* ---------------- 自动补全 ---------------- */
async function ensureTcCommands() {
  if (TC.commands) return TC.commands;
  try { TC.commands = await api("/api/terminal/commands"); }
  catch { TC.commands = { builtin: [], bins: [], packages: [], flags: {} }; }
  return TC.commands;
}

function localCandidates(word, pos, cmd) {
  const C = TC.commands || { builtin: [], bins: [], packages: [], flags: {} };
  const first = (cmd.trim().split(/\s+/)[0] || "").toLowerCase();
  let pool = [];
  let type = "cmd";
  if (pos === 0) {
    pool = [...new Set([...(C.builtin || []), ...(C.bins || [])])];
    type = "cmd";
  } else if (first === "apt" || first === "apt-get") {
    const toks = cmd.trim().split(/\s+/);
    if (toks.some((t) => ["install", "remove", "purge"].includes(t))) {
      pool = C.packages || []; type = "pkg";
    } else {
      pool = (C.flags && C.flags[first]) || ["update", "upgrade", "install", "remove", "search", "-y"];
      type = "flag";
    }
  } else {
    pool = (C.flags && C.flags[first]) || [];
    type = "flag";
  }
  const w = word.toLowerCase();
  return pool.filter((x) => String(x).toLowerCase().startsWith(w))
    .slice(0, 60).map((v) => ({ value: v, label: v, type }));
}

async function pathCandidates(word, cmd, pos) {
  if (pos === 0) return [];
  if (!(word.includes("/") || word.startsWith(".") || word.startsWith("~"))) return [];
  try {
    const r = await api("/api/terminal/complete?" + new URLSearchParams({
      cwd: TC.cwd, word, pos: String(pos), cmd,
    }).toString());
    return (r.items || []).map((it) => ({ ...it, type: it.type === "dir" ? "dir" : "file" }));
  } catch { return []; }
}

function closeComp() {
  const box = $("tc-completion");
  box.classList.remove("show");
  box.innerHTML = "";
  TC.comp.items = [];
  TC.comp.active = -1;
  TC.comp.open = false;
}

function renderComp(items) {
  const box = $("tc-completion");
  TC.comp.items = items;
  TC.comp.active = -1;
  TC.comp.open = items.length > 0;
  if (!items.length) { closeComp(); return; }
  box.innerHTML = items.slice(0, 12).map((it, i) =>
    `<div class="tc-comp-item" data-i="${i}">
       <span class="ci-label">${esc(it.label || it.value)}</span>
       <span class="ci-type">${TYPE_CN[it.type] || it.type || ""}</span>
     </div>`).join("");
  box.classList.add("show");
  box.querySelectorAll(".tc-comp-item").forEach((node) => {
    node.addEventListener("mousedown", (e) => {
      e.preventDefault();
      acceptComp(items[Number(node.dataset.i)]);
    });
  });
}

function setCompActive(i) {
  const items = TC.comp.items;
  if (!items.length) return;
  TC.comp.active = (i + items.length) % items.length;
  $$(".tc-comp-item", $("tc-completion")).forEach((n, idx) =>
    n.classList.toggle("active", idx === TC.comp.active));
  const act = $(".tc-comp-item.active", $("tc-completion"));
  if (act) act.scrollIntoView({ block: "nearest" });
}

function acceptComp(it) {
  const input = $("tc-input");
  if (it.type === "url") {
    input.value = it.value;
    closeComp();
    input.focus();
    const l = input.value.length;
    input.setSelectionRange(l, l);
    return;
  }
  const tokens = input.value.split(/\s+/);
  tokens[tokens.length - 1] = it.value;
  let nv = tokens.join(" ");
  if (it.type !== "dir" && !it.value.endsWith("/")) nv += " ";
  input.value = nv;
  closeComp();
  input.focus();
  input.setSelectionRange(nv.length, nv.length);
}

function refreshCompLocal() {
  const input = $("tc-input");
  const val = input.value;
  const tokens = val.split(/\s+/);
  const word = tokens[tokens.length - 1] || "";
  const pos = tokens.length - 1;
  const items = localCandidates(word, pos, val);
  if (items.length) renderComp(items.slice(0, 10));
  else closeComp();
}

async function onTab() {
  const input = $("tc-input");
  if (TC.pending) {
    const items = urlCandidates(input.value);
    if (items.length === 1) { acceptComp(items[0]); return; }
    if (items.length > 1) { renderComp(items); setCompActive(0); }
    return;
  }
  const val = input.value;
  const tokens = val.split(/\s+/);
  const word = tokens[tokens.length - 1] || "";
  const pos = tokens.length - 1;
  let items = localCandidates(word, pos, val);
  if (pos > 0 && (word.includes("/") || word.startsWith(".") || word.startsWith("~"))) {
    const paths = await pathCandidates(word, val, pos);
    const seen = new Set(items.map((i) => i.value));
    paths.forEach((p) => { if (!seen.has(p.value)) { items.push(p); seen.add(p.value); } });
  }
  if (items.length === 1) { acceptComp(items[0]); return; }
  if (items.length > 1) {
    const shown = items.slice(0, 60);
    const same = TC.comp.open && TC.comp.items.length === shown.length &&
      shown.every((it, i) => it.value === TC.comp.items[i].value);
    if (same) setCompActive(TC.comp.active + 1); // 连续 Tab 在候选间循环
    else { renderComp(shown); setCompActive(0); }
  }
}

function historyNav(dir) {
  const input = $("tc-input");
  if (!TC.history.length) return;
  if (dir === -1) {
    if (TC.histIdx === -1) { TC.draft = input.value; TC.histIdx = TC.history.length - 1; }
    else TC.histIdx = Math.max(0, TC.histIdx - 1);
    input.value = TC.history[TC.histIdx] || "";
  } else {
    if (TC.histIdx === -1) return;
    TC.histIdx++;
    if (TC.histIdx >= TC.history.length) { TC.histIdx = -1; input.value = TC.draft; }
    else input.value = TC.history[TC.histIdx];
  }
  const len = input.value.length;
  input.setSelectionRange(len, len);
}

function onTcKey(e) {
  const input = e.target;
  if (e.key === "Tab") { e.preventDefault(); onTab(); return; }
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    if (TC.comp.open && TC.comp.items.length) {
      e.preventDefault();
      setCompActive(TC.comp.active + (e.key === "ArrowDown" ? 1 : -1));
      return;
    }
    e.preventDefault();
    historyNav(e.key === "ArrowUp" ? -1 : 1);
    return;
  }
  if (e.key === "Enter") {
    e.preventDefault();
    submitTcInput();
    return;
  }
  if (e.key === "Escape") {
    if (typeof TCM !== "undefined" && TCM.wz) { TCM.wzCancel(); return; }
    if (TC.pending) cancelPending();
    else if (typeof TCM !== "undefined" && TCM.pick) TCM.clearPick();
    else closeComp();
    return;
  }
  if (e.ctrlKey && e.key.toLowerCase() === "l") { e.preventDefault(); tcClearAll(); return; }
  if (e.ctrlKey && e.key.toLowerCase() === "c") {
    if (input.selectionStart !== input.selectionEnd) return; // 有选中文字时允许复制
    if (TC.running) { e.preventDefault(); tcStop(); }
    else { input.value = ""; closeComp(); }
  }
}

/* ---------------- 编号菜单 / URL 补全 / 内联提交 ---------------- */
function hostOnly(v) {
  const s = String(v || "").trim();
  try { const u = new URL(/^https?:\/\//i.test(s) ? s : "http://" + s); return u.hostname || s; }
  catch { return s.replace(/^https?:\/\//i, "").split("/")[0]; }
}
function ensureScheme(v) {
  const s = String(v || "").trim();
  return /^https?:\/\//i.test(s) ? s : "http://" + s;
}
function dismissWelcome() { const w = $("tc-welcome"); if (w) w.remove(); }

function buildMenuEl(items, title) {
  const wrap = el("div", "tc-menu");
  if (title) wrap.appendChild(el("div", "tm-title-h", title));
  // d355：根菜单「设置」行也标“有新版本”，客户在首页就能看到该点哪一项。
  const _u = (typeof readUpdateDotCache === "function" && readUpdateDotCache()) || {};
  const updTag = _u.on && _u.latest ? "有新版本 " + _u.latest : "";
  items.forEach((it) => {
    const tag = it.cmd === "settings" ? updTag : "";
    const row = el("button", "tm-row" + (it.kind === "back" ? " tm-back" : "") + (tag ? " has-update" : ""));
    row.type = "button";
    row.innerHTML =
      `<span class="tm-n">[${it.n}]</span>` +
      `<span class="tm-name">${esc(it.name)}</span>` +
      `<span class="tm-desc">${esc(it.desc || "")}</span>` +
      `<span class="tm-cmd">${esc(it.cmd || "")}</span>` +
      (tag ? `<span class="tm-tag">${esc(tag)}</span>` : "");
    row.title = it.run || it.cmd || "";
    row.addEventListener("click", () => {
      selectMenuItem(it.n);
      // d42：点击后按钮可能被移除（子菜单重绘/清屏），统一补焦，保证能直接继续输序号。
      setTimeout(focusTcInput, 0);
    });
    wrap.appendChild(row);
  });
  return wrap;
}
function menuViewData(view) {
  if (view === "apt") {
    return { items: MENU_APT, title: "[APT] 安装 Kali 工具 · 点击或输序号，0 返回" };
  }
  if (view === "brute") {
    return { items: MENU_BRUTE, title: "[BRUTE] 弱口令爆破 12 专项 · 点击或输序号，0 返回" };
  }
  if (view === "ai") {
    return { items: MENU_AI, title: "[AI] 自动渗透测试 · 打法 / 爆破 / 向导 / 侦察工具 · 点击或输序号，0 返回" };
  }
  if (view === "intranet") {
    return { items: MENU_INTRANET, title: "[内网横向] 横向本体 / 流量嗅探 / ARP 劫持 · 点击或输序号，0 返回" };
  }
  return { items: MENU_ROOT, title: "[MENU] 常用操作 · 点击或输入序号回车" };
}
function renderTcMenuInto(box, view) {
  if (!box) return;
  const data = menuViewData(view);
  box.innerHTML = "";
  box.appendChild(buildMenuEl(data.items, data.title));
  TC.menuItems = data.items;
  TC.menuView = view === "apt" ? "apt" : view === "brute" ? "brute" : view === "ai" ? "ai" : view === "intranet" ? "intranet" : "root";
  if (typeof TCM !== "undefined" && TCM.clearPick) TCM.clearPick();
}
function printTcMenu(view) {
  // 「安装 Kali 工具」已合并进 Kali 工具库（tools），旧 apt 菜单视图统一重定向，避免出现第二个安装入口。
  if (view === "apt") { if (typeof TCM !== "undefined" && TCM.cmdTools) TCM.cmdTools(); return; }
  const flow = $("tc-flow") || $("tc-screen");
  if (!flow) return;
  const data = menuViewData(view);
  const box = el("div", "tc-menu-print");
  box.appendChild(buildMenuEl(data.items, data.title));
  flow.appendChild(box);
  TC.menuItems = data.items;
  TC.menuView = view === "apt" ? "apt" : view === "brute" ? "brute" : view === "ai" ? "ai" : view === "intranet" ? "intranet" : "root";
  // d42：编号子菜单（AI 打法/爆破/APT/返回）与 TCM 列表选择互斥，清掉残留 pick，避免数字被旧列表截走。
  if (typeof TCM !== "undefined" && TCM.clearPick) TCM.clearPick();
  tcScroll();
  // d42：鼠标点击菜单行后，被点按钮随重绘移除，焦点会掉到 body；统一把光标带回输入框。
  setTimeout(focusTcInput, 0);
}
function selectMenuItem(n) {
  const it = (TC.menuItems || []).find((x) => x.n === Number(n));
  if (!it) return;
  if (it.kind === "back") { dismissWelcome(); printTcMenu("root"); return; }
  if (it.kind === "apt") { dismissWelcome(); if (typeof TCM !== "undefined" && TCM.cmdTools) TCM.cmdTools(); else printTcMenu("root"); return; }
  if (it.kind === "brute") { dismissWelcome(); printTcMenu("brute"); return; }
  if (it.kind === "ai") { dismissWelcome(); printTcMenu("ai"); return; }
  if (it.kind === "submenu") { dismissWelcome(); printTcMenu(it.view || "root"); return; }
  if (it.kind === "menu") { tcClearAll(); return; }
  if (it.kind === "help") { tcExecute("help"); return; }
  if (it.kind === "view") { switchView(it.view); return; }
  if (it.kind === "url" || it.kind === "agent") { startUrlPending(it); return; }
  if (it.kind === "cmd") { tcExecute(it.run || it.cmd); }
  // d41：返回/子菜单等不走 tcExecute 的分支也把焦点带回输入框。
  setTimeout(focusTcInput, 0);
}
/* 内网横向专项：终端菜单[2]、左侧导航「内网」、命令 intranet [目标] 共用；无目标先进子菜单。
   d358：菜单[2] 变成「内网横向」子菜单（横向本体 / 流量嗅探 / ARP 劫持），命令 `intranet <目标>` 仍可直接开跑横向本体。 */
const INTRANET_PRESETS = ["intranet", "sniff", "arp-mitm"];
function intranetMenuItem(preset) {
  return (MENU_INTRANET || []).find((x) => x && x.kind === "agent" && x.agent && x.agent.preset === preset)
    || MENU_ROOT.find((x) => x && x.kind === "agent" && x.agent && x.agent.preset === preset);
}
function startIntranet(target) {
  const t = (target || "").trim();
  if (t) {
    const it = intranetMenuItem("intranet");
    if (!it) { tcBlock("未找到「内网横向渗透测试」专项配置（catalog 缺少 intranet 预设），请检查技能目录后刷新。"); return; }
    launchAiFromTerminal(it, t);
    return;
  }
  dismissWelcome();
  printTcMenu("intranet");
}
/* 嗅探 / ARP 劫持同样以入口主机为跳板，走同一条选主机流程。 */
function startIntranetModule(preset, target) {
  const it = intranetMenuItem(preset);
  if (!it) { tcBlock("未找到专项配置（catalog 缺少 " + preset + " 预设），请检查技能目录后刷新。"); return; }
  const t = (target || "").trim();
  if (t) launchAiFromTerminal(it, t);
  else startUrlPending(it);
}
function startUrlPending(it) {
  // 内网横向 / 嗅探 / ARP 劫持：先看维护列表库（VShell）有没有已确认主机，选一台作入口/跳板。
  if (it && it.agent && INTRANET_PRESETS.indexOf(it.agent.preset) >= 0) return startIntranetPick(it);
  return enterTargetPending(it);
}
function enterTargetPending(it) {
  dismissWelcome();
  TC.pending = it;
  updateTcPrompt();
  const input = $("tc-input");
  input.value = "";
  closeComp();
  input.focus();
  tcSys("▶ " + it.name + "：" + (it.def ? "直接回车用默认 " + it.def + "；" : "") + "可 Tab 补全，Esc 取消。");
}
/* 内网横向入口选择：列出维护列表库 active 主机，编号选择 / n 手动输入。 */
function startIntranetPick(it) {
  dismissWelcome();
  tcSys("▶ " + it.name + "：正在读取维护列表库（VShell）已确认主机…");
  api("/api/hosts?status=active").then((r) => {
    const hosts = r.hosts || [];
    if (!hosts.length) {
      tcSys("维护列表库还没有「已确认」主机。可先到左侧「主机」面板登记已拿下的跳板机；现在直接输入授权目标 IP / CIDR / 域名，或回车用默认。");
      enterTargetPending(it);
      return;
    }
    tcSys("检测到 " + hosts.length + " 台已确认主机，选择一台作为内网入口 / 跳板（也可直接输入 IP 或 CIDR 手动指定）：");
    hosts.forEach((h, i) => {
      const tgt = h.host || h.ws_url || h.shell_id || "-";
      const kind = (typeof HostUI !== "undefined" && HostUI.kindCn) ? HostUI.kindCn(h.kind) : h.kind;
      tcSys("  [" + (i + 1) + "] " + h.name + "  " + kind + "/" + (h.channel === "temp" ? "临时" : "正规") +
        "  " + tgt + (h.username ? "  " + h.username : "") + (h.customer ? "  · " + h.customer : ""));
    });
    tcSys("  [n] 手动输入目标/网段    [Esc] 取消");
    TC.pending = { tag: "入口主机", hostPick: true, pick: { it, hosts } };
    updateTcPrompt();
    const input = $("tc-input");
    input.value = "";
    closeComp();
    input.focus();
  }).catch((e) => {
    tcBlock("主机库读取失败（" + e.message + "），可直接输入目标。");
    enterTargetPending(it);
  });
}
function handleHostPick(v, pending) {
  const it = pending.pick.it;
  const hosts = pending.pick.hosts || [];
  const s = (v || "").trim();
  const input = $("tc-input");
  if (!s) {
    TC.pending = pending;
    updateTcPrompt();
    tcSys("请输入主机编号（1-" + hosts.length + "），或 n 手动输入。");
    if (input) input.focus();
    return;
  }
  if (/^(n|new|m|手动)$/i.test(s)) {
    TC.pending = null;
    updateTcPrompt();
    enterTargetPending(it);
    return;
  }
  const idx = /^\d+$/.test(s) ? parseInt(s, 10) - 1 : -1;
  if (idx >= 0 && idx < hosts.length) {
    const h = hosts[idx];
    TC.pending = null;
    updateTcPrompt();
    tcSys("▶ 已选择入口主机：" + h.name + "（" + (h.host || h.ws_url || h.shell_id) + "），启动" + (it.name || "专项") + "…");
    launchAiFromTerminal(it, buildIntranetTarget(h, it.agent && it.agent.preset));
    return;
  }
  TC.pending = null;
  updateTcPrompt();
  tcSys("▶ 按手动目标启动：" + s);
  launchAiFromTerminal(it, s);
}
function buildIntranetTarget(h, preset) {
  const p = preset || "intranet";
  const addr = h.host || h.ws_url || h.shell_id || "";
  const kind = (typeof HostUI !== "undefined" && HostUI.kindCn) ? HostUI.kindCn(h.kind) : h.kind;
  const parts = [
    "【内网横向·入口主机】host_id=" + h.id,
    "名称=" + h.name + "；类型=" + kind + "；通道=" + (h.channel === "temp" ? "临时" : "正规") + "；地址=" + addr,
  ];
  if (h.via) parts.push("跳板=" + h.via);
  if (h.port) parts.push("端口=" + h.port);
  if (h.username) parts.push("用户=" + h.username);
  if (h.customer) parts.push("客户=" + h.customer);
  if (p === "sniff") {
    parts.push("本次动作=流量嗅探 / 抓包取证：入口主机应位于目标所在二层广播域（双网卡/内网侧网卡），"
      + "优先用 host_exec 在该机抓包并落盘，限时限额，结束立即停止抓包并回收证据文件；"
      + "只解析授权目标相关会话，敏感内容只留摘要与哈希线索，不原文抄进客户报告。");
  } else if (p === "arp-mitm") {
    parts.push("本次动作=ARP 劫持 / 二层中间人：仅对授权目标与其网关做定向 ARP 欺骗，必须开启 IP 转发做双向中转保证不断网，"
      + "设抓包时长上限（默认 5 分钟，最长 15 分钟）与速率限制，结束必须用正确 ARP 值还原被欺骗主机的 ARP 表并核验连通性恢复；"
      + "禁止对生产核心、OT/医疗/打印等特殊网段做欺骗，禁止长期驻留；解析到的凭据原样记录来源与权限，报告写清影响与还原过程。");
  }
  parts.push("该主机是已入库的入口/跳板（AI 登记已自动激活），凭据由控制台加密保管；请优先用 host_exec 工具在该机本地执行内网发现与横向（不要索要明文密码），从其可达网段开始；授权范围以白名单或指定 CIDR 为准。");
  return parts.join("；");
}
function cancelPending() { TC.pending = null; updateTcPrompt(); closeComp(); }
/* 输入行末尾的手机主页式按钮：回到终端视图并恢复初始首页（站点 logo＋欢迎语＋根菜单＋快捷 chips）。 */
function goTcHome() {
  if (typeof switchView === "function") switchView("terminal");
  // tcClearAll 会清空输出、取消待输入、重渲染 welcome（含 logo 与根菜单）并聚焦输入框，
  // 避免只 append 菜单导致重复菜单、logo 被滚走和容器宽度错位。
  tcClearAll();
}
function submitPending() {
  const it = TC.pending;
  if (!it) return;
  const input = $("tc-input");
  const v = input.value.trim() || it.def || "";
  input.value = "";
  closeComp();
  if (it.hostPick) { handleHostPick(v, it); return; }
  TC.pending = null;
  updateTcPrompt();
  if (!v) return;
  if (it.kind === "agent") { launchAiFromTerminal(it, v); return; }
  tcExecute(it.build(v));
}
async function launchAiFromTerminal(it, target) {
  const a = it.agent || {};
  // d33：不弹扫描页，表单在后台就绪，startAiScan 会回到终端打印全过程。
  $("scan-url").value = target;
  try {
    await ensureAiCatalog();
    if (a.preset) {
      $("ai-preset").value = a.preset;
      updateAiPresetHint();
    } else {
      $("ai-preset").value = "";
      updateAiPresetHint();
    }
    if (a.tier) {
      state.aiTier = a.tier;
      $$("#ai-tier button").forEach((b) => b.classList.toggle("active", b.dataset.t === a.tier));
    }
    // d42：快捷打法每次按所选方案重置技能集，避免上一次向导勾选的技能残留；
    // allSkills 取技能库全量，preset 合并默认打法＋预设自带技能（与完整向导一致）。
    const skillSet = aiEnsureSet();
    skillSet.clear();
    if (a.allSkills) {
      try {
        await ensureAiCatalog();
        (state.aiCatalog?.groups || []).forEach((g) => g.items.forEach((i) => skillSet.add(i.id)));
      } catch { /* 目录加载失败时保留空集，后端按 preset/默认处理 */ }
    }
    if (Array.isArray(a.skills) && a.skills.length) a.skills.forEach((s) => skillSet.add(s));
    if (a.preset) {
      AI_DEFAULT_SKILLS.forEach((s) => skillSet.add(s));
      const p = findAiEntry(a.preset);
      (p && p.skills || []).forEach((s) => skillSet.add(s));
    }
    renderAiSkillList();
  } catch { /* 目录加载失败仍允许手动开始 */ }
  toast("已在终端启动 AI 技能挖洞，实时过程见下方输出。", "info", 4200);
  startAiScan();
}
function urlCandidates(word) {
  const allow = (state.cfg?.settings?.allowlist || []).slice();
  (state.tasks || []).forEach((t) => { if (t.target) allow.push(t.target); });
  TC.history.forEach((c) => {
    const m = String(c).match(/https?:\/\/[^\s]+/);
    if (m) allow.push(m[0]);
  });
  const uniq = [...new Set(allow.map((x) => String(x).trim()).filter(Boolean))];
  const w = String(word || "").trim().toLowerCase();
  return uniq.filter((x) => !w || x.toLowerCase().includes(w))
    .slice(0, 12).map((v) => ({ value: v, label: v, type: "url" }));
}
function refreshUrlList() {
  const dl = $("url-list");
  if (!dl) return;
  dl.innerHTML = urlCandidates("").map((v) => `<option value="${esc(v.value)}"></option>`).join("");
}
function refreshUrlComp() {
  const input = $("tc-input");
  const items = urlCandidates(input.value);
  if (items.length) renderComp(items); else closeComp();
}
function onTcInput() {
  if (TC.pending) refreshUrlComp();
  else refreshCompLocal();
}
function submitTcInput() {
  const input = $("tc-input");
  if (TC.comp.open && TC.comp.active >= 0) { acceptComp(TC.comp.items[TC.comp.active]); return; }
  // d34：交互式向导优先消费输入（含序号选项、y/n、密码、多行）。
  if (typeof TCM !== "undefined" && TCM.wz) {
    const wv = input.value;
    input.value = "";
    closeComp();
    TCM.submit(wv);
    return;
  }
  if (TC.pending) { submitPending(); return; }
  const v = input.value;
  const trimmed = v.trim();
  // d34：TCM 编号列表（任务/工具/报告/设置菜单）优先。
  if (typeof TCM !== "undefined" && TCM.pick && /^\d{1,2}$/.test(trimmed)) {
    const n = Number(trimmed);
    input.value = "";
    closeComp();
    TCM.pickDigit(n);
    return;
  }
  if (/^\d{1,2}$/.test(trimmed) && (TC.menuItems || []).some((it) => it.n === Number(trimmed))) {
    input.value = "";
    closeComp();
    selectMenuItem(Number(trimmed));
    return;
  }
  if (typeof TCM !== "undefined" && TCM.pick) TCM.clearPick();
  input.value = "";
  closeComp();
  tcExecute(v);
}
function renderWelcome() {
  const flow = $("tc-flow");
  if (!flow) return;
  let w = $("tc-welcome");
  if (!w) { w = el("div", "tc-welcome"); w.id = "tc-welcome"; flow.appendChild(w); }
  w.innerHTML =
    '<div class="tc-logo" id="tc-logo" title="点击换一个随机 logo"></div>' +
    '<div class="tc-welcome-text">' +
      '<div class="tc-intro">' +
        '<span class="dim">输入 </span>' +
        '<button type="button" class="tc-intro-cmd" data-cmd="status">status</button><span class="dim"> 看状态、</span>' +
        '<button type="button" class="tc-intro-cmd" data-cmd="scan">scan</button><span class="dim"> 开渗透向导、</span>' +
        '<button type="button" class="tc-intro-cmd" data-cmd="tools">tools</button><span class="dim"> 选 Kali 工具、</span>' +
        '<button type="button" class="tc-intro-cmd" data-cmd="help">help</button><span class="dim"> 看全部命令。</span>' +
      "</div>" +
      '<div class="tc-menu" id="tc-menu"></div>' +
      '<div class="tc-quick" id="tc-quick"></div>' +
    "</div>";
  renderTerminalLogo($("tc-logo"));
  // d355：终端欢迎区直接挂一条“有新版本 → 点这里升级”，客户不用自己猜红点在哪。
  const _u = readUpdateDotCache() || {};
  if (_u.on && _u.latest) ensureUpdateTip(_u.latest);
  renderTcMenuInto($("tc-menu"), "root");
  renderQuick();
}
function tcClearAll() {
  const flow = $("tc-flow");
  if (flow) flow.innerHTML = "";
  TC.pending = null;
  if (typeof TCM !== "undefined") {
    TCM.wz = null;
    TCM.pick = null;
    TCM.restoreInput();
    TCM.defaultChips();
  }
  updateTcPrompt();
  renderWelcome();
  const input = $("tc-input");
  if (input) { input.value = ""; closeComp(); input.focus(); }
}

/* ---------------- 左侧快捷命令 + 工具树 ---------------- */
function renderQuick() {
  const qc = $("tc-quick");
  const qg = $("quick-groups");
  if (qc) qc.innerHTML = "";
  if (qg) qg.innerHTML = "";
  if (qc) {
    WELCOME_CHIPS.forEach((it) => {
      const c = el("button", "tc-chip", it.label);
      c.type = "button"; c.title = it.cmd;
      c.addEventListener("click", () => tcExecute(it.cmd));
      qc.appendChild(c);
    });
  }
  QUICK_GROUPS.forEach((g) => {
    if (qg) {
      const gd = el("div", "quick-group");
      gd.appendChild(el("h6", "", g.title));
      const chips = el("div", "quick-chips");
      g.items.forEach((it) => {
        const b = el("button", "quick-chip", it.label);
        b.type = "button"; b.title = it.cmd;
        b.addEventListener("click", () => tcExecute(it.cmd));
        chips.appendChild(b);
      });
      gd.appendChild(chips);
      qg.appendChild(gd);
    }
  });
}

/* 左侧工具行悬停介绍：fixed 浮层挂到 body，避免被侧栏滚动区 / .side-cat overflow:hidden 裁切 */
let _sideTip = null;
let _sideTipBound = false;
function sideTipEl() {
  if (!_sideTip) {
    _sideTip = document.createElement("div");
    _sideTip.className = "pt-tip";
    _sideTip.setAttribute("role", "tooltip");
    _sideTip.style.display = "none";
    document.body.appendChild(_sideTip);
    if (!_sideTipBound) {
      _sideTipBound = true;
      window.addEventListener("scroll", sideTipHide, true);
      window.addEventListener("resize", sideTipHide);
      document.addEventListener("keydown", (e) => { if (e.key === "Escape") sideTipHide(); });
    }
  }
  return _sideTip;
}
function sideTipShow(t, ev) {
  const tip = sideTipEl();
  const installed = !!t.installed;
  tip.innerHTML =
    '<div class="pt-tip-h">' +
      '<span class="pt-tip-name"></span>' +
      '<span class="pt-tip-bin mono"></span>' +
      '<span class="pt-tip-state ' + (installed ? "ok" : "off") + '"></span>' +
    '</div>' +
    '<div class="pt-tip-desc"></div>' +
    '<div class="pt-tip-meta"><span>apt</span><span class="mono"></span></div>' +
    '<div class="pt-tip-foot">点击工具名查看示例命令 · 右侧按钮可' + (installed ? "运行示例" : "安装") + "</div>";
  tip.querySelector(".pt-tip-name").textContent = t.name || t.bin || "";
  tip.querySelector(".pt-tip-bin").textContent = t.bin || "";
  const state = tip.querySelector(".pt-tip-state");
  state.textContent = installed ? "已安装" : "未安装";
  tip.querySelector(".pt-tip-desc").textContent = t.desc || "暂无介绍";
  tip.querySelector(".pt-tip-meta .mono").textContent = t.pkg || t.bin || "";
  tip.style.display = "block";
  sideTipMove(ev);
}
function sideTipMove(ev) {
  const tip = _sideTip;
  if (!tip || tip.style.display === "none" || !ev) return;
  const gap = 16, pad = 10;
  const r = tip.getBoundingClientRect();
  let x = ev.clientX + gap;
  let y = ev.clientY + gap;
  if (x + r.width + pad > window.innerWidth) x = ev.clientX - r.width - gap;
  if (y + r.height + pad > window.innerHeight) y = ev.clientY - r.height - gap;
  if (x < pad) x = pad;
  if (y < pad) y = pad;
  tip.style.left = x + "px";
  tip.style.top = y + "px";
}
function sideTipHide() { if (_sideTip) _sideTip.style.display = "none"; }

function renderSideTools(cats, installed, total) {
  const box = $("side-tools");
  if (!box) return;
  if (total != null) {
    const cnt = $("side-tools-count");
    const bar = $("side-tools-bar");
    if (cnt) cnt.textContent = `${installed || 0}/${total}`;
    if (bar) bar.style.width = (total ? Math.round((installed || 0) / total * 100) : 0) + "%";
  }
  box.innerHTML = "";
  (cats || []).forEach((cat, idx) => {
    const on = cat.tools.filter((t) => t.installed).length;
    const item = el("div", "side-cat" + (idx === 0 ? " open" : ""));
    const head = el("button", "side-cat-head");
    head.type = "button";
    head.innerHTML =
      `<span class="side-cat-ico">${esc(cat.icon || "◈")}</span>` +
      `<span class="side-cat-name">${esc(cat.name)}</span>` +
      `<span class="side-cat-count">${on}/${cat.tools.length}</span>` +
      `<span class="side-cat-arrow">▶</span>`;
    head.addEventListener("click", () => item.classList.toggle("open"));

    const body = el("div", "side-cat-body");
    cat.tools.forEach((t) => {
      const row = el("div", "side-tool");
      row.innerHTML =
        `<span class="st-dot ${t.installed ? "on" : ""}"></span>` +
        `<span class="st-name">${esc(t.name)}</span>` +
        `<span class="st-bin">${esc(t.bin)}</span>`;
      const openExamples = () => {
        TCM.runNav("terminal");
        if (typeof closeSidebar === "function") closeSidebar();
        setTimeout(() => TCM.toolExamples(t), 60);
      };
      row.querySelector(".st-name").addEventListener("click", openExamples);
      const acts = el("span", "st-acts");
      if (t.installed) {
        const run = el("button", "st-btn run", "示例");
        run.type = "button";
        run.addEventListener("click", openExamples);
        acts.appendChild(run);
      } else {
        const ins = el("button", "st-btn install", "安装");
        ins.type = "button";
        ins.addEventListener("click", () => tcExecute(ptInstallCmd(t.pkg)));
        acts.appendChild(ins);
      }
      row.appendChild(acts);
      // 鼠标悬停整行弹出工具介绍（名称/二进制/简介/apt 包/安装状态），点击后收起。
      row.addEventListener("mouseenter", (e) => sideTipShow(t, e));
      row.addEventListener("mousemove", sideTipMove);
      row.addEventListener("mouseleave", sideTipHide);
      row.addEventListener("click", sideTipHide);
      body.appendChild(row);
    });
    item.append(head, body);
    box.appendChild(item);
  });
}

function initTerminal() {
  try {
    let sid = localStorage.getItem("pt_term_sid");
    if (!sid) {
      sid = "t-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
      localStorage.setItem("pt_term_sid", sid);
    }
    TC.sid = sid;
    TC.history = JSON.parse(localStorage.getItem("pt_term_hist") || "[]");
  } catch {
    TC.sid = "t-" + Math.random().toString(36).slice(2);
    TC.history = [];
  }

  renderQuick();
  updateTcPrompt();

  const input = $("tc-input");
  input.addEventListener("keydown", onTcKey);
  input.addEventListener("input", onTcInput);
  input.addEventListener("blur", () => setTimeout(closeComp, 160));
  $("tc-run").addEventListener("click", submitTcInput);
  $("tc-home").addEventListener("click", goTcHome);
  // 点击终端输出区空白处聚焦输入框（手机上点输出区也要能唤起键盘）；
  // 点链接/按钮/表单/快捷胶囊，或正在选择文本时不抢焦。
  $("tc-screen").addEventListener("click", (e) => {
    const t = e.target;
    if (!t || t.closest("a,button,input,textarea,select,label,.tc-chip,.tc-completion,.tc-intro-cmd")) return;
    const sel = window.getSelection && window.getSelection().toString();
    if (sel) return;
    const input = $("tc-input");
    if (input) {
      input.focus();
      if (typeof isMobileLayout === "function" && isMobileLayout()) {
        try { input.scrollIntoView({ block: "end", behavior: "smooth" }); } catch { /* noop */ }
      }
    }
  });
  $("tc-stop").addEventListener("click", tcStop);
  $("tc-clear").addEventListener("click", tcClearAll);
  $("tc-autoscroll").addEventListener("change", (e) => {
    TC.auto = e.target.checked;
    if (TC.auto) tcFollowBottom();
    updateTcJumpBtn();
  });
  $("tc-screen").addEventListener("scroll", () => {
    const s = $("tc-screen");
    const near = s.scrollHeight - s.scrollTop - s.clientHeight < 80;
    // 只有“用户主动向上滚动”才暂停跟随；程序滚底/高速追加时 scrollTop 只会增大，
    // 不会误判为上翻，从而避免输出一快就永久停止跟随。
    const upward = s.scrollTop < tcLastTop - 2;
    if (upward) TC.auto = false;
    else if (near) TC.auto = true; // 用户手动滚回底部：恢复跟随
    tcLastTop = s.scrollTop;
    const ac = $("tc-autoscroll"); if (ac) ac.checked = TC.auto;
    updateTcJumpBtn();
  });
  const jumpBtn = $("tc-jump-bottom");
  if (jumpBtn) jumpBtn.addEventListener("click", () => {
    TC.auto = true;
    const ac = $("tc-autoscroll"); if (ac) ac.checked = true;
    tcFollowBottom();
    const s = $("tc-screen"); if (s) tcLastTop = s.scrollTop;
    updateTcJumpBtn();
    setTimeout(focusTcInput, 0);
  });
  // d40：和 soojoy.net 一样，点终端输出区空白处即聚焦输入框（划词复制时不抢焦点）。
  $("tc-screen").addEventListener("click", (e) => {
    if (window.getSelection && String(window.getSelection() || "").length) return;
    if (e.target.closest("button,a,input,textarea,select,label,.tc-menu,.tc-chip,.tc-intro")) return;
    const inp = $("tc-input");
    if (inp && !inp.disabled) inp.focus();
  });
  // d40：欢迎引导句里的命令词点击直接执行；网址示例点击只填入，避免误触发扫描。
  $("tc-flow").addEventListener("click", (e) => {
    const cmdBtn = e.target.closest(".tc-intro-cmd[data-cmd]");
    if (cmdBtn) {
      e.preventDefault();
      const inp0 = $("tc-input");
      if (inp0) inp0.value = "";
      tcExecute(cmdBtn.dataset.cmd);
      // 内置命令（help/menu 等）在 tcExecute 内提前 return，不会走 finally 聚焦，这里补一次。
      setTimeout(() => { const i = $("tc-input"); if (i && !i.disabled) i.focus(); }, 0);
      return;
    }
    const fill = e.target.closest(".tc-intro-eg[data-fill]");
    if (fill) {
      const inp = $("tc-input");
      if (inp) { inp.value = fill.dataset.fill; closeComp(); inp.focus(); }
    }
  });
  // d40：首次进入页面自动聚焦光标（参考站打开即聚焦 #cmd）。
  setTimeout(() => { const inp = $("tc-input"); if (inp && !inp.disabled) inp.focus(); }, 200);
  window.addEventListener("load", () => setTimeout(() => {
    const inp = $("tc-input");
    if (inp && !inp.disabled) inp.focus();
  }, 300));
  const sr = $("side-tools-refresh");
  if (sr) sr.addEventListener("click", loadTools);
  const qt = $("side-quick-toggle");
  if (qt) qt.addEventListener("click", () => {
    const g = $("quick-groups");
    const hidden = g.style.display === "none";
    g.style.display = hidden ? "" : "none";
    qt.textContent = hidden ? "收起" : "展开";
  });

  // 命令目录在登录通过后再拉取（见 init），避免未登录时 /api/terminal/commands 401。
  if (typeof TCM !== "undefined") TCM.init();
}

document.addEventListener("DOMContentLoaded", init);

/* ================= AI 技能问答（只读）+ 自定义技能上传 ================= */
function askFmtSize(n) {
  n = Number(n) || 0;
  if (n >= 1048576) return (n / 1048576).toFixed(1) + " MB";
  if (n >= 1024) return (n / 1024).toFixed(1) + " KB";
  return n + " B";
}
function readFileAsBase64(file) {
  return new Promise((resolve, reject) => {
    const fr = new FileReader();
    fr.onload = () => {
      const s = String(fr.result || "");
      const i = s.indexOf(",");
      resolve(i >= 0 ? s.slice(i + 1) : s);
    };
    fr.onerror = () => reject(new Error("读取文件失败：" + file.name));
    fr.readAsDataURL(file);
  });
}
function openAskView() { renderOverlay("ask"); }
function initAskView() { AskUI.init(); }

/* ================= 维护列表 / 权限维持（d333） =================
   客户服务器/网站的运维通道台账：SSH/SFTP、Webshell、WinRM、反弹会话。
   AI 拿到权限经 register_access 自动写入 active 并可直接连接（d334 起免人工确认）。 */
function openHostsView() { renderOverlay("hosts"); }
function initHostsView() { HostUI.init(); }

const HostUI = {
  inited: false,
  filter: "active",
  hosts: [],
  audit: [],
  currentId: null,
  current: null,
  termBuf: {},
  termHist: [],
  histIdx: -1,
  fsPath: "/",
  fsItems: [],
  fsEditing: null,
  timer: null,
  editing: null,

  esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => (
      { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
    ));
  },
  kindCn(k) { return { ssh: "SSH", webshell: "Webshell", winrm: "WinRM", revshell: "反弹Shell" }[k] || k; },
  statusCn(s) { return { pending: "待确认", active: "已入库", archived: "已归档", cleaned: "已清理" }[s] || s; },
  fmtSize(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  },
  joinPath(dir, name) {
    if (dir === "/") return "/" + name;
    return dir.replace(/\/+$/, "") + "/" + name;
  },
  parentPath(p) {
    if (p === "/") return "/";
    const i = p.lastIndexOf("/");
    return i <= 0 ? "/" : p.slice(0, i);
  },

  init() {
    if (this.inited) { this.load(); return; }
    this.inited = true;
    this.bind();
    this.load();
    this.timer = setInterval(() => { if (state.view === "hosts") this.load({ silent: true }); }, 30000);
  },

  async load(opts = {}) {
    try {
      const r = await api("/api/hosts");
      this.hosts = r.hosts || [];
      this.audit = r.audit || [];
      this.renderBadge(r.pending_count || 0);
      this.renderList();
      $("host-stats").textContent = `共 ${r.total} 台 · 待确认 ${r.pending_count || 0}`;
      if (this.currentId) {
        this.current = this.hosts.find((h) => h.id === this.currentId) || null;
        if (this.current) this.renderHead();
        else { this.currentId = null; this.showEmpty(); }
      }
    } catch (e) {
      if (!opts.silent) toast("主机列表加载失败：" + e.message, "err");
    }
  },

  renderBadge(n) {
    const b = $("host-pending-badge");
    const t = $("host-tab-pending");
    b.hidden = !n; b.textContent = n;
    t.hidden = !n; t.textContent = n;
  },

  renderList() {
    const list = $("host-list");
    let arr = this.hosts;
    if (this.filter === "active") arr = arr.filter((h) => h.status === "active");
    else if (this.filter === "pending") arr = arr.filter((h) => h.status === "pending");
    if (!arr.length) {
      list.innerHTML = `<div class="host-empty-mini">${this.filter === "pending"
        ? "没有待确认通道。AI 拿到 SSH / Webshell / 反弹会话后会自动提交到这里。"
        : "暂无主机，点右上角「添加主机 / 通道」。"}</div>`;
      return;
    }
    list.innerHTML = arr.map((h) => {
      const target = h.host || h.ws_url || h.shell_id || "-";
      const dot = h.status === "pending" ? "warn" : (h.status === "active" ? "ok" : "dim");
      const actions = h.status === "pending"
        ? `<button type="button" class="btn mini primary" data-act="confirm" data-id="${h.id}">确认入库</button>
           <button type="button" class="btn mini danger" data-act="ignore" data-id="${h.id}">忽略</button>`
        : `<button type="button" class="btn mini" data-act="select" data-id="${h.id}">打开</button>`;
      return `<div class="host-item ${h.id === this.currentId ? "sel" : ""} ${h.status === "pending" ? "is-pending" : ""}" data-act="select" data-id="${h.id}">
        <div class="hi-top"><span class="hi-dot ${dot}"></span><b title="${this.esc(h.name)}">${this.esc(h.name)}</b>
          <span class="tag">${this.kindCn(h.kind)}</span>${h.channel === "temp" ? '<span class="tag tag-warn">临时</span>' : ""}${h.via ? '<span class="tag">经跳板</span>' : ""}</div>
        <div class="hi-target mono" title="${this.esc(target)}">${this.esc(target)}</div>
        <div class="hi-sub"><span>${this.esc(h.customer || "未填客户")}</span><span>${this.statusCn(h.status)}</span></div>
        <div class="hi-actions">${actions}</div>
      </div>`;
    }).join("");
  },

  select(id) {
    this.currentId = id;
    this.current = this.hosts.find((h) => h.id === id);
    if (!this.current) return;
    $("host-empty").hidden = true;
    $("host-pane").hidden = false;
    this.renderHead();
    this.renderInfo();
    this.renderAudit();
    this.switchTab("term");
    this.renderTerm();
    if (this.current.kind === "ssh") { this.fsPath = "/"; this.fsItems = []; this.loadFs("/"); }
    this.renderList();
  },

  showEmpty() {
    $("host-empty").hidden = false;
    $("host-pane").hidden = true;
  },

  renderHead() {
    const c = this.current;
    if (!c) return;
    $("hd-name").textContent = c.name;
    $("hd-kind").textContent = this.kindCn(c.kind);
    $("hd-channel").textContent = c.channel === "temp" ? "临时通道" : "正规运维";
    const st = $("hd-status");
    st.textContent = this.statusCn(c.status);
    st.className = "tag " + (c.status === "active" ? "tag-ok" : c.status === "pending" ? "tag-warn" : "tag-dim");
    const bits = [];
    if (c.customer) bits.push("客户：" + this.esc(c.customer));
    const target = c.host || c.ws_url || c.shell_id;
    if (target) bits.push("目标：" + this.esc(target));
    if (c.username) bits.push("用户：" + this.esc(c.username));
    if (c.last_test) bits.push("最近测试：" + this.esc(c.last_test) + (c.last_ok === true ? " ✓" : c.last_ok === false ? " ✗" : ""));
    $("hd-meta").innerHTML = bits.join("　·　");
    $("host-term-prompt").textContent =
      c.kind === "webshell" ? "webshell$" : c.kind === "ssh" ? `root@${c.host || "host"}:~$` : "$";
    this.renderRevBar();
  },

  termHint() {
    const k = this.current?.kind;
    if (k === "webshell") return "通过 Webshell 执行命令（PHP 命令型 / Eval 型），输出可能带页面噪音；可先执行 whoami、pwd。";
    if (k === "winrm") return "WinRM 内置执行暂未开放，请在「终端」用 evil-winrm / netexec 连接该主机；此处仅登记凭据与台账。";
    if (k === "revshell") return "反弹 Shell 会话请在「终端」的监听会话中交互；此处仅保存回连信息。";
    return "输入命令回车执行（如 whoami、ls -la /var/www、systemctl status nginx）；命令在客户主机上执行并写入审计。";
  },

  renderTerm() {
    const out = $("host-term-out");
    const buf = (this.termBuf[this.currentId] || []);
    if (!buf.length) { out.innerHTML = `<div class="ht-hint">${this.esc(this.termHint())}</div>`; return; }
    out.innerHTML = buf.map((b) =>
      `<div class="ht-cmd">$ ${this.esc(b.cmd)}</div>` +
      (b.out ? `<pre class="ht-out">${this.esc(b.out)}</pre>` : "") +
      (b.err ? `<pre class="ht-err">${this.esc(b.err)}</pre>` : "") +
      (typeof b.rc === "number" && b.rc !== 0 ? `<div class="ht-rc">exit ${b.rc}</div>` : "")
    ).join("");
    out.scrollTop = out.scrollHeight;
  },

  async runCmd() {
    const input = $("host-term-cmd");
    const cmd = input.value.trim();
    if (!cmd || !this.current || this.current.status !== "active") return;
    if (this.current.kind === "revshell") {
      toast("反弹 Shell 为回连会话：请用上方「反弹监听」查看回连日志 / 停止监听；交互命令请在任务数据流或 Kali 终端执行。", "warn", 5200);
      return;
    }
    input.value = "";
    this.termHist.push(cmd);
    this.histIdx = this.termHist.length;
    const id = this.currentId;
    const buf = this.termBuf[id] || (this.termBuf[id] = []);
    buf.push({ cmd, out: "执行中…", err: "", rc: null });
    this.renderTerm();
    try {
      const r = await api(`/api/hosts/${id}/exec`, {
        method: "POST", body: JSON.stringify({ cmd, timeout: 60 }),
      });
      const last = buf[buf.length - 1];
      last.out = r.out || "";
      last.err = r.err || "";
      last.rc = r.rc;
      if (!r.ok && !last.err) last.err = r.error || "执行失败";
    } catch (e) {
      const last = buf[buf.length - 1];
      last.out = ""; last.err = e.message; last.rc = -1;
    }
    this.renderTerm();
  },

  switchTab(t) {
    document.querySelectorAll(".hd-tabs .hdt").forEach((b) => b.classList.toggle("active", b.dataset.tab === t));
    document.querySelectorAll(".hd-tab").forEach((s) => { s.hidden = s.dataset.tab !== t; });
    if (t === "files" && this.current && this.current.kind === "ssh" && !this.fsItems.length) this.loadFs(this.fsPath);
  },

  async loadFs(path) {
    if (!this.current) return;
    if (this.current.kind !== "ssh") {
      $("fs-list").hidden = false;
      $("fs-editor").hidden = true;
      $("fs-list").innerHTML = `<div class="host-empty-mini">文件管理仅支持 SSH/SFTP 通道；Webshell 可先用「交互终端」的 ls / cat / echo 等命令操作。</div>`;
      return;
    }
    this.fsPath = path || "/";
    $("fs-cwd").textContent = this.fsPath;
    $("fs-editor").hidden = true;
    $("fs-list").hidden = false;
    const list = $("fs-list");
    list.innerHTML = `<div class="host-empty-mini">加载中…</div>`;
    try {
      const r = await api(`/api/hosts/${this.currentId}/fs/list?path=${encodeURIComponent(this.fsPath)}`);
      this.fsItems = r.items || [];
      this.renderFs();
    } catch (e) {
      list.innerHTML = `<div class="host-empty-mini err">${this.esc(e.message)}</div>`;
    }
  },

  renderFs() {
    const list = $("fs-list");
    if (!this.fsItems.length) { list.innerHTML = `<div class="host-empty-mini">空目录</div>`; return; }
    list.innerHTML = this.fsItems.map((it) => {
      const icon = it.is_dir ? "📁" : "📄";
      const sz = it.is_dir ? "" : this.fmtSize(it.size);
      return `<div class="fs-row" data-act="fs-open" data-path="${this.esc(it.name)}" data-dir="${it.is_dir ? 1 : 0}">
        <span class="fs-ico">${icon}</span>
        <span class="fs-name" title="${this.esc(it.name)}">${this.esc(it.name)}</span>
        <span class="fs-size">${sz}</span>
        <span class="fs-ops">
          <button type="button" class="btn mini" data-act="fs-rename" data-path="${this.esc(it.name)}" data-dir="${it.is_dir ? 1 : 0}">重命名</button>
          <button type="button" class="btn mini danger" data-act="fs-del" data-path="${this.esc(it.name)}" data-dir="${it.is_dir ? 1 : 0}">删除</button>
        </span>
      </div>`;
    }).join("");
  },

  async openFile(full) {
    $("fs-list").hidden = true;
    $("fs-editor").hidden = false;
    $("fs-edit-path").textContent = full;
    const ta = $("fs-content");
    ta.value = "加载中…";
    try {
      const r = await api(`/api/hosts/${this.currentId}/fs/read?path=${encodeURIComponent(full)}`);
      ta.value = r.content || "";
      this.fsEditing = full;
      if (r.truncated) toast("文件过大，仅显示前 2MB", "warn");
    } catch (e) {
      ta.value = "";
      toast("读取失败：" + e.message, "err");
      this.cancelEdit();
    }
  },

  cancelEdit() {
    $("fs-editor").hidden = true;
    $("fs-list").hidden = false;
    this.fsEditing = null;
  },

  async saveFile() {
    if (!this.fsEditing) return;
    const path = this.fsEditing;
    try {
      await api(`/api/hosts/${this.currentId}/fs/write`, {
        method: "POST", body: JSON.stringify({ path, content: $("fs-content").value }),
      });
      toast("已保存 " + path);
      const dir = this.parentPath(path);
      this.cancelEdit();
      this.loadFs(dir);
    } catch (e) { toast("保存失败：" + e.message, "err"); }
  },

  async fsDelete(full, isDir) {
    if (!confirm(`确认删除 ${full}${isDir ? "（目录需为空）" : ""}？\n该操作在客户主机上执行，不可恢复。`)) return;
    try {
      await api(`/api/hosts/${this.currentId}/fs/delete`, {
        method: "POST", body: JSON.stringify({ path: full, is_dir: !!isDir }),
      });
      toast("已删除");
      this.loadFs(this.fsPath);
    } catch (e) { toast("删除失败：" + e.message, "err"); }
  },

  async fsRename(full) {
    const base = full.split("/").pop();
    const nv = prompt("新名称：", base);
    if (!nv || nv === base) return;
    const np = this.joinPath(this.parentPath(full), nv.trim());
    try {
      await api(`/api/hosts/${this.currentId}/fs/rename`, {
        method: "POST", body: JSON.stringify({ path: full, new_path: np }),
      });
      toast("已重命名");
      this.loadFs(this.fsPath);
    } catch (e) { toast("重命名失败：" + e.message, "err"); }
  },

  renderInfo() {
    const c = this.current;
    if (!c) return;
    const rows = [
      ["名称", c.name], ["客户 / 站点", c.customer || "—"],
      ["通道类型", this.kindCn(c.kind)],
      ["通道性质", c.channel === "temp" ? "临时通道（维护后需清理）" : "正规运维通道（客户授权）"],
      ["主机地址", c.host || "—"],
      ["跳板（via）", c.via ? c.via : "未设置（内网主机建议设置，host_exec 会经跳板隧道）"],
      ["端口", c.port || (c.kind === "ssh" ? 22 : c.kind === "winrm" ? 5985 : "—")],
      ["用户名", c.username || "—"],
      ["登录密码", c.has_password ? "已设置（加密存储，不回显）" : "未设置"],
      ["SSH 私钥", c.has_key ? "已设置（加密存储，不回显）" : "未设置"],
      ["Webshell URL", c.ws_url || "—"],
      ["参数 / 类型", c.ws_url ? `${c.ws_param || "cmd"} / ${c.ws_type || "php-cmd"}` : "—"],
      ["Webshell 口令", c.has_ws_pass ? "已设置（加密存储，不回显）" : "未设置"],
      ["反弹会话标识", c.shell_id || "—"],
      ["授权来源", c.auth_source === "ai" ? "AI 自动登记并激活（免人工确认，全程审计）" : "人工添加"],
      ["来源任务", c.source_task || "—"],
      ["到期 / 清理时间", c.expires_at || "未设置"],
      ["最近测试", (c.last_test || "—") + (c.last_ok === true ? " ✓ 成功" : c.last_ok === false ? " ✗ 失败" : "")],
      ["最近测试信息", c.last_info || "—"],
      ["创建 / 更新", `${c.created_at || "—"} / ${c.updated_at || "—"}`],
      ["标签", (c.tags || []).join("、") || "—"],
      ["备注 / 授权说明", c.notes || "—"],
      ["清理记录", c.cleanup_note || "—"],
    ];
    $("hd-info").innerHTML = `<table class="host-info-table"><tbody>${rows.map(([k, v]) =>
      `<tr><th>${this.esc(k)}</th><td>${this.esc(v)}</td></tr>`).join("")}</tbody></table>`;
  },

  renderAudit() {
    const rows = this.audit.filter((a) => a.host_id === this.currentId);
    $("hd-audit").innerHTML = rows.length
      ? `<table class="host-audit-table"><thead><tr><th>时间</th><th>来源</th><th>动作</th><th>详情</th></tr></thead><tbody>${rows.map((a) =>
        `<tr><td class="mono">${this.esc(a.ts)}</td><td>${this.esc(a.actor)}</td><td>${this.esc(a.action)}</td><td>${this.esc(a.detail)}</td></tr>`).join("")}</tbody></table>`
      : `<div class="host-empty-mini">该主机暂无审计记录。</div>`;
  },

  /* ---- d334：AI 自动登记事件实时刷新 + 反弹监听管理 + 外部跳转选中 ---- */
  onTaskEvent(ev) {
    if (!ev || !ev.type) return;
    if (ev.type !== "host.active" && ev.type !== "host.pending") return;
    if (!this.inited) { this.init(); return; }
    this.load({ silent: true }).then(() => {
      if (this.currentId && ev.data && ev.data.id === this.currentId) this.renderHead();
    }).catch(() => {});
  },

  revPort(c) {
    const p = parseInt(c && c.port, 10);
    if (p >= 1024 && p <= 65535) return p;
    const m = String((c && c.shell_id) || "").match(/(\d{4,5})/);
    return m ? m[1] : 4444;
  },

  renderRevBar() {
    const c = this.current;
    const bar = $("hd-revbar");
    if (!bar) return;
    if (!c || c.kind !== "revshell") { bar.hidden = true; return; }
    bar.hidden = false;
    $("hrb-port").value = this.revPort(c);
    $("hrb-lhost").value = c.rev_lhost || "";
    $("hrb-payload").value = c.rev_payload || "";
    const st = $("hrb-state");
    st.textContent = "未查询";
    st.className = "tag tag-dim";
    const log = $("hrb-log");
    log.hidden = true;
    log.textContent = "";
    this.revStatus(true);
  },

  async revStatus(silent) {
    const c = this.current;
    if (!c) return;
    const st = $("hrb-state");
    try {
      const r = await api(`/api/hosts/${c.id}/revstatus`);
      st.textContent = r.running ? "监听中" : "未运行";
      st.className = "tag " + (r.running ? "tag-ok" : "tag-dim");
      const log = $("hrb-log");
      if (r.output) { log.hidden = false; log.textContent = r.output; }
      if (r.rev_payload && !$("hrb-payload").value) $("hrb-payload").value = r.rev_payload;
      if (r.rev_lhost && !$("hrb-lhost").value) $("hrb-lhost").value = r.rev_lhost;
    } catch (e) {
      st.textContent = "查询失败";
      st.className = "tag tag-warn";
      if (!silent) toast("监听状态查询失败：" + e.message, "err");
    }
  },

  async revStop() {
    const c = this.current;
    if (!c) return;
    if (!confirm("停止 Kali 上该端口的反弹监听？\n\n仅关闭监听进程与日志；若目标仍有已建立的 shell，请在目标侧自行退出/清理，并轮换相关凭据。")) return;
    try {
      const r = await api(`/api/hosts/${c.id}/revstop`, { method: "POST" });
      toast("已停止监听：" + ((r.output || "").split("\n")[0] || "ok"));
      this.revStatus(true);
      this.load({ silent: true });
    } catch (e) { toast("停止失败：" + e.message, "err"); }
  },

  async revGen() {
    const c = this.current;
    if (!c) return;
    const lhost = $("hrb-lhost").value.trim();
    if (!lhost) { toast("请先填写 LHOST（目标可达的回调地址）", "warn"); return; }
    const btn = $("hrb-gen");
    btn.disabled = true;
    btn.textContent = "生成中…";
    try {
      const r = await api(`/api/hosts/${c.id}/revpayload`, {
        method: "POST", body: JSON.stringify({ lhost, shell: "auto" }),
      });
      $("hrb-payload").value = r.payload || "";
      toast("已生成 Payload");
    } catch (e) {
      toast("生成失败：" + e.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "生成 Payload";
    }
  },

  revCopy() {
    const ta = $("hrb-payload");
    const text = ta.value || "";
    if (!text) { toast("暂无可复制的 Payload", "warn"); return; }
    const done = () => toast("Payload 已复制");
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => {
        ta.select(); document.execCommand("copy"); done();
      });
    } else {
      ta.select(); document.execCommand("copy"); done();
    }
  },

  async openAndSelect(id) {
    if (!this.inited) this.init();
    await this.load({ silent: true });
    let h = this.hosts.find((x) => x.id === id);
    const tab = (f) => document.querySelectorAll(".host-list-tabs .hlt").forEach((b) =>
      b.classList.toggle("active", b.dataset.filter === f));
    if (!h) {
      this.filter = "all";
      tab("all");
      await this.load({ silent: true });
      h = this.hosts.find((x) => x.id === id);
    } else {
      this.filter = "active";
      tab("active");
    }
    if (h) this.select(id);
    else toast("已打开维护列表，但未找到该通道（可能已被删除）", "warn");
  },

  openModal(host) {
    this.editing = host || null;
    $("hm-title").textContent = host ? "编辑主机 / 通道" : "添加主机 / 通道";
    const v = host || {};
    $("hm-name").value = v.name || "";
    $("hm-customer").value = v.customer || "";
    $("hm-kind").value = v.kind || "ssh";
    $("hm-channel").value = v.channel || "regular";
    $("hm-host").value = v.host || "";
    $("hm-port").value = v.port || "";
    $("hm-username").value = v.username || "";
    $("hm-password").value = "";
    $("hm-key").value = "";
    $("hm-wsurl").value = v.ws_url || "";
    $("hm-wsparam").value = v.ws_param || "cmd";
    $("hm-wstype").value = v.ws_type || "php-cmd";
    $("hm-shellid").value = v.shell_id || "";
    $("hm-expires").value = (v.expires_at || "").slice(0, 10);
    $("hm-tags").value = (v.tags || []).join(",");
    $("hm-notes").value = v.notes || "";
    this.syncKindFields();
    $("host-modal").hidden = false;
  },

  closeModal() { $("host-modal").hidden = true; },

  syncKindFields() {
    const k = $("hm-kind").value;
    const isWs = k === "webshell", isSsh = k === "ssh", isRev = k === "revshell";
    $("hm-wsurl-wrap").hidden = !isWs;
    $("hm-wsparam-wrap").hidden = !isWs;
    $("hm-wstype-wrap").hidden = !isWs;
    $("hm-key-wrap").hidden = !isSsh;
    $("hm-shell-wrap").hidden = !isRev;
    $("hm-pw-wrap").hidden = isRev;
    $("hm-port").placeholder = k === "winrm" ? "5985 / 5986" : isSsh ? "22" : "可选";
  },

  async saveModal() {
    const k = $("hm-kind").value;
    const payload = {
      name: $("hm-name").value.trim(),
      customer: $("hm-customer").value.trim(),
      kind: k,
      channel: $("hm-channel").value,
      host: $("hm-host").value.trim(),
      port: $("hm-port").value ? Number($("hm-port").value) : null,
      username: $("hm-username").value.trim(),
      ws_url: $("hm-wsurl").value.trim(),
      ws_param: $("hm-wsparam").value.trim() || "cmd",
      ws_type: $("hm-wstype").value,
      shell_id: $("hm-shellid").value.trim(),
      expires_at: $("hm-expires").value || "",
      tags: $("hm-tags").value.split(/[,，]/).map((s) => s.trim()).filter(Boolean),
      notes: $("hm-notes").value.trim(),
    };
    const pw = $("hm-password").value;
    if (pw) payload.password = pw;
    const key = $("hm-key").value.trim();
    if (key) payload.private_key = key;
    try {
      let id;
      if (this.editing) {
        id = this.editing.id;
        await api(`/api/hosts/${id}`, { method: "PATCH", body: JSON.stringify(payload) });
        toast("已保存");
      } else {
        const r = await api("/api/hosts", { method: "POST", body: JSON.stringify(payload) });
        id = r.host.id;
        toast("已添加并入库");
      }
      this.closeModal();
      await this.load();
      this.select(id);
    } catch (e) { toast("保存失败：" + e.message, "err"); }
  },

  async confirm(id) {
    try {
      await api(`/api/hosts/${id}/confirm`, { method: "POST" });
      toast("已确认入库，现在可以连接");
      await this.load();
      this.select(id);
    } catch (e) { toast("确认失败：" + e.message, "err"); }
  },

  async remove(id, isIgnore) {
    const h = this.hosts.find((x) => x.id === id);
    if (!confirm((isIgnore ? "忽略并删除该待确认条目？" : "删除该主机登记？") +
      "\n\n仅删除控制台台账，不会删除目标上的 webshell/文件，也不会修改密码；临时通道请另行清理。")) return;
    try {
      await api(`/api/hosts/${id}`, { method: "DELETE" });
      if (this.currentId === id) { this.currentId = null; this.showEmpty(); }
      toast("已删除");
      this.load();
    } catch (e) { toast("删除失败：" + e.message, "err"); }
  },

  async test() {
    if (!this.current) return;
    const btn = $("hd-test");
    btn.disabled = true; btn.textContent = "测试中…";
    try {
      const r = await api(`/api/hosts/${this.currentId}/test`, { method: "POST" });
      toast((r.ok ? "连接成功：" : "连接失败：") + (r.info || ""), r.ok ? "ok" : "err", 6500);
      await this.load();
      this.renderHead();
      this.renderInfo();
    } catch (e) {
      toast("测试失败：" + e.message, "err");
    } finally {
      btn.disabled = false; btn.textContent = "测试连接";
    }
  },

  async markCleaned() {
    if (!this.current) return;
    if (!confirm("标记为「已清理」？\n\n这只更新台账状态；请确认已删除目标上的 webshell/临时文件、关闭监听，并轮换相关密码/密钥。")) return;
    try {
      await api(`/api/hosts/${this.currentId}/status`, {
        method: "POST", body: JSON.stringify({ status: "cleaned" }),
      });
      toast("已标记清理");
      await this.load();
      this.renderHead();
    } catch (e) { toast("操作失败：" + e.message, "err"); }
  },

  bind() {
    $("host-refresh").addEventListener("click", () => this.load());
    $("host-add").addEventListener("click", () => this.openModal(null));

    $("host-list").addEventListener("click", (e) => {
      const b = e.target.closest("[data-act]");
      if (!b) return;
      const { act, id } = b.dataset;
      if (act === "select") this.select(id);
      else if (act === "confirm") this.confirm(id);
      else if (act === "ignore") this.remove(id, true);
    });

    document.querySelector(".host-list-tabs").addEventListener("click", (e) => {
      const b = e.target.closest(".hlt");
      if (!b) return;
      this.filter = b.dataset.filter;
      document.querySelectorAll(".host-list-tabs .hlt").forEach((x) => x.classList.toggle("active", x === b));
      this.renderList();
    });

    document.querySelector(".hd-tabs").addEventListener("click", (e) => {
      const b = e.target.closest(".hdt");
      if (b) this.switchTab(b.dataset.tab);
    });

    $("hd-test").addEventListener("click", () => this.test());
    $("hd-edit").addEventListener("click", () => this.openModal(this.current));
    $("hd-clean").addEventListener("click", () => this.markCleaned());
    $("hd-del").addEventListener("click", () => this.remove(this.currentId, false));

    $("hrb-status").addEventListener("click", () => this.revStatus(false));
    $("hrb-stop").addEventListener("click", () => this.revStop());
    $("hrb-gen").addEventListener("click", () => this.revGen());
    $("hrb-copy").addEventListener("click", () => this.revCopy());

    $("host-term-run").addEventListener("click", () => this.runCmd());
    $("host-term-cmd").addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); this.runCmd(); }
      else if (e.key === "ArrowUp") {
        e.preventDefault();
        this.histIdx = Math.max(0, this.histIdx - 1);
        e.target.value = this.termHist[this.histIdx] || "";
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        this.histIdx = Math.min(this.termHist.length, this.histIdx + 1);
        e.target.value = this.termHist[this.histIdx] || "";
      }
    });

    $("fs-up").addEventListener("click", () => this.loadFs(this.parentPath(this.fsPath)));
    $("fs-refresh").addEventListener("click", () => this.loadFs(this.fsPath));
    $("fs-mkdir").addEventListener("click", async () => {
      const name = prompt("新目录名：");
      if (!name) return;
      try {
        await api(`/api/hosts/${this.currentId}/fs/mkdir`, {
          method: "POST", body: JSON.stringify({ path: this.joinPath(this.fsPath, name.trim()) }),
        });
        this.loadFs(this.fsPath);
      } catch (e) { toast("创建失败：" + e.message, "err"); }
    });
    $("fs-newfile").addEventListener("click", async () => {
      const name = prompt("新文件名：");
      if (!name) return;
      const full = this.joinPath(this.fsPath, name.trim());
      try {
        await api(`/api/hosts/${this.currentId}/fs/write`, {
          method: "POST", body: JSON.stringify({ path: full, content: "" }),
        });
        this.openFile(full);
      } catch (e) { toast("创建失败：" + e.message, "err"); }
    });
    $("fs-save").addEventListener("click", () => this.saveFile());
    $("fs-cancel").addEventListener("click", () => this.cancelEdit());
    $("fs-list").addEventListener("click", (e) => {
      const b = e.target.closest("[data-act]");
      if (!b) return;
      const act = b.dataset.act;
      const name = b.dataset.path;
      const isDir = b.dataset.dir === "1";
      const full = this.joinPath(this.fsPath, name);
      if (act === "fs-open") { if (isDir) this.loadFs(full); else this.openFile(full); }
      else if (act === "fs-del") this.fsDelete(full, isDir);
      else if (act === "fs-rename") this.fsRename(full);
    });

    $("hm-close").addEventListener("click", () => this.closeModal());
    $("hm-cancel").addEventListener("click", () => this.closeModal());
    $("hm-save").addEventListener("click", () => this.saveModal());
    $("hm-kind").addEventListener("change", () => this.syncKindFields());
    $("host-modal").addEventListener("click", (e) => { if (e.target.id === "host-modal") this.closeModal(); });
  },
};

const AskUI = {
  inited: false,
  busy: false,
  history: [],
  init() {
    if (this.inited) { this.refreshStats(); this.loadCustom(); return; }
    this.inited = true;
    this.msgs = $("ask-msgs");
    this.input = $("ask-input");
    $("ask-send").addEventListener("click", () => this.send());
    this.input.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); this.send(); }
    });
    $("ask-quick").addEventListener("click", (e) => {
      const b = e.target.closest("[data-q]");
      if (b) { this.input.value = b.dataset.q; this.send(); }
    });
    $("ask-upload-btn").addEventListener("click", () => $("ask-file").click());
    $("ask-file").addEventListener("change", (e) => this.onFiles(e.target.files));
    $("ask-custom-toggle").addEventListener("click", () => {
      const p = $("ask-custom-panel");
      p.hidden = !p.hidden;
      if (!p.hidden) this.loadCustom();
    });
    $("ask-custom-refresh").addEventListener("click", () => this.loadCustom());
    $("ask-custom-list").addEventListener("click", (e) => {
      const del = e.target.closest("[data-del]");
      if (del) this.remove(del.dataset.del);
    });
    // d359：自定义测试流程（AI 助手页直接建任务，按用户写的步骤执行）
    this.bindFlow();
    this.welcome();
    this.refreshStats();
    this.loadCustom();
  },
  /* ---------- d359 自定义测试流程 ---------- */
  bindFlow() {
    const tg = $("ask-flow-toggle");
    if (tg) {
      tg.addEventListener("click", () => {
        const body = $("ask-flow-body");
        body.hidden = !body.hidden;
        tg.textContent = body.hidden ? "展开" : "收起";
      });
    }
    const tpl = $("ask-flow-tpl");
    if (tpl) {
      tpl.addEventListener("click", (e) => {
        const b = e.target.closest("[data-tpl]");
        if (b) this.applyFlowTpl(b.dataset.tpl);
      });
    }
    const seg = $("ask-flow-tier");
    if (seg) {
      seg.addEventListener("click", (e) => {
        const b = e.target.closest("[data-t]");
        if (!b) return;
        state.askFlowTier = b.dataset.t;
        $$("#ask-flow-tier button").forEach((x) => x.classList.toggle("active", x === b));
      });
    }
    const run = $("ask-flow-run");
    if (run) run.addEventListener("click", () => this.runFlow());
  },
  applyFlowTpl(kind) {
    const t = $("ask-flow-text");
    if (!t) return;
    const tpls = {
      recon: "1) 存活探测与 DNS 解析（ping / nmap -sn）\n2) 常见端口与服务版本识别（nmap -sV 前 1000 端口）\n3) Web 指纹与目录/敏感文件扫描（whatweb、常见路径）\n4) 汇总开放服务与风险点，给出下一步建议与报告",
      web: "1) 先确认 Web 服务与指纹（响应头、首页、框架/中间件版本）\n2) 目录与备份文件枚举，找后台/上传/接口入口\n3) 按指纹优先验证 SQLi / XSS / SSRF / 文件上传 / 越权（每条漏洞给可复现请求包）\n4) 验证成功即固定 PoC 与证据，最后出报告与修复建议",
      brute: "1) 找出可登录入口（后台、SSH、FTP、数据库、Web 登录框）\n2) 先用小字典低速率验证弱口令（每服务限速，避免打挂业务）\n3) 命中后验证权限与可到达范围，记录明文凭据与来源\n4) 给出整改建议（改密、MFA、登录锁定、限速）并出报告",
      full: "1) 侦察：存活、端口、服务版本、Web 指纹\n2) 信息收集：目录/敏感文件/子域与旁站\n3) 漏洞验证：优先高影响（SQLi、上传、SSRF、越权、反序列化），每条给可复现请求包\n4) 弱口令与凭据复用（低速率、小字典）\n5) 利用与证据固定：命令执行、反弹 shell 复现、明文凭据与哈希\n6) 权限维持与维护列表登记（拿到通道必须入库）\n7) 输出中文总结与客户报告（风险评级、修复建议）",
      retest: "1) 读取历史报告里的漏洞清单与 PoC\n2) 逐条复测是否仍可利用或已修复，记录变化\n3) 对仍可利用项做进一步验证（影响面、可利用链）\n4) 输出复测结论与整改优先级",
    };
    t.value = tpls[kind] || tpls.full;
    t.focus();
  },
  async runFlow() {
    const target = ($("ask-flow-target").value || "").trim();
    const flow = ($("ask-flow-text").value || "").trim();
    if (!target) { toast("先填授权目标（域名 / IP / URL）", "warn"); return; }
    if (!flow) { toast("先在流程框里写步骤，或点一个模板填充", "warn"); return; }
    const btn = $("ask-flow-run");
    const old = btn.textContent;
    btn.disabled = true; btn.textContent = "正在启动…";
    try {
      // 1) 自动加白（子域 + 同 C 段旁站），失败不阻断但提示
      let added = [];
      try {
        const r = await api("/api/allowlist/expand", {
          method: "POST",
          body: JSON.stringify({ target, subdomains: true, c_segment: true, dry_run: false }),
        });
        const res = r.result || r;
        added = (res.added || []).map((x) => (typeof x === "string" ? x : (x.value || x.target || x.item || "")));
      } catch (e) {
        toast("白名单扩展失败（" + (e.message || "被拦截") + "），继续按原目标尝试", "warn", 5000);
      }
      const skills = (typeof AI_DEFAULT_SKILLS !== "undefined" && Array.isArray(AI_DEFAULT_SKILLS)) ? AI_DEFAULT_SKILLS : [];
      const prompt = "严格按下面这份人工指定的测试流程执行（这是用户自定义流程，优先于默认打法顺序；"
        + "某一步不适用就说明原因并明确跳过，不得省略步骤编号，也不得自行扩展流程之外的动作）：\n"
        + flow + "\n\n"
        + "硬性要求：每步先说明意图再执行；所有操作限定在授权白名单（含子域/同 C 段）内；"
        + "发现可利用点必须复现并固定证据（完整请求包/PoC、明文凭据、命令输出）；"
        + "结束输出中文总结（目标、开放服务、漏洞、凭据、利用结果）并生成客户报告。";
      const tier = state.askFlowTier || "standard";
      const chat = await api("/api/chat", {
        method: "POST",
        body: JSON.stringify({ target, prompt, skills, preset: "", tier }),
      });
      const tid = chat.task_id;
      if (!tid) { toast("启动失败：未返回任务编号", "err"); return; }
      toast("已按自定义流程启动任务 " + String(tid).slice(-6) + (added.length ? "（新加白 " + added.length + " 项）" : ""), "ok", 4200);
      // 回到终端看实时数据流（终端命令功能照旧可用）
      state.scanTid = tid;
      state.termTaskTid = tid;
      switchView("terminal", { reset: true });
      openStream(tid, tcScanTerm, scanHooks());
      TC.running = true;
      setTcRunningUI(true);
      $("tc-state").textContent = "自定义流程执行中…";
      setTimeout(focusTcInput, 320);
      loadTasks();
    } catch (e) {
      toast("启动失败：" + (e.message || "未知错误"), "err", 6000);
    } finally {
      btn.disabled = false; btn.textContent = old;
    }
  },
  welcome() {
    this.msgs.innerHTML = "";
    this.addMsg("ai", "你好，我是 SOOJOY.AI 助手。\n\n① 提问：我能检索并讲解本地安全技能库（攻防、PHP 代码审计、蓝队取证与应急等），这种模式只读、不执行命令。\n② 动手：展开上方「自定义测试流程」，填目标 + 按步骤写流程（或点模板），点执行就按你写的流程建任务，命令与证据全程可见。\n\n想先聊聊打法，可以直接问：SQL 注入有哪些打法、PHP 代码审计先看哪些点、shell 到手后怎么收集信息。");
  },
  addMsg(role, text, opts = {}) {
    const wrap = el("div", "ask-msg " + role + (opts.error ? " error" : ""));
    if (role === "ai") {
      const meta = el("div", "ask-meta");
      meta.textContent = opts.meta || "AI · 只读";
      wrap.appendChild(meta);
    }
    const bubble = el("div", "ask-bubble");
    bubble.textContent = text;
    wrap.appendChild(bubble);
    if (opts.sources && opts.sources.length) {
      const src = el("div", "ask-sources");
      opts.sources.forEach((s) => {
        const c = el("span", "ask-src");
        c.textContent = "📚 " + (s.title || s.name) + (s.category ? " · " + s.category : "");
        c.title = s.name || "";
        src.appendChild(c);
      });
      wrap.appendChild(src);
    }
    this.msgs.appendChild(wrap);
    this.msgs.scrollTop = this.msgs.scrollHeight;
    return bubble;
  },
  addTyping() {
    const wrap = el("div", "ask-msg ai");
    wrap.id = "ask-typing-row";
    const meta = el("div", "ask-meta");
    meta.textContent = "正在检索技能库并组织回答…";
    const bubble = el("div", "ask-bubble");
    bubble.innerHTML = '<span class="ask-typing"><i></i><i></i><i></i></span>';
    wrap.appendChild(meta);
    wrap.appendChild(bubble);
    this.msgs.appendChild(wrap);
    this.msgs.scrollTop = this.msgs.scrollHeight;
  },
  removeTyping() { const t = document.getElementById("ask-typing-row"); if (t) t.remove(); },
  async send() {
    if (this.busy) return;
    const q = (this.input.value || "").trim();
    if (!q) return;
    this.input.value = "";
    this.addMsg("user", q);
    const prior = this.history.slice();
    this.history.push({ role: "user", content: q });
    this.busy = true;
    $("ask-send").disabled = true;
    this.addTyping();
    const toolLabel = { search_skill_kb: "检索技能库", read_skill_kb: "读取技能全文" };
    try {
      const r = await api("/api/skill-kb/ask", {
        method: "POST",
        body: JSON.stringify({ message: q, history: prior }),
      });
      this.removeTyping();
      if (r.ok) {
        const meta = (r.tools && r.tools.length)
          ? "已调用：" + Array.from(new Set(r.tools)).map((t) => toolLabel[t] || t).join("、")
          : "AI · 只读";
        this.addMsg("ai", r.answer || "（模型未返回内容）", { sources: r.sources || [], meta });
        this.history.push({ role: "assistant", content: r.answer || "" });
        if (this.history.length > 20) this.history = this.history.slice(-20);
      } else {
        this.addMsg("ai", (r.error || "请求失败") + (r.hint ? "\n" + r.hint : ""), { error: true });
        this.history.pop();
      }
    } catch (e) {
      this.removeTyping();
      this.addMsg("ai", (e && e.message) || "网络错误，请稍后重试。", { error: true });
      this.history.pop();
    } finally {
      this.busy = false;
      $("ask-send").disabled = false;
      this.input.focus();
    }
  },
  async refreshStats() {
    const box = $("ask-stats");
    if (!box) return;
    try {
      const s = await api("/api/skill-kb/stats");
      if (!s.available) {
        box.textContent = "技能库未导入，可先上传技能";
      } else {
        box.textContent = `共 ${s.total} 个技能 · 攻防 ${s.offensive} · 自定义 ${s.custom || 0} · 只读检索`;
      }
      const cc = $("ask-custom-count");
      if (cc) { cc.hidden = !(s.custom > 0); cc.textContent = s.custom || 0; }
    } catch { box.textContent = ""; }
  },
  async loadCustom() {
    const list = $("ask-custom-list");
    if (!list) return;
    list.innerHTML = '<div class="ask-empty">加载中…</div>';
    try {
      const r = await api("/api/skill-kb/custom");
      const items = r.items || [];
      if (!items.length) {
        list.innerHTML = '<div class="ask-empty">还没有上传自定义技能。点右上角「＋ 上传技能」，支持 .zip 或单个 .md/.txt。</div>';
      } else {
        list.innerHTML = "";
        items.forEach((it) => {
          const row = el("div", "ask-custom-item");
          const name = el("span", "aci-name");
          name.textContent = it.title || it.name;
          name.title = it.name;
          const meta = el("span", "aci-meta");
          meta.textContent = `${it.files} 文件 · ${askFmtSize(it.size)}`;
          const del = el("button", "mini aci-del");
          del.type = "button";
          del.textContent = "删除";
          del.dataset.del = it.name;
          row.append(name, meta, del);
          list.appendChild(row);
        });
      }
      const cc = $("ask-custom-count");
      if (cc) { cc.hidden = !(r.total > 0); cc.textContent = r.total || 0; }
    } catch (e) {
      list.innerHTML = "";
      const d = el("div", "ask-empty");
      d.textContent = "加载失败：" + ((e && e.message) || e);
      list.appendChild(d);
    }
  },
  async remove(name) {
    if (!window.confirm("确定删除自定义技能「" + name + "」？此操作不可恢复（内置技能不受影响）。")) return;
    try {
      await api("/api/skill-kb/custom/delete", { method: "POST", body: JSON.stringify({ name }) });
      toast("已删除 " + name, "ok");
      this.loadCustom();
      this.refreshStats();
    } catch (e) {
      toast((e && e.message) || "删除失败", "err", 5000);
    }
  },
  async onFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    const max = 15 * 1024 * 1024;
    const payload = [];
    for (const f of files) {
      if (f.size > max) { toast("文件 " + f.name + " 超过 15MB，已跳过", "err", 5000); continue; }
      const b64 = await readFileAsBase64(f);
      payload.push({ filename: f.name, content_b64: b64 });
    }
    if (!payload.length) return;
    const btn = $("ask-upload-btn");
    const oldText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "上传中…";
    try {
      const r = await api("/api/skill-kb/upload", {
        method: "POST",
        body: JSON.stringify({ files: payload }),
      });
      toast(r.message || ("已导入 " + ((r.skills || []).length) + " 个技能"), "ok", 6000);
      this.refreshStats();
      this.loadCustom();
    } catch (e) {
      toast((e && e.message) || "上传失败", "err", 6000);
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
      const fi = $("ask-file");
      if (fi) fi.value = "";
    }
  },
};

/* ================= d334 首次安装向导（授权/密码/AI/邮件/白名单/模式） ================= */
const ONBOARD_STEPS = ["授权确认", "登录密码", "AI 模型", "邮件通知", "白名单/客户", "使用模式"];

const Onboard = {
  open: false, edit: false, needPassword: false, pane: 0,
  settings: null, providers: [], allowlist: [],
  providerId: "deepseek",
  aiTested: false, mailTested: false,
  pendingAdded: [], expanded: false,
  skipped: { ai: false, mail: false },
  mode: "expert", bound: false, saving: false,

  $(id) { return document.getElementById(id); },

  start(opts) {
    opts = opts || {};
    this.edit = false;
    this.needPassword = !!opts.needPassword;
    this.pane = 0;
    this.settings = null; this.providers = []; this.allowlist = [];
    this.aiTested = false; this.mailTested = false;
    this.pendingAdded = []; this.expanded = false;
    this.skipped = { ai: false, mail: false };
    this.mode = "expert";
    this.bind();
    this.$("ob-close").hidden = true;
    this.$("ob-finish").textContent = "进入控制台";
    this.openMask();
    // 密码设置前无会话，不能拉 /api/settings；密码成功后再 loadSettings。
    if (!this.needPassword || (typeof Lock !== "undefined" && Lock.authed)) {
      this.loadSettings().catch((e) => this.setStatus("ob-ai-status", "err", "配置加载失败：" + e.message));
    }
    this.showPane(0);
  },

  openEdit() {
    this.edit = true;
    this.needPassword = false;
    this.pane = 0;
    this.aiTested = true; this.mailTested = true; // 编辑模式不强制测试门槛
    this.pendingAdded = []; this.expanded = false;
    this.skipped = { ai: false, mail: false };
    this.bind();
    this.$("ob-close").hidden = false;
    this.$("ob-finish").textContent = "保存并关闭";
    this.openMask();
    this.loadSettings().catch((e) => toast("配置加载失败：" + e.message, "err"));
    this.showPane(0);
  },

  openMask() {
    this.$("onboard-mask").hidden = false;
    this.open = true;
    document.body.classList.add("modal-open");
  },
  closeMask() {
    this.$("onboard-mask").hidden = true;
    this.open = false;
    document.body.classList.remove("modal-open");
  },

  bind() {
    if (this.bound) return;
    this.bound = true;
    this.$("ob-next").addEventListener("click", () => this.onNext());
    this.$("ob-prev").addEventListener("click", () => this.prev());
    this.$("ob-finish").addEventListener("click", () => this.finish());
    this.$("ob-skip").addEventListener("click", () => this.skipCurrent());
    this.$("ob-close").addEventListener("click", () => this.closeMask());
    this.$("ob-test-ai").addEventListener("click", () => this.testAi());
    this.$("ob-test-mail").addEventListener("click", () => this.testMail());
    this.$("ob-expand").addEventListener("click", () => this.expandPreview());
    this.$("ob-providers").addEventListener("click", (e) => {
      const c = e.target.closest(".ob-pcard");
      if (c) this.selectProvider(c.dataset.pid);
    });
    document.querySelector(".ob-mode-grid").addEventListener("click", (e) => {
      const c = e.target.closest(".ob-mode-card");
      if (c) this.selectMode(c.dataset.mode);
    });
    ["ob-key", "ob-base", "ob-model"].forEach((id) => this.$(id).addEventListener("input", () => {
      this.aiTested = false;
      this.setStatus("ob-ai-status", "", "配置已修改，请重新测试连接");
    }));
    this.$("ob-pwd-old").addEventListener("keydown", (e) => { if (e.key === "Enter") this.$("ob-pwd1").focus(); });
    this.$("ob-pwd1").addEventListener("keydown", (e) => { if (e.key === "Enter") this.$("ob-pwd2").focus(); });
    this.$("ob-pwd2").addEventListener("keydown", (e) => { if (e.key === "Enter") this.onNext(); });
  },

  stepIndexes() { return [0, 1, 2, 3, 4, 5]; },

  renderSteps() {
    const box = this.$("ob-steps");
    box.innerHTML = "";
    this.stepIndexes().forEach((paneIdx, order) => {
      const d = document.createElement("div");
      d.className = "os" + (paneIdx === this.pane ? " active" : "") + (paneIdx < this.pane ? " done" : "");
      const n = document.createElement("span");
      n.className = "n"; n.textContent = String(order + 1);
      d.appendChild(n);
      d.appendChild(document.createTextNode(ONBOARD_STEPS[paneIdx]));
      box.appendChild(d);
    });
  },

  showPane(i) {
    this.pane = i;
    document.querySelectorAll(".ob-pane").forEach((p) => { p.hidden = Number(p.dataset.obp) !== i; });
    this.renderSteps();
    this.$("ob-prev").style.visibility = i === 0 ? "hidden" : "visible";
    this.$("ob-next").hidden = i === 5;
    this.$("ob-finish").hidden = i !== 5;
    this.$("ob-finish").textContent = this.edit ? "保存并关闭" : "进入控制台";
    const needSkip = !this.edit && ((i === 2 && !this.aiTested) || (i === 3 && !this.mailTested));
    this.$("ob-skip").hidden = !needSkip;
    if (i === 1) this.renderPwdStep();
    if (i === 2) this.renderProviders();
    if (i === 5) this.selectMode(this.mode);
  },

  go(i) {
    this.showPane(i);
  },
  prev() {
    this.showPane(Math.max(0, this.pane - 1));
  },

  // 密码步：未设置=必填首次设置；已设置=说明共用，可留空跳过或凭旧密码修改。
  renderPwdStep() {
    const configured = !!(typeof Lock !== "undefined" && Lock.configured);
    this.pwdConfigured = configured;
    const state = this.$("ob-pwd-state");
    const oldWrap = this.$("ob-pwd-old-wrap");
    const oldInput = this.$("ob-pwd-old");
    const p1 = this.$("ob-pwd1"), p2 = this.$("ob-pwd2");
    const l1 = this.$("ob-pwd1-l");
    const err = this.$("ob-pwd-err");
    if (err) err.textContent = "";
    [oldInput, p1, p2].forEach((el) => { if (el) el.value = ""; });
    if (configured) {
      state.hidden = false;
      state.className = "ob-pwd-state ok";
      state.innerHTML = "✅ 已设置登录密码，<b>登录控制台与锁屏解锁共用此密码</b>。不修改可直接点“下一步”；如需更换，请填写当前密码与新密码。";
      oldWrap.hidden = false;
      l1.textContent = "新密码（留空表示不修改；至少 6 位）";
      p1.placeholder = "留空保持原密码；填写则设为新密码";
      p2.placeholder = "再次输入新密码";
    } else {
      state.hidden = true;
      oldWrap.hidden = true;
      l1.textContent = "登录密码（至少 6 位）";
      p1.placeholder = "至少 6 位，建议字母 + 数字";
      p2.placeholder = "再次输入密码";
    }
    // 进入密码步即聚焦新密码框；向导的 Enter 跳转依赖焦点停留在输入框。
    setTimeout(() => { try { (p1 || this.$("ob-pwd1")).focus(); } catch { /* noop */ } }, 60);
  },

  setStatus(id, cls, msg) {
    const el = this.$(id);
    if (!el) return;
    el.className = "ob-test-status" + (cls ? " " + cls : "");
    el.textContent = msg || "";
  },

  async onNext() {
    const i = this.pane;
    if (i === 0) {
      if (!this.$("ob-agree").checked) { toast("请先阅读并勾选授权确认", "warn"); return; }
      this.go(1); return;
    }
    if (i === 1) {
      const ok = await this.submitPwd();
      if (ok) this.go(2);
      return;
    }
    if (i === 2) {
      if (!this.aiTested && !this.skipped.ai) {
        const ok = await this.testAi();
        if (!ok) { toast("AI 连接未通过，可修复后重试，或点左下角“稍后配置”继续", "warn", 5000); return; }
      }
      this.go(3); return;
    }
    if (i === 3) {
      if (!this.mailTested && !this.skipped.mail) {
        const ok = await this.testMail();
        if (!ok) { toast("测试邮件未成功，可检查收件地址 / SMTP，或点“稍后配置”继续", "warn", 5000); return; }
      }
      this.go(4); return;
    }
    if (i === 4) {
      const ok = await this.commitAllowOnLeave();
      if (ok) this.go(5);
      return;
    }
    if (i === 5) this.finish();
  },

  skipCurrent() {
    if (!window.confirm("该配置尚未完成或测试未通过。\n\n确定先继续吗？进入后可在“设置”中补全；补全前对应功能不可用。")) return;
    if (this.pane === 2) { this.skipped.ai = true; this.aiTested = true; toast("已跳过 AI 配置，可稍后在设置中补全", "warn"); this.go(3); }
    else if (this.pane === 3) { this.skipped.mail = true; this.mailTested = true; toast("已跳过邮件配置，可稍后在设置中补全", "warn"); this.go(4); }
  },

  async submitPwd() {
    const p1 = this.$("ob-pwd1").value, p2 = this.$("ob-pwd2").value;
    const oldP = this.$("ob-pwd-old").value;
    const err = this.$("ob-pwd-err");
    err.textContent = "";
    const configured = !!(typeof Lock !== "undefined" && Lock.configured);
    const btn = this.$("ob-next");
    const oldBtn = btn.textContent;
    btn.disabled = true;
    try {
      if (configured) {
        // 已设置：两个新密码框都留空 = 不修改，直接进入下一步。
        if (!p1 && !p2) {
          if (typeof Lock !== "undefined") { Lock.configured = true; Lock.authed = true; }
          return true;
        }
        if (!oldP) { err.textContent = "修改密码需填写当前密码；若不修改请清空新密码后点下一步"; return false; }
        if (p1.length < 6) { err.textContent = "新密码至少 6 位"; return false; }
        if (p1 !== p2) { err.textContent = "两次输入的新密码不一致"; return false; }
        if (oldP === p1) { err.textContent = "新密码不能与当前密码相同"; return false; }
        btn.textContent = "正在修改…";
        await api("/api/auth/change", {
          method: "POST",
          body: JSON.stringify({ old_password: oldP, new_password: p1 }),
        });
        if (typeof Lock !== "undefined") { Lock.configured = true; Lock.authed = true; }
        toast("登录密码已修改，登录与锁屏解锁同步生效", "ok");
      } else {
        if (p1.length < 6) { err.textContent = "密码至少 6 位"; return false; }
        if (p1 !== p2) { err.textContent = "两次输入的密码不一致"; return false; }
        btn.textContent = "正在设置…";
        await api("/api/auth/setup", { method: "POST", body: JSON.stringify({ password: p1 }) });
        if (typeof Lock !== "undefined") {
          Lock.configured = true; Lock.authed = true;
          try { Lock.close(true); } catch (e) { /* 锁屏放行失败不阻断向导 */ }
        }
        await this.loadSettings().catch(() => {});
        toast("密码设置成功，登录与锁屏使用同一密码", "ok");
      }
      return true;
    } catch (e) {
      err.textContent = e.message || "密码保存失败";
      return false;
    } finally {
      btn.disabled = false; btn.textContent = oldBtn;
    }
  },

  async loadSettings() {
    const r = await api("/api/settings");
    this.settings = r.settings || {};
    this.providers = r.providers || [];
    const s = this.settings;
    this.allowlist = Array.isArray(s.allowlist) ? s.allowlist.slice() : [];
    const pid = s.active_provider || "deepseek";
    this.providerId = pid;
    const pm = (s.providers && s.providers[pid]) || {};
    this.$("ob-base").value = pm.base_url || "";
    this.$("ob-model").value = pm.model || "";
    this.$("ob-key").value = "";
    this.$("ob-key").placeholder = pm.has_key ? ("已保存 " + (pm.key_tail || "***") + "，留空表示不修改") : "sk-...（请输入 API Key）";
    const n = s.notify || {}, m = n.mail || {};
    const DEFAULT_FROM = "SOOJOY.AI 渗透测试报告";
    this.$("ob-mail-to").value = m.to || "";
    const ccEl = this.$("ob-mail-cc");
    if (ccEl) ccEl.value = m.cc || "";
    // 旧内置发件人名视为未自定义，升级为新品牌名；用户自定义过的名称保留。
    this.$("ob-mail-fromname").value = (!m.from_name || m.from_name === "soojoy 安全报告") ? DEFAULT_FROM : m.from_name;
    this.$("ob-mail-auto").checked = n.auto_on_report !== false;
    this.$("ob-sm-host").value = m.smtp_host || "";
    this.$("ob-sm-port").value = m.smtp_port || 587;
    this.$("ob-sm-user").value = m.smtp_user || "";
    this.$("ob-sm-pass").value = "";
    this.$("ob-sm-from").value = m.smtp_from || "";
    const clientEl = this.$("ob-client");
    if (clientEl) clientEl.value = s.client_name || "";
    this.mode = s.ui_mode === "novice" ? "novice" : "expert";
    this.aiTested = !!s.configured;
    this.mailTested = !!m.to;
    this.renderProviders();
    this.selectMode(this.mode);
  },

  renderProviders() {
    const box = this.$("ob-providers");
    if (!box) return;
    box.innerHTML = "";
    (this.providers || []).forEach((p) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "provider-card ob-pcard" + (p.id === this.providerId ? " active" : "");
      b.dataset.pid = p.id;
      const name = document.createElement("b"); name.textContent = p.label || p.id;
      const sub = document.createElement("small");
      sub.textContent = (p.models && p.models.length) ? ("默认模型：" + p.models[0])
        : (p.base_url || p.hint || "");
      b.appendChild(name); b.appendChild(sub);
      box.appendChild(b);
    });
  },

  selectProvider(pid) {
    this.providerId = pid;
    this.renderProviders();
    const p = (this.providers || []).find((x) => x.id === pid);
    if (p) {
      if (p.base_url) this.$("ob-base").value = p.base_url;
      if (p.models && p.models.length) this.$("ob-model").value = p.models[0];
    }
    this.aiTested = false;
    if (pid === "workbuddy" && p && !p.base_url) {
      this.setStatus("ob-ai-status", "", "WorkBuddy 无统一推理地址：请填写 OpenAI 兼容网关 Base URL、模型名与 Key（也可直接用“自定义 OpenAI 兼容端点”）");
    } else {
      this.setStatus("ob-ai-status", "", "已切换服务商，请填写 Key 并测试");
    }
  },

  async testAi() {
    const key = this.$("ob-key").value.trim();
    const baseUrl = this.$("ob-base").value.trim();
    const model = this.$("ob-model").value.trim();
    if (!baseUrl) { this.setStatus("ob-ai-status", "err", "请先填写 Base URL（OpenAI 兼容接口地址）"); return false; }
    if (!model) { this.setStatus("ob-ai-status", "err", "请先填写模型名称"); return false; }
    const body = { provider: {
      id: this.providerId,
      base_url: baseUrl,
      model,
      api_key: key,
    } };
    this.setStatus("ob-ai-status", "run", "正在测试连接…");
    try {
      const r = await api("/api/settings/test", { method: "POST", body: JSON.stringify(body) });
      if (r.ok) { this.aiTested = true; this.setStatus("ob-ai-status", "ok", "✓ 连接成功：" + (r.message || "可用")); return true; }
      this.aiTested = false;
      this.setStatus("ob-ai-status", "err", "✗ " + (r.error || r.message || "连接失败"));
      return false;
    } catch (e) {
      this.aiTested = false;
      this.setStatus("ob-ai-status", "err", "✗ " + (e.message || "连接失败"));
      return false;
    }
  },

  collectMail() {
    const auto = this.$("ob-mail-auto").checked;
    return {
      auto_on_report: auto,
      mail: {
        enabled: auto,
        to: this.$("ob-mail-to").value.trim(),
        from_name: this.$("ob-mail-fromname").value.trim(),
        smtp_host: this.$("ob-sm-host").value.trim(),
        smtp_port: Number(this.$("ob-sm-port").value) || 587,
        smtp_user: this.$("ob-sm-user").value.trim(),
        smtp_pass: this.$("ob-sm-pass").value,
        smtp_from: this.$("ob-sm-from").value.trim(),
      },
    };
  },
  async saveMail() {
    const payload = this.collectMail();
    if (!payload.mail.to) payload.mail.enabled = false;
    await api("/api/notify/config", { method: "PUT", body: JSON.stringify(payload) });
  },
  async testMail() {
    const to = this.$("ob-mail-to").value.trim();
    if (!to) { this.setStatus("ob-mail-status", "err", "请先填写收件邮箱"); return false; }
    this.setStatus("ob-mail-status", "run", "正在保存并发送测试邮件…");
    try {
      await this.saveMail();
      const r = await api("/api/notify/test-mail", { method: "POST", body: JSON.stringify({ to }) });
      if (r.ok) { this.mailTested = true; this.setStatus("ob-mail-status", "ok", "✓ 测试邮件已发送至 " + to + "，请查收（含垃圾箱）"); return true; }
      this.mailTested = false;
      this.setStatus("ob-mail-status", "err", "✗ " + (r.error || r.message || "发送失败"));
      return false;
    } catch (e) {
      this.mailTested = false;
      this.setStatus("ob-mail-status", "err", "✗ " + (e.message || "发送失败"));
      return false;
    }
  },

  parseTargets() {
    return this.$("ob-allow").value.split(/[\s,;，；\n\r\t]+/).map((s) => s.trim()).filter(Boolean);
  },
  esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  },
  async expandPreview() {
    const targets = this.parseTargets();
    if (!targets.length) { this.setStatus("ob-expand-status", "err", "请先输入至少一个目标"); return null; }
    const sub = this.$("ob-sub").checked, cseg = this.$("ob-cseg").checked;
    this.setStatus("ob-expand-status", "run", "正在解析子域 / C 段…");
    try {
      const r = await api("/api/allowlist/expand", {
        method: "POST",
        body: JSON.stringify({ targets, subdomains: sub, c_segment: cseg, dry_run: true }),
      });
      const res = r.result || r;
      this.pendingAdded = (res.added || []).map((x) => (typeof x === "string" ? x : (x.value || x.target || x.item || JSON.stringify(x))));
      this.expanded = true;
      this.renderExpand(res);
      this.setStatus("ob-expand-status", "ok", "预览完成：新增 " + this.pendingAdded.length + " 项，确认后写入");
      return res;
    } catch (e) {
      this.pendingAdded = []; this.expanded = false;
      this.setStatus("ob-expand-status", "err", "✗ " + (e.message || "展开失败"));
      this.$("ob-expand-result").hidden = true;
      return null;
    }
  },
  renderExpand(res) {
    const box = this.$("ob-expand-result");
    box.hidden = false;
    const norm = (x) => (typeof x === "string" ? x : (x.value || x.target || x.item || JSON.stringify(x)));
    const add = (res.added || []).map(norm);
    const skip = (res.skipped || []).map(norm);
    const blocked = res.blocked || [];
    const warns = res.warnings || [];
    const notes = res.notes || [];
    let html = "";
    if (add.length) {
      html += '<div class="er-add">✓ 将新增 ' + add.length + ' 项：</div><ul>' +
        add.slice(0, 80).map((x) => "<li>" + this.esc(x) + "</li>").join("") +
        (add.length > 80 ? "<li>…其余 " + (add.length - 80) + " 项</li>" : "") + "</ul>";
    }
    if (skip.length) html += '<div class="er-skip">已在白名单 / 跳过 ' + skip.length + ' 项：' + skip.slice(0, 20).map((x) => this.esc(x)).join("、") + (skip.length > 20 ? " …" : "") + "</div>";
    if (blocked.length) html += '<div class="er-block">✗ 受保护 / 未授权，已拦截 ' + blocked.length + ' 项：' + blocked.slice(0, 20).map((x) => this.esc(typeof x === "string" ? x : (x.reason || x.target || JSON.stringify(x)))).join("、") + "</div>";
    if (warns.length) html += '<div class="er-warn">⚠ ' + warns.slice(0, 10).map((x) => this.esc(typeof x === "string" ? x : (x.message || JSON.stringify(x)))).join("<br>⚠ ") + "</div>";
    if (notes.length) html += '<div class="er-skip">' + notes.slice(0, 10).map((x) => this.esc(typeof x === "string" ? x : (x.message || JSON.stringify(x)))).join("<br>") + "</div>";
    box.innerHTML = html || '<span class="dim">没有可展开的条目。</span>';
  },
  async commitAllowOnLeave() {
    const targets = this.parseTargets();
    if (!targets.length) return true;
    if (!this.expanded) {
      const res = await this.expandPreview();
      if (!res) return false;
      toast("请确认上方展开结果，再点“下一步”写入白名单", "info", 4200);
      return false;
    }
    try {
      const merged = Array.from(new Set([...(this.allowlist || []), ...this.pendingAdded]));
      await api("/api/allowlist", { method: "PUT", body: JSON.stringify({ items: merged }) });
      this.allowlist = merged;
      return true;
    } catch (e) {
      toast("白名单保存失败：" + e.message, "err");
      return false;
    }
  },
  async commitAllowFinal() {
    const targets = this.parseTargets();
    if (!targets.length) return;
    if (!this.expanded) {
      const res = await this.expandPreview();
      if (!res) return;
    }
    const merged = Array.from(new Set([...(this.allowlist || []), ...this.pendingAdded]));
    await api("/api/allowlist", { method: "PUT", body: JSON.stringify({ items: merged }) });
    this.allowlist = merged;
  },

  selectMode(m) {
    this.mode = m === "novice" ? "novice" : "expert";
    document.querySelectorAll(".ob-mode-card").forEach((c) => c.classList.toggle("active", c.dataset.mode === this.mode));
  },

  async finish() {
    if (this.saving) return;
    this.saving = true;
    const fin = this.$("ob-finish");
    const old = fin.textContent;
    fin.disabled = true; fin.textContent = "正在保存…";
    const warnings = [];
    try {
      try {
        const key = this.$("ob-key").value.trim();
        const aiBody = {
          provider_id: this.providerId,
          base_url: this.$("ob-base").value.trim(),
          model: this.$("ob-model").value.trim(),
        };
        if (key && key.indexOf("****") === -1) aiBody.api_key = key;
        await api("/api/settings", { method: "PUT", body: JSON.stringify(aiBody) });
      } catch (e) { warnings.push("AI 配置保存失败：" + e.message); }

      if (this.$("ob-mail-to").value.trim()) {
        try { await this.saveMail(); } catch (e) { warnings.push("邮件配置保存失败：" + e.message); }
      }
      try { await this.commitAllowFinal(); } catch (e) { warnings.push("白名单保存失败：" + e.message); }

      const clientEl = this.$("ob-client");
      const client = clientEl ? clientEl.value.trim() : ((this.settings && this.settings.client_name) || "");
      this.selectMode(this.mode);
      try {
        await api("/api/onboarding/finish", {
          method: "POST",
          body: JSON.stringify({ ui_mode: this.mode, client_name: client, onboarded: true }),
        });
      } catch (e) {
        // 兜底：旧后端无 finish 端点时直接走 settings。
        await api("/api/settings", {
          method: "PUT",
          body: JSON.stringify({ ui_mode: this.mode, client_name: client, onboarded: true }),
        });
      }

      this.closeMask();
      try { await loadConfig(true); } catch (e) { /* 刷新失败不阻断 */ }
      applyUiMode(this.mode);
      if (warnings.length) toast("向导已完成，但有项需补全：" + warnings.join("；"), "warn", 7000);
      else toast("安装完成，欢迎使用 SOOJOY.AI", "ok", 4200);
    } finally {
      this.saving = false;
      fin.disabled = false; fin.textContent = old;
    }
  },

  async maybeStart() {
    if (this.open) return;
    const s = state && state.cfg && state.cfg.settings;
    if (s && s.onboarded === false && (typeof Lock === "undefined" || Lock.configured)) {
      this.start({ needPassword: false });
    }
  },
};

/* ================= d334 无障碍模式：全屏 AI 助手（自动加白名单 + 自动渗透） ================= */
const A11Y_ICON = '<svg class="ico-a11y" aria-hidden="true" focusable="false"><use href="#i-a11y"></use></svg>';
const A11Y_ICON_FLOW = '<svg class="ico-a11y ico-a11y-flow" aria-hidden="true" focusable="false"><use href="#i-a11y"></use></svg>';
const NV_TARGET_RE = /(?:https?:\/\/)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d{1,5})?(?:\/[^\s，。、；;）)]*)?|\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/i;
function nvPentestPrompt(t) {
  return "你是授权渗透测试助手。请对目标 " + t + " 进行完整的自动黑盒渗透：存活探测、端口与服务指纹、Web 指纹、常见漏洞与弱口令验证；发现可利用点时复现并固定证据（请求包/PoC、明文凭据、命令输出），最后给出风险评级、修复建议与可交付的客户报告。所有操作严格限定在已授权目标及其子域/同 C 段内；禁止拒绝服务、删除或加密业务数据、部署长期后门。";
}

/* d364：从一句自然语言里抠出无线名称（SSID）。
   规则：引号里的优先；其次「名称是/名字叫 X」；否则剥掉意图词与标点后剩下的整段就是 SSID。
   SSID 本身可能是中文或带空格，所以只剥前缀意图词，不拆中间内容。 */
function nvExtractSsid(raw) {
  let s = String(raw || "").trim();
  if (!s) return "";
  const quoted = s.match(/[“"「『']([^”"」』']{1,64})[”"」』']/);
  if (quoted) return quoted[1].trim();
  const named = s.match(/(?:名称|名字|ssid)\s*(?:是|为|叫|：|:)\s*([^\s，。,.!?！？；;]{1,64})/i);
  if (named) return named[1].trim();
  const called = s.match(/(?:叫|连|连接|搜到|看到)\s*([^\s，。,.!?！？；;]{1,64})/);
  if (called) return called[1].trim();
  s = s.replace(/^(?:帮我|请你|请|麻烦)?\s*(?:测试|测一下|测|破解|爆破|扫一下|扫描|跑一下|跑|连一下|连)?\s*(?:一下)?\s*(?:这个|那个)?\s*(?:无线网络|无线网|无线|wifi|wi-?fi|wlan|热点)\s*(?:的名称|名称|名字|的)?\s*(?:是|为|叫|：|:)?\s*/i, "");
  s = s.replace(/^(?:帮我|请你|请|麻烦)\s*(?:测试|破解|爆破|扫一下|扫描|跑一下)?\s*/i, "");
  s = s.replace(/^[\s：:，,、\-—]+|[\s：:，,。.、\-—]+$/g, "");
  s = s.replace(/(?:的)?(?:握手|密码|口令|测试|破解|爆破|漏洞|渗透)$/g, "").trim();
  if (!s || s.length > 64) return "";
  if (!/[0-9A-Za-z\u4e00-\u9fa5]/.test(s)) return "";
  return s;
}

const NoviceUI = {
  inited: false,
  history: [],
  esList: [],

  init() {
    if (this.inited) return;
    this.inited = true;
    $("nv-send").addEventListener("click", () => this.send());
    const ta = $("nv-input");
    ta.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); this.send(); }
    });
    ta.addEventListener("input", () => {
      ta.style.height = "auto";
      ta.style.height = Math.min(220, ta.scrollHeight) + "px";
    });
    const voiceBtn = $("nv-voice");
    if (voiceBtn) {
      if (!(window.SpeechRecognition || window.webkitSpeechRecognition) || !window.isSecureContext) {
        voiceBtn.classList.add("unsupported");
      }
      voiceBtn.addEventListener("click", () => this.toggleVoice());
    }
    const taskOv = $("nv-task-overlay");
    if (taskOv) {
      taskOv.addEventListener("click", (e) => { if (e.target === taskOv && this._expandedUi) this._expandedUi.collapse(); });
    }
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && this._expandedUi) this._expandedUi.collapse(); });
    $("nv-switch").addEventListener("click", () => switchUiMode("expert"));
    $("nv-reports").addEventListener("click", () => {
      switchUiMode("expert");
      setTimeout(() => { const el = document.querySelector('.nav-item[data-view="reports"]'); if (el) el.click(); }, 260);
    });
    this.renderQuick();
  },

  open() {
    this.init();
    $("novice-app").hidden = false;
    if (!this._welcomed) { this.welcome(); this._welcomed = true; }
    setTimeout(() => { try { $("nv-input").focus(); } catch (e) {} }, 60);
  },
  close() { $("novice-app").hidden = true; },

  renderQuick() {
    // d362：无障碍模式不再摆预设问题（会挡视野、还带横向滚动条），保持界面干净。
    const q = $("nv-quick");
    if (q) { q.innerHTML = ""; q.hidden = true; }
    const tg = document.getElementById("nv-quick-toggle");
    if (tg) tg.remove();
  },

  welcome() {
    const box = $("nv-msgs");
    box.innerHTML = "";
    const w = document.createElement("div");
    w.className = "nv-welcome";
    w.innerHTML = '<div class="nw-ico">' + A11Y_ICON_FLOW + '</div><h2>无障碍模式，AI自动渗透测试</h2>' +
      '<p>把<b style="color:var(--green-bright)">已授权的目标</b>发给我（域名 / IP / 网址均可），我会自动加入白名单、展开旁站和C段、开始自动渗透</p>' +
      '<p>实时汇报进度并生成报告；过程中拿到的 SSH、Webshell、反弹会话会<b style="color:var(--green-bright)">自动入库到「维护列表」</b>，统一管理、随时调取，无需手动记录</p>' +
      '<p>内网横向渗透测试，直接说维护列表内的目标，我会自动调用打法展开领域打穿内网</p>' +
      '<p>没有目标时，也可以直接问我安全问题。</p>';
    box.appendChild(w);
  },

  scroll() { const m = $("nv-msgs"); m.scrollTop = m.scrollHeight; },

  addUser(text) {
    const el = document.createElement("div");
    el.className = "nv-msg user";
    el.innerHTML = '<div class="nv-avatar">🧑</div><div class="nv-bubble"></div>';
    el.querySelector(".nv-bubble").textContent = text;
    $("nv-msgs").appendChild(el);
    this.scroll();
  },
  addAi(text) {
    const el = document.createElement("div");
    el.className = "nv-msg ai";
    el.innerHTML = '<div class="nv-avatar">' + A11Y_ICON + '</div><div class="nv-bubble"></div>';
    const bubble = el.querySelector(".nv-bubble");
    bubble.textContent = text || "";
    $("nv-msgs").appendChild(el);
    this.scroll();
    return { el, bubble };
  },

  toggleVoice() {
    const btn = $("nv-voice");
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SR || !window.isSecureContext) {
      if (btn) btn.classList.add("unsupported");
      toast(!window.isSecureContext ? "语音输入需要安全上下文，请用 127.0.0.1 或 HTTPS 访问" : "当前浏览器不支持语音输入，请用 Chrome / Edge", "err");
      return;
    }
    if (this._listening && this._voice) { try { this._voice.stop(); } catch (e) {} return; }
    const ta = $("nv-input");
    const rec = new SR();
    rec.lang = "zh-CN";
    rec.interimResults = true;
    rec.continuous = false;
    this._voiceBase = ta.value ? ta.value.replace(/\s+$/, "") + " " : "";
    rec.onstart = () => {
      this._listening = true;
      btn.classList.add("listening");
      btn.title = "正在聆听，点击停止";
    };
    rec.onresult = (e) => {
      let all = "";
      for (let i = 0; i < e.results.length; i++) all += e.results[i][0].transcript;
      ta.value = this._voiceBase + all;
      ta.style.height = "auto";
      ta.style.height = Math.min(220, ta.scrollHeight) + "px";
    };
    rec.onerror = (e) => {
      const map = {
        "not-allowed": "麦克风权限被拒绝，请点地址栏左侧图标允许麦克风",
        "service-not-allowed": "浏览器禁用了语音服务",
        "network": "语音识别网络连接失败，可换 Edge 浏览器重试",
        "no-speech": "没有听到声音，请再试一次",
        "audio-capture": "未检测到麦克风设备",
      };
      toast(map[e.error] || ("语音输入出错：" + e.error), "err");
    };
    rec.onend = () => {
      this._listening = false;
      btn.classList.remove("listening");
      btn.title = "语音输入（中文）";
      if (ta.value.trim()) ta.focus();
    };
    this._voice = rec;
    try { rec.start(); } catch (e) { toast("无法启动语音输入：" + e.message, "err"); }
  },

  async send() {
    const ta = $("nv-input");
    const text = ta.value.trim();
    if (!text) return;
    ta.value = ""; ta.style.height = "auto";
    // d359：发第一条就把预设问题收起，手机上不再遮挡对话视野；需要时可点「展开预设」。
    if (document.body.classList.contains("nv-quick-collapsed") === false) {
      document.body.classList.add("nv-quick-collapsed");
      const tg = document.getElementById("nv-quick-toggle");
      if (tg) tg.textContent = "展开预设";
    }
    this.addUser(text);
    const mt = text.match(NV_TARGET_RE);
    const verb = /(测|扫描|渗透|挖|漏洞|爆破|攻击|nmap|sqlmap|查一下|看看|帮我|打|验证|检测)/i.test(text);
    // d364：无障碍也支持无线审计——只要话里带「无线/wifi/wlan/热点」，就只认一个无线名称，其余交给 AI。
    if (/(无线|wifi|wi-?fi|wlan|热点|握手|路由器密码)/i.test(text)) {
      await this.startWifiFlow(text);
      return;
    }
    // d358：无障碍也能走内网横向——只要话里带「内网/横向/跳板」，就先列维护列表里的入口主机。
    if (!mt && /(内网|横向|跳板|打内网|穿透内网|维护列表)/.test(text)) {
      await this.startIntranetFlow(text);
      return;
    }
    const rest = text.replace(NV_TARGET_RE, "").replace(/[\s，。,.!?！？:：、~～\-]/g, "");
    const short = rest.length <= 6;
    if (mt && (verb || short)) await this.startPentest(mt[0]);
    else await this.askQa(text);
  },

  /* d364：无障碍无线审计——客户只输入无线名称，剩下的（扫目标/monitor/抓握手+踢线/GPU 掩码/字典）交给 AI。 */
  async startWifiFlow(raw) {
    const ssid = nvExtractSsid(raw);
    if (!ssid) {
      this.addAi("请直接告诉我无线名称，比如「无线名称是 CMCC-Office 5G」（大小写、空格要和路由器上一致）。");
      return;
    }
    const tip = this.addAi("收到，无线网络「" + ssid + "」。开始前需要你确认一句：已经有客户对这个无线网络的书面授权（只测这一个，其他一律不碰）。");
    const box = document.createElement("div");
    box.style.display = "flex";
    box.style.flexWrap = "wrap";
    box.style.gap = "8px";
    box.style.marginTop = "10px";
    const ok = document.createElement("button");
    ok.type = "button";
    ok.className = "btn primary sm";
    ok.textContent = "已授权，开始测";
    const no = document.createElement("button");
    no.type = "button";
    no.className = "btn ghost sm";
    no.textContent = "名称写错了，我重新输";
    ok.addEventListener("click", () => {
      box.remove();
      this.startWifiTask(ssid, tip);
    });
    no.addEventListener("click", () => {
      box.remove();
      tip.bubble.textContent = "好的，请重新把无线名称发给我（只发名称也可以）。";
      try { $("nv-input").focus(); } catch (e) {}
    });
    box.appendChild(ok);
    box.appendChild(no);
    tip.bubble.appendChild(box);
    this.scroll();
  },

  async startWifiTask(ssid, tip) {
    tip.bubble.textContent = "已授权，正在启动无线审计任务「" + ssid + "」…（AI 会先看网卡和工具，缺什么自己装）";
    let r;
    try {
      r = await api("/api/wifi/ai", {
        method: "POST",
        body: JSON.stringify({ ssid, authorized: true, tier: "deep" }),
      });
    } catch (e) {
      tip.bubble.textContent = "启动失败：" + (e && e.message ? e.message : "未知错误")
        + "。可先在专业模式「无线网络」页检查网卡与工具（终端执行 wifi 也能自检）。";
      const b = document.createElement("button");
      b.className = "btn ghost sm"; b.style.marginTop = "10px"; b.textContent = "切到专业模式看无线页";
      b.addEventListener("click", () => switchUiMode("expert"));
      tip.bubble.appendChild(document.createElement("br"));
      tip.bubble.appendChild(b);
      this.scroll();
      return;
    }
    const tid = (r && r.task_id) || "";
    if (!tid) { tip.bubble.textContent = "启动失败：未返回任务编号。"; return; }
    tip.bubble.textContent = "已启动无线审计任务 " + tid + "（深度模式）：扫目标 → monitor → 抓握手+踢线 → GPU 掩码 → rockyou，进度见下方。";
    const card = this.createTaskCard(tid, "无线 " + ssid);
    this.subscribe(tid, card);
  },

  /* d358：无障碍内网横向——列出维护列表里的已确认主机，点一台即以其为入口启动。 */
  async startIntranetFlow(raw) {
    const tip = this.addAi("正在读取维护列表里的已确认入口主机…");
    let hosts = [];
    try {
      const r = await api("/api/hosts?status=active");
      hosts = (r && r.hosts) || [];
    } catch (e) {
      tip.bubble.textContent = "维护列表读取失败：" + (e && e.message ? e.message : "未知错误") + "。可先切到专业模式查看。";
      return;
    }
    if (!hosts.length) {
      tip.bubble.textContent = "维护列表里还没有「已确认」的主机。请先让 AI 打一轮拿到 SSH/Webshell 并确认入库，再来做横向；也可以直接告诉我内网网段（如 172.29.0.0/24），我按普通目标处理。";
      return;
    }
    tip.bubble.textContent = "选一台作为内网入口/跳板（点一下就开始横向）：";
    const box = document.createElement("div");
    box.className = "nv-hosts";
    box.style.display = "flex";
    box.style.flexWrap = "wrap";
    box.style.gap = "8px";
    box.style.marginTop = "8px";
    hosts.forEach((h) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "btn ghost sm";
      const addr = h.host || h.ws_url || h.shell_id || "-";
      b.textContent = (h.name || h.id) + "（" + addr + (h.username ? " · " + h.username : "") + "）";
      b.addEventListener("click", () => this.startIntranetWithHost(h));
      box.appendChild(b);
    });
    tip.bubble.appendChild(box);
    this.scroll();
  },

  async startIntranetWithHost(h) {
    const addr = h.host || h.ws_url || h.shell_id || "";
    const wait = this.addAi("已选入口主机 " + (h.name || h.id) + "（" + addr + "），正在启动内网横向…");
    try {
      const skills = (typeof AI_DEFAULT_SKILLS !== "undefined" && Array.isArray(AI_DEFAULT_SKILLS)) ? AI_DEFAULT_SKILLS : [];
      const prompt = "以已入库的入口主机为跳板做内网横向：先用 host_exec 在该机本地做存活与端口发现（不要索要明文密码，凭据由控制台保管），"
        + "再按发现结果做凭据复用、横向与提权，拿到权限后登记维护列表，最后出报告并写清横向路径。";
      const chat = await api("/api/chat", {
        method: "POST",
        body: JSON.stringify({
          target: buildIntranetTarget(h),
          prompt,
          skills,
          preset: "intranet",
          tier: "deep",
        }),
      });
      const tid = chat.task_id;
      if (!tid) { wait.bubble.textContent = "启动失败：未返回任务编号。"; return; }
      wait.bubble.textContent = "已按深度模式启动内网横向任务 " + tid + "，进度见下方。";
      const card = this.createTaskCard(tid, addr || (h.name || "内网横向"));
      this.subscribe(tid, card);
    } catch (e) {
      wait.bubble.textContent = "启动失败：" + (e && e.message ? e.message : "未知错误");
    }
  },

  async askQa(message) {
    const ai = this.addAi("正在思考…");
    try {
      const r = await api("/api/skill-kb/ask", {
        method: "POST",
        body: JSON.stringify({ message, history: this.history.slice(-8) }),
      });
      ai.bubble.textContent = r.answer || "（没有返回内容）";
      if (Array.isArray(r.sources) && r.sources.length) {
        const s = document.createElement("div");
        s.className = "nv-src";
        s.textContent = "参考：" + r.sources.slice(0, 5).map((x) => (typeof x === "string" ? x : (x.title || x.name || x.source || ""))).filter(Boolean).join("、");
        ai.bubble.appendChild(s);
      }
      this.history.push({ role: "user", content: message }, { role: "assistant", content: r.answer || "" });
      this.scroll();
    } catch (e) {
      ai.bubble.textContent = "问答失败：" + (e.message || "未知错误");
      if (e.data && e.data.need_key) {
        const b = document.createElement("button");
        b.className = "btn primary sm"; b.style.marginTop = "10px"; b.textContent = "去配置 AI Key";
        b.addEventListener("click", () => { switchUiMode("expert"); setTimeout(() => Onboard.openEdit(), 260); });
        ai.bubble.appendChild(document.createElement("br"));
        ai.bubble.appendChild(b);
      }
      this.scroll();
    }
  },

  async startPentest(raw) {
    const t = raw.replace(/[)\].,;]+$/, "");
    const wait = this.addAi("正在把 " + t + " 加入授权白名单（自动关联子域与同 C 段旁站）…");
    let added = [];
    try {
      const r = await api("/api/allowlist/expand", {
        method: "POST",
        body: JSON.stringify({ target: t, subdomains: true, c_segment: true, dry_run: false }),
      });
      const res = r.result || r;
      added = (res.added || []).map((x) => (typeof x === "string" ? x : (x.value || x.target || x.item || JSON.stringify(x))));
      wait.bubble.textContent = (added.length
        ? "已加入白名单 " + added.length + " 项：" + added.slice(0, 8).join("、") + (added.length > 8 ? " …" : "")
        : "目标已在授权白名单中") + "。正在启动 AI 渗透…";
    } catch (e) {
      wait.bubble.textContent = "无法加入白名单：" + (e.message || "被拦截") + "。请确认该目标在你的授权范围内，或在专业模式的白名单设置中手动添加。";
      const b = document.createElement("button");
      b.className = "btn ghost sm"; b.style.marginTop = "10px"; b.textContent = "切换到专业模式处理";
      b.addEventListener("click", () => switchUiMode("expert"));
      wait.bubble.appendChild(document.createElement("br"));
      wait.bubble.appendChild(b);
      this.scroll();
      return;
    }

    let chat;
    try {
      const skills = (typeof AI_DEFAULT_SKILLS !== "undefined" && Array.isArray(AI_DEFAULT_SKILLS)) ? AI_DEFAULT_SKILLS : [];
      chat = await api("/api/chat", {
        method: "POST",
        body: JSON.stringify({
          target: t,
          prompt: nvPentestPrompt(t),
          skills, preset: "",
          // 无障碍（低手）模式固定深度档：最多 500 轮，不随专业模式的 aiTier 选择变化。
          tier: "deep",
        }),
      });
    } catch (e) {
      wait.bubble.textContent = "渗透启动失败：" + (e.message || "未知错误") + "。若提示未配置 AI Key，请先在设置中完成 AI 配置。";
      const b = document.createElement("button");
      b.className = "btn primary sm"; b.style.marginTop = "10px"; b.textContent = "去配置 AI";
      b.addEventListener("click", () => { switchUiMode("expert"); setTimeout(() => Onboard.openEdit(), 260); });
      wait.bubble.appendChild(document.createElement("br"));
      wait.bubble.appendChild(b);
      this.scroll();
      return;
    }

    const tid = chat.task_id;
    if (!tid) { wait.bubble.textContent = "启动失败：未返回任务编号。"; return; }
    wait.bubble.textContent = "已按深度模式启动渗透任务 " + tid + "（最多自动执行 500 步，过程较久），可在下方查看实时进度。";
    const card = this.createTaskCard(tid, t);
    this.subscribe(tid, card);
  },

  createTaskCard(tid, target) {
    const wrap = document.createElement("div");
    wrap.className = "nv-msg ai";
    wrap.innerHTML = '<div class="nv-avatar">🛰</div>' +
      '<div class="nv-task run">' +
        '<div class="nv-task-h"><span class="nv-dot"></span><span class="nv-task-title"></span><span class="nv-task-status">排队中…</span></div>' +
        '<div class="nv-task-body"></div>' +
        '<div class="nv-hosts" hidden></div>' +
        '<div class="nv-task-f">' +
          '<button class="btn ghost sm nv-stop" type="button">■ 停止</button>' +
          '<button class="btn ghost sm nv-gen" type="button" hidden>生成报告</button>' +
          '<a class="btn ghost sm nv-report" target="_blank" rel="noopener" hidden>查看报告</a>' +
          '<button class="btn ghost sm nv-expand" type="button">⤢ 放大数据流</button>' +
          '<button class="btn ghost sm nv-expert" type="button">在专业模式查看</button>' +
        '</div>' +
      '</div>';
    wrap.querySelector(".nv-task-title").textContent = target + " · " + tid.slice(-6);
    const body = wrap.querySelector(".nv-task-body");
    const ui = {
      root: wrap.querySelector(".nv-task"),
      statusEl: wrap.querySelector(".nv-task-status"),
      body,
      hostsBox: wrap.querySelector(".nv-hosts"),
      host: wrap,
      stopBtn: wrap.querySelector(".nv-stop"),
      genBtn: wrap.querySelector(".nv-gen"),
      reportA: wrap.querySelector(".nv-report"),
      expandBtn: wrap.querySelector(".nv-expand"),
      es: null,
      reportPoll: null,
      set(stateName, text) {
        const keepExpanded = this.root.classList.contains("expanded") ? " expanded" : "";
        this.root.className = "nv-task " + stateName + keepExpanded;
        this.statusEl.textContent = text || "";
      },
      log(text) {
        if (!text) return;
        body.textContent += text + "\n";
        if (body.textContent.length > 20000) body.textContent = body.textContent.slice(-20000);
        body.scrollTop = body.scrollHeight;
      },
      addHost(h) {
        if (!h || !h.id) return;
        const box = this.hostsBox;
        if (!box || box.querySelector('[data-hid="' + h.id + '"]')) return;
        box.hidden = false;
        const kindCn = { ssh: "SSH", webshell: "Webshell", revshell: "反弹Shell", winrm: "WinRM" }[h.kind] || h.kind || "通道";
        const row = document.createElement("div");
        row.className = "nv-host-row";
        row.dataset.hid = h.id;
        const ico = document.createElement("span");
        ico.className = "nv-host-ico";
        ico.textContent = "🔑";
        const meta = document.createElement("div");
        meta.className = "nv-host-meta";
        const b = document.createElement("b");
        b.textContent = "已接入维护列表 · " + (h.name || h.id);
        const sp = document.createElement("span");
        sp.textContent = kindCn + " · 已自动入库，可在专业模式连接 / 管理 / 清理";
        meta.appendChild(b);
        meta.appendChild(sp);
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn sm primary nv-host-go";
        btn.textContent = "前往维护列表";
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          btn.textContent = "正在打开…";
          try {
            await switchUiMode("expert");
            openHostsView();
            setTimeout(() => { try { HostUI.openAndSelect(h.id); } catch (e) {} }, 180);
          } finally {
            btn.disabled = false;
            btn.textContent = "前往维护列表";
          }
        });
        row.appendChild(ico);
        row.appendChild(meta);
        row.appendChild(btn);
        box.appendChild(row);
      },
      showReport() {
        this.reportA.href = "/api/reports/" + tid + "/download?fmt=html&inline=1";
        this.reportA.hidden = false;
        this.genBtn.hidden = true;
      },
      finish(stateName, text) {
        this.set(stateName, text);
        this.stopBtn.hidden = true;
        if (this.reportA.hidden) this.genBtn.hidden = false;
      },
      expand() {
        const ov = $("nv-task-overlay");
        if (NoviceUI._expandedUi && NoviceUI._expandedUi !== this) NoviceUI._expandedUi.collapse();
        ov.hidden = false;
        ov.appendChild(this.root);
        this.root.classList.add("expanded");
        this.expandBtn.textContent = "⤡ 收起";
        NoviceUI._expandedUi = this;
      },
      collapse() {
        const ov = $("nv-task-overlay");
        this.host.appendChild(this.root);
        this.root.classList.remove("expanded");
        this.expandBtn.textContent = "⤢ 放大数据流";
        ov.hidden = true;
        if (NoviceUI._expandedUi === this) NoviceUI._expandedUi = null;
      },
    };
    ui.expandBtn.addEventListener("click", () => {
      const ov = $("nv-task-overlay");
      if (ov.contains(ui.root)) ui.collapse(); else ui.expand();
    });
    ui.stopBtn.addEventListener("click", async () => {
      ui.stopBtn.disabled = true; ui.stopBtn.textContent = "正在停止…";
      try {
        await api("/api/tasks/" + tid + "/stop", { method: "POST" });
        ui.set("stop", "正在停止…");
      } catch (e) {
        ui.log("停止失败：" + (e.message || ""));
        ui.stopBtn.disabled = false; ui.stopBtn.textContent = "■ 停止";
      }
    });
    ui.genBtn.addEventListener("click", async () => {
      ui.genBtn.disabled = true; ui.genBtn.textContent = "报告生成中…";
      try {
        await api("/api/tasks/" + tid + "/report", { method: "POST" });
        this.pollReport(tid, ui);
      } catch (e) {
        ui.log("生成报告失败：" + (e.message || ""));
        ui.genBtn.disabled = false; ui.genBtn.textContent = "生成报告";
      }
    });
    wrap.querySelector(".nv-expert").addEventListener("click", () => {
      switchUiMode("expert");
      setTimeout(() => { const el = document.querySelector('.nav-item[data-view="tasks"]'); if (el) el.click(); }, 260);
    });
    $("nv-msgs").appendChild(wrap);
    this.scroll();
    return ui;
  },

  pollReport(tid, ui) {
    let n = 0;
    clearInterval(ui.reportPoll);
    ui.reportPoll = setInterval(async () => {
      n += 1;
      try {
        const r = await api("/api/tasks/" + tid);
        const t = r.task || r;
        if (t && t.report_ready) {
          clearInterval(ui.reportPoll);
          ui.showReport();
          ui.set("done", "报告已生成");
        }
      } catch (e) { /* 轮询失败继续 */ }
      if (n > 60) {
        clearInterval(ui.reportPoll);
        ui.genBtn.disabled = false; ui.genBtn.textContent = "重新生成报告";
      }
    }, 3000);
  },

  subscribe(tid, ui) {
    let es;
    try { es = new EventSource("/api/tasks/" + tid + "/events"); }
    catch (e) { ui.log("实时进度不可用：" + e.message); return; }
    ui.es = es;
    this.esList.push(es);

    const handle = (e) => {
      let d;
      try { d = JSON.parse(e.data); } catch (err) { return; }
      const data = d.data || {};
      switch (e.type) {
        case "task.created":
        case "task.started": ui.set("run", "运行中"); break;
        case "agent.thinking": ui.log("…AI 思考中"); break;
        case "tool.call": ui.log("🔧 " + (data.name || "tool") + " " + JSON.stringify(data.arguments || {}).slice(0, 180)); break;
        case "tool.start": ui.log("$ " + String(data.command || data.cmd || "").slice(0, 300)); break;
        case "tool.output": ui.log(String(data.chunk || data.output || "").replace(/\s+$/, "")); break;
        case "tool.result": if (data.error) ui.log("✗ " + String(data.error).slice(0, 200)); break;
        case "tool.blocked": ui.log("⛔ 已拦截：" + (data.reason || data.command || "")); break;
        case "allowlist.auto": ui.log("✅ 自动加白：" + (data.host || data.target || "")); break;
        case "tool.error": ui.log("✗ 工具错误：" + (data.error || "")); break;
        case "host.active":
        case "host.pending":
          if (data && data.id) ui.addHost(data);
          ui.log("🔑 已接入维护列表：" + ((data && data.name) || (data && data.id) || "") + "（切到专业模式「主机」可连接）");
          break;
        case "host.register_error":
          ui.log("⚠ 反弹监听自动登记失败：" + ((data && data.error) || "未知错误") + "（监听仍在运行，可手动登记）");
          break;
        case "scan.step": ui.log((data.status === "done" ? "✓ " : "… ") + (data.title || data.step || "") + " " + (data.summary || "")); break;
        case "report.generating": ui.set("run", "正在生成报告…"); break;
        case "report.ready": ui.showReport(); ui.set("done", "报告已生成"); break;
        case "agent.final": if (data.text) ui.log(String(data.text).slice(0, 1500)); break;
        case "agent.model_switch": ui.log("⇄ 模型繁忙，已自动换用同类模型：" + ((data && data.from) || "") + " → " + ((data && data.to) || "") + "（第 " + ((data && data.switch) || 1) + "/" + ((data && data.max) || 3) + " 次）"); break;
        case "agent.retry": ui.log("↻ 模型服务暂时异常，正在自动重试第 " + (data.attempt || 1) + "/" + (data.max || 3) + " 次…"); break;
        case "task.done": ui.finish("done", "已完成"); break;
        case "task.stopped": ui.finish("stop", "已停止"); break;
        case "honeypot.detected":
          ui.finish("err", "蜜罐·已急停");
          ui.log("⚠ 检测到" + (data.level === "confirmed" ? "已确认" : "疑似") + "蜜罐，已立即停止：" +
            (data.reason || "") + (data.evidence ? "\n证据：" + String(data.evidence).slice(0, 400) : ""));
          break;
        case "task.error":
          ui.finish("err", "失败");
          ui.log("✗ " + (data.message || data.error || "任务失败") + (data.hint ? "：" + data.hint : ""));
          break;
        case "task.blocked":
          ui.finish("err", "被拦截");
          ui.log("⛔ " + (data.reason || data.message || "任务被拦截"));
          break;
        default: break;
      }
    };
    (typeof EVENT_TYPES !== "undefined" ? EVENT_TYPES : []).forEach((t) => es.addEventListener(t, handle));
    es.addEventListener("end", () => { try { es.close(); } catch (e) {} });
    es.onerror = () => { /* 终态后服务端关闭；未终态时 EventSource 自动重连 */ };
  },
};

/* ================= d334 模式切换（后端持久化 + 前端显隐） ================= */
function applyUiMode(mode) {
  mode = mode === "novice" ? "novice" : "expert";
  document.body.classList.toggle("ui-novice", mode === "novice");
  const nv = $("novice-app");
  if (nv) nv.hidden = mode !== "novice";
  const btn = $("btn-ui-mode");
  if (btn) btn.style.display = mode === "novice" ? "none" : "";
  if (mode === "novice") NoviceUI.open();
  else NoviceUI.close();
}
function initUiMode() {
  const s = state && state.cfg && state.cfg.settings;
  applyUiMode(s && s.ui_mode === "novice" ? "novice" : "expert");
}
async function switchUiMode(mode) {
  mode = mode === "novice" ? "novice" : "expert";
  const prev = (state && state.cfg && state.cfg.settings && state.cfg.settings.ui_mode) === "novice" ? "novice" : "expert";
  try {
    await api("/api/settings", { method: "PUT", body: JSON.stringify({ ui_mode: mode }) });
    if (state && state.cfg && state.cfg.settings) state.cfg.settings.ui_mode = mode;
    toast(mode === "novice" ? "已切换到无障碍模式" : "已切换到专业模式", "ok");
    applyUiMode(mode);
  } catch (e) {
    // 保存失败不能假切换：保持后端原模式，避免界面已进无障碍但统计未更新、刷新后回退。
    toast("模式保存失败：" + (e.message || "") + "，已保持原模式", "err");
    applyUiMode(prev);
  }
}
(function bindUiModeBtn() {
  const btn = document.getElementById("btn-ui-mode");
  if (btn) btn.addEventListener("click", () => switchUiMode("novice"));
})();

/* ================= d363 WiFi 审计（无线自检 / AP 扫描 / 抓包与爆破命令） =================
   只做检测与扫描读数据；抓包/爆破命令拼好后送进终端实时执行，方便看输出、随时 Ctrl+C。
   所有输入先本地校验（BSSID / 信道 / 接口 / 输出名 / 路径），再拼命令，避免半角分号等注入。 */
const WifiUI = {
  bound: false,
  status: null,
  tier: "standard",
  lastCmd: { cap: "", crack: "", deauth: "", gpu: "" },

  $(id) { return document.getElementById(id); },

  bind() {
    if (this.bound) return;
    this.bound = true;
    const on = (id, fn) => { const el = this.$(id); if (el) el.addEventListener("click", fn); };
    on("wf-btn-check", () => this.loadStatus(true));
    on("wf-btn-prepare", () => this.prepareWifi());
    on("wf-btn-scan", () => this.scan());
    on("wf-btn-cap", () => this.previewCapture());
    on("wf-btn-cap-run", () => this.runCapture());
    on("wf-btn-crack", () => this.previewCrack());
    on("wf-btn-crack-run", () => this.runCrack());
    on("wf-btn-crack-prep", () => this.prepDict());
    on("wf-btn-deauth", () => this.autoHandshake());
    on("wf-btn-deauth-once", () => this.deauthOnce());
    on("wf-btn-gpu", () => this.loadGpu(true));
    on("wf-btn-gpu-prep", () => this.gpuPrep());
    on("wf-btn-gpu-gen", () => this.previewGpu());
    on("wf-btn-gpu-run", () => this.runGpu());
    on("wf-btn-gpu-show", () => this.showGpu());
    on("wf-btn-stage", () => this.stageCrack());
    on("wf-btn-dict", () => this.pullDict());
    on("wf-btn-dict-list", () => this.toTerminal("ls -lh /data/wifi/wordlists 2>/dev/null | tail -20", "下面是 /data/wifi/wordlists 里已有的字典"));
    on("wf-btn-ai", () => this.aiStart());
    const tierSeg = this.$("wf-ai-tier");
    if (tierSeg) {
      tierSeg.addEventListener("click", (ev) => {
        const b = ev.target.closest("button[data-t]");
        if (!b) return;
        this.tier = b.dataset.t;
        tierSeg.querySelectorAll("button").forEach((x) => x.classList.toggle("active", x === b));
      });
    }
    const body = this.$("wf-ap-body");
    if (body) {
      body.addEventListener("click", (ev) => {
        const btn = ev.target.closest("button[data-bssid]");
        if (!btn) return;
        const bssid = btn.dataset.bssid || "";
        const chan = btn.dataset.chan || "";
        if (this.$("wf-cap-bssid")) this.$("wf-cap-bssid").value = bssid;
        if (this.$("wf-cap-chan")) this.$("wf-cap-chan").value = chan;
        const ifaceEl = this.$("wf-iface");
        const iface = ifaceEl ? (ifaceEl.value || "").trim() : "";
        if (iface && this.$("wf-cap-iface")) this.$("wf-cap-iface").value = /mon$/.test(iface) ? iface : iface + "mon";
        const ssid = btn.dataset.ssid || "ap";
        if (this.$("wf-cap-name")) this.$("wf-cap-name").value = ssid.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 24) || "ap";
        toast("已填入抓包表单：BSSID " + bssid + (chan ? " · 信道 " + chan : ""), "ok", 3000);
        const card = this.$("wf-cap-bssid");
        if (card && card.scrollIntoView) card.scrollIntoView({ block: "center", behavior: "smooth" });
      });
    }
  },

  err(id, msg) {
    const box = this.$(id);
    if (!box) return;
    box.textContent = msg || "";
    box.style.display = msg ? "block" : "none";
  },

  async loadStatus(manual) {
    const badge = this.$("wf-health");
    if (badge) { badge.textContent = "检测中…"; badge.className = "badge"; }
    if (manual) this.err("wf-scan-err", "");
    try {
      const r = await api("/api/wifi/status");
      this.status = r;
      this.renderStatus(r);
    } catch (e) {
      if (badge) { badge.textContent = "✗ 检测失败"; badge.className = "badge err"; }
      const note = this.$("wf-note");
      if (note) note.textContent = e.message || "Kali 侧不可达";
    }
  },

  renderStatus(r) {
    const badge = this.$("wf-health");
    const ok = !!(r && r.ok && r.wireless);
    if (badge) {
      badge.textContent = !r || !r.ok ? "✗ 检测失败" : (r.wireless ? "✓ 无线接口就绪" : "⚠ 无无线网卡");
      badge.className = "badge" + (ok ? " ok" : " warn");
    }
    const ifaces = (r && r.ifaces) || [];
    if (this.$("wf-ifaces")) this.$("wf-ifaces").textContent = ifaces.length ? ifaces.join("  ") : "—";
    if (this.$("wf-ifaces-meta")) {
      this.$("wf-ifaces-meta").textContent = ifaces.length
        ? (r.monitor ? "支持 monitor 模式" : "未检测到 monitor 模式能力")
        : "无无线接口（见下方说明）";
    }
    if (this.$("wf-usb")) {
      const bus = (r && r.usb_bus) || 0;
      this.$("wf-usb").textContent = bus ? "USB 已直通" : "USB 未直通";
    }
    if (this.$("wf-usb-meta")) {
      const bus = (r && r.usb_bus) || 0;
      const wifiDev = (r && r.usb_wifi) || 0;
      this.$("wf-usb-meta").textContent = !bus
        ? "未挂载 USB 总线：插上外接 USB 无线网卡后会自动挂载（安装时已装好直通组件）"
        : (!wifiDev
            ? "USB 总线已挂载，但没识别到无线 USB 设备（内置 PCIe 网卡不可用，需外接）"
            : "识别到无线 USB 设备 " + wifiDev + " 个 · 固件" + (r && r.firmware ? "已就绪" : "缺失"));
    }
    const tools = (r && r.tools) || {};
    const keys = ["iw", "airmon-ng", "airodump-ng", "aircrack-ng", "hcxdumptool", "hashcat"];
    const have = keys.filter((k) => tools[k]);
    if (this.$("wf-tools")) this.$("wf-tools").textContent = have.length + " / " + keys.length;
    if (this.$("wf-tools-meta")) {
      this.$("wf-tools-meta").textContent = have.length ? "已装：" + have.join(" ") : "缺抓包/爆破工具（Kali 工具库可安装）";
    }
    const note = this.$("wf-note");
    if (note) note.textContent = (r && r.note) || "";
    // 扫描与抓包的默认接口取第一块无线网卡，省一次手输。
    if (ifaces.length) {
      if (this.$("wf-iface") && !this.$("wf-iface").value.trim()) this.$("wf-iface").value = ifaces[0];
      if (this.$("wf-cap-iface") && !this.$("wf-cap-iface").value.trim()) this.$("wf-cap-iface").value = ifaces[0] + "mon";
    }
  },

  // d364：一键补齐无线固件与工具（固件 / hashcat / hcxtools / usbutils）；走终端执行，安装过程可见。
  async prepareWifi() {
    const btn = this.$("wf-btn-prepare");
    if (btn) btn.disabled = true;
    try {
      const r = await api("/api/wifi/prepare");
      if (!r || !r.command) throw new Error("后端未返回安装命令");
      this.toTerminal(r.command, "正在补齐无线组件（固件 + hashcat + hcxtools + usbutils），装完点「重新检测」");
      toast("已把补齐命令送进终端，装完会显示 hashcat / 固件复查结果", "ok", 4000);
    } catch (e) {
      toast("补齐无线组件失败：" + (e.message || e), "err", 4000);
    } finally {
      if (btn) btn.disabled = false;
    }
  },

  async scan() {
    const btn = this.$("wf-btn-scan");
    const meta = this.$("wf-scan-meta");
    const iface = (this.$("wf-iface").value || "").trim();
    this.err("wf-scan-err", "");
    if (iface && !/^[A-Za-z0-9_.-]{1,16}$/.test(iface)) {
      this.err("wf-scan-err", "接口名只能是字母、数字、下划线、点、短横线（≤16 字符）");
      return;
    }
    if (btn) { btn.disabled = true; btn.textContent = "扫描中…"; }
    if (meta) meta.textContent = "扫描中（通常 5–40 秒，取决于网卡与周边 AP 数量）";
    try {
      const r = await api("/api/wifi/scan" + (iface ? "?iface=" + encodeURIComponent(iface) : ""));
      this.renderAps(r);
      if (meta) meta.textContent = "共 " + (r.count || 0) + " 个 AP · 数据源 " + (r.source || "-");
    } catch (e) {
      this.err("wf-scan-err", e.message || "扫描失败");
      if (meta) meta.textContent = "";
      this.renderAps({ ok: false, items: [] });
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "扫描附近 AP"; }
    }
  },

  renderAps(r) {
    const body = this.$("wf-ap-body");
    if (!body) return;
    const items = (r && r.items) || [];
    if (!items.length) {
      body.innerHTML = '<tr><td colspan="6" class="dim">' + esc((r && r.error) || "没有扫到 AP") + "</td></tr>";
      return;
    }
    body.innerHTML = items.map((a) => {
      const ssid = esc(a.ssid || "");
      const sig = Number(a.signal) || 0;
      const bars = sig >= -55 ? "强" : sig >= -70 ? "中" : "弱";
      return "<tr>" +
        '<td class="mono">' + ssid + "</td>" +
        '<td class="mono">' + esc(a.bssid) + "</td>" +
        '<td class="mono">' + esc(a.chan || "-") + "</td>" +
        '<td class="mono">' + sig + ' dBm · ' + bars + "</td>" +
        '<td class="mono">' + esc(a.sec || "未知") + "</td>" +
        '<td><button class="btn btn-sm" type="button" data-bssid="' + esc(a.bssid) + '" data-chan="' + esc(a.chan || "") + '" data-ssid="' + ssid + '">抓包</button></td>' +
        "</tr>";
    }).join("");
  },

  _bssid(v) { return /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test((v || "").trim()); },
  _iface(v) { return /^[A-Za-z0-9_.-]{1,16}$/.test((v || "").trim()); },
  _path(v) { return /^\/[A-Za-z0-9_./-]{1,180}$/.test((v || "").trim()); },

  buildCapture() {
    const bssid = (this.$("wf-cap-bssid").value || "").trim();
    const chan = (this.$("wf-cap-chan").value || "").trim();
    const iface = (this.$("wf-cap-iface").value || "").trim();
    const name = (this.$("wf-cap-name").value || "").trim();
    this.err("wf-cap-err", "");
    if (!this._bssid(bssid)) { this.err("wf-cap-err", "BSSID 格式应为 AA:BB:CC:DD:EE:FF"); return null; }
    if (chan && !/^\d{1,3}$/.test(chan)) { this.err("wf-cap-err", "信道应为 1–196 的数字"); return null; }
    if (!this._iface(iface)) { this.err("wf-cap-err", "请填 monitor 接口名，如 wlan0mon"); return null; }
    if (name && !/^[A-Za-z0-9_-]{1,32}$/.test(name)) { this.err("wf-cap-err", "输出名只能用字母、数字、下划线、短横线"); return null; }
    const out = "/data/wifi/" + (name || "wifi-cap");
    const cmd = "mkdir -p /data/wifi && airodump-ng" + (chan ? " -c " + chan : "") +
      " --bssid " + bssid.toLowerCase() + " -w " + out + " " + iface;
    return cmd;
  },

  previewCapture() {
    const cmd = this.buildCapture();
    if (!cmd) return;
    this.lastCmd.cap = cmd;
    if (this.$("wf-cap-cmd")) this.$("wf-cap-cmd").textContent = cmd;
  },

  runCapture() {
    const cmd = this.buildCapture();
    if (!cmd) return;
    this.lastCmd.cap = cmd;
    if (this.$("wf-cap-cmd")) this.$("wf-cap-cmd").textContent = cmd;
    this.toTerminal(cmd, "抓包命令已在终端执行：抓到握手后按 Ctrl+C 停止，文件在 /data/wifi/");
  },

  buildCrack() {
    const cap = (this.$("wf-crack-cap").value || "").trim();
    const dict = (this.$("wf-crack-dict").value || "").trim();
    const bssid = (this.$("wf-cap-bssid").value || "").trim();
    this.err("wf-crack-err", "");
    if (!this._path(cap)) { this.err("wf-crack-err", "握手包路径需为绝对路径且只含字母数字 _ . / -，如 /data/wifi/ap-01.cap"); return null; }
    if (!this._path(dict)) { this.err("wf-crack-err", "字典路径需为绝对路径且只含字母数字 _ . / -，如 /usr/share/wordlists/rockyou.txt"); return null; }
    const cmd = "aircrack-ng -w " + dict + (this._bssid(bssid) ? " -b " + bssid.toLowerCase() : "") + " " + cap;
    return cmd;
  },

  previewCrack() {
    const cmd = this.buildCrack();
    if (!cmd) return;
    this.lastCmd.crack = cmd;
    if (this.$("wf-crack-cmd")) this.$("wf-crack-cmd").textContent = cmd;
  },

  runCrack() {
    const cmd = this.buildCrack();
    if (!cmd) return;
    this.lastCmd.crack = cmd;
    if (this.$("wf-crack-cmd")) this.$("wf-crack-cmd").textContent = cmd;
    this.toTerminal(cmd, "字典校验已在终端执行：命中会直接打印明文口令，长字典可能跑很久，可随时 Ctrl+C");
  },

  prepDict() {
    const cmd = 'mkdir -p /data/wifi /data/wifi/wordlists && ' +
      'if [ -f /usr/share/wordlists/rockyou.txt ]; then echo "rockyou 已就绪：/usr/share/wordlists/rockyou.txt"; ' +
      'elif [ -f /usr/share/wordlists/rockyou.txt.gz ]; then gunzip -k -f /usr/share/wordlists/rockyou.txt.gz && echo "已解压到 /usr/share/wordlists/rockyou.txt"; ' +
      'else echo "未内置 rockyou：可上传自己的字典到 /data/wifi/wordlists/"; fi';
    this.toTerminal(cmd, "正在准备字典与目录，完成后回本页填字典路径");
  },

  /* ---------- 自动踢线（deauth）：逼客户端重连，握手才会出现 ---------- */
  _num(v, def, min, max) {
    const n = parseInt((v || "").trim(), 10);
    if (!isFinite(n)) return def;
    return Math.max(min, Math.min(max, n));
  },

  _capFields() {
    const g = (id) => { const el = this.$(id); return el ? (el.value || "").trim() : ""; };
    const bssid = g("wf-cap-bssid"), chan = g("wf-cap-chan"), iface = g("wf-cap-iface");
    const name = g("wf-cap-name"), client = g("wf-cap-client");
    const deauth = this._num(g("wf-cap-deauth"), 5, 1, 20);
    const rounds = this._num(g("wf-cap-rounds"), 3, 1, 6);
    this.err("wf-cap-err", "");
    if (!this._bssid(bssid)) { this.err("wf-cap-err", "BSSID 格式应为 AA:BB:CC:DD:EE:FF"); return null; }
    if (chan && !/^\d{1,3}$/.test(chan)) { this.err("wf-cap-err", "信道应为 1–196 的数字"); return null; }
    if (!this._iface(iface)) { this.err("wf-cap-err", "请填 monitor 接口名，如 wlan0mon"); return null; }
    if (name && !/^[A-Za-z0-9_-]{1,32}$/.test(name)) { this.err("wf-cap-err", "输出名只能用字母、数字、下划线、短横线"); return null; }
    if (client && !this._bssid(client)) { this.err("wf-cap-err", "客户端 MAC 格式应为 AA:BB:CC:DD:EE:FF（留空表示广播踢线）"); return null; }
    return {
      bssid: bssid.toLowerCase(), chan, iface,
      name: name || "wifi-cap",
      client: client ? client.toLowerCase() : "",
      deauth, rounds,
    };
  },

  deauthOnce() {
    const f = this._capFields();
    if (!f) return;
    const cmd = "aireplay-ng -0 " + f.deauth + " -a " + f.bssid +
      (f.client ? " -c " + f.client : "") + " " + f.iface;
    this.toTerminal(cmd, "已发 " + f.deauth + " 个 deauth 包（" +
      (f.client ? "只针对客户端 " + f.client : "对该 AP 广播，整个 AP 的客户端都会掉线几秒") +
      "）；要抓握手，得同时让 airodump-ng 在 monitor 接口上抓包");
  },

  autoHandshake() {
    const f = this._capFields();
    if (!f) return;
    const out = "/data/wifi/" + f.name;
    const cap = out + "-01.cap";
    const grab = "airodump-ng" + (f.chan ? " -c " + f.chan : "") +
      " --bssid " + f.bssid + " -w " + out + " " + f.iface;
    const kick = "aireplay-ng -0 " + f.deauth + " -a " + f.bssid +
      (f.client ? " -c " + f.client : "") + " " + f.iface;
    const script = [
      "mkdir -p /data/wifi",
      "n=0",
      "while [ $n -lt " + f.rounds + " ]",
      "do n=$((n+1))",
      'echo "== 第 $n 轮：抓包约 18 秒 + 踢线 ' + f.deauth + ' 包 =="',
      "( timeout 20 " + grab + " >/dev/null 2>&1 & )",
      "sleep 7",
      kick + " >/dev/null 2>&1",
      "sleep 12",
      'pkill -f "airodump-ng.*' + f.name + '" >/dev/null 2>&1',
      "sleep 1",
      'if aircrack-ng ' + cap + ' 2>&1 | grep -qiE "[1-9][0-9]* handshake"',
      "then echo \"[OK] 已抓到握手包：" + cap + "\"; break",
      "fi",
      'echo "[x] 第 $n 轮没抓到握手，继续下一轮"',
      "done",
      "ls -l /data/wifi/" + f.name + "-*.cap 2>/dev/null | tail -3",
    ].join("; ");
    this.lastCmd.deauth = script;
    this.toTerminal(script, "自动握手已开始：每轮抓 18 秒 + 踢线，最多 " + f.rounds +
      " 轮，抓到就自动停；文件在 /data/wifi/" + f.name + "-01.cap");
  },

  /* ---------- GPU：hashcat 掩码爆破（不吃字典） ---------- */
  async loadGpu(manual) {
    const badge = this.$("wf-gpu-badge");
    if (badge) { badge.textContent = "探测中…"; badge.className = "badge"; }
    try {
      const r = await api("/api/wifi/gpu");
      if (badge) {
        badge.textContent = r.has_gpu ? "✓ GPU 可用" : "⚠ 仅 CPU（PoCL）";
        badge.className = "badge" + (r.has_gpu ? " ok" : " warn");
      }
      const note = this.$("wf-gpu-note");
      if (note) note.textContent = (r.note || "").slice(0, 160);
      this.gpu = r;
    } catch (e) {
      if (badge) { badge.textContent = "✗ 探测失败"; badge.className = "badge err"; }
      const note = this.$("wf-gpu-note");
      if (note) note.textContent = e.message || "Kali 侧不可达";
    }
  },

  _gpuCap() {
    const cap = (this.$("wf-gpu-cap").value || "").trim();
    if (!this._path(cap)) { this.err("wf-gpu-err", "握手包路径需为绝对路径，如 /data/wifi/xxx-01.cap"); return ""; }
    return cap;
  },

  gpuPrep() {
    const cap = this._gpuCap();
    if (!cap) return;
    this.err("wf-gpu-err", "");
    const cmd = "mkdir -p /data/wifi && hcxpcapngtool -o /data/wifi/wifi.22000 " + cap +
      " && wc -l /data/wifi/wifi.22000 && head -2 /data/wifi/wifi.22000";
    this.toTerminal(cmd, "已转换成 hashcat 22000 格式：/data/wifi/wifi.22000（行数必须 > 0）");
  },

  buildGpu() {
    const modeEl = this.$("wf-gpu-mode");
    const mode = modeEl ? modeEl.value : "d8";
    const maskRaw = (this.$("wf-gpu-mask") ? this.$("wf-gpu-mask").value || "" : "").trim();
    const ssidEl = this.$("wf-ai-ssid");
    const ssid = ssidEl ? (ssidEl.value || "").trim() : "";
    const sufEl = this.$("wf-gpu-suffix");
    const suf = sufEl ? (sufEl.value || "") : "";
    let mask = "";
    if (mode === "d6") mask = "?d?d?d?d?d?d";
    else if (mode === "d8") mask = "?d?d?d?d?d?d?d?d";
    else if (mode === "d10") mask = "?d?d?d?d?d?d?d?d?d?d";
    else if (mode === "phone") mask = "1?d?d?d?d?d?d?d?d?d?d";
    else if (mode === "mix") mask = (ssid || maskRaw).replace(/[^A-Za-z0-9_-]/g, "") + "?d?d?d?d";
    else mask = maskRaw;
    if (mask && suf) mask += suf;
    this.err("wf-gpu-err", "");
    if (!mask) { this.err("wf-gpu-err", "自定义掩码不能为空，例如 ?u?l?l?l?d?d?d?d 或 MyWifi?d?d"); return ""; }
    if (!/^[A-Za-z0-9?_.\- !@#]{1,72}$/.test(mask)) { this.err("wf-gpu-err", "掩码只能包含字符、数字、?d/?l/?u 等占位符、_ - . 和 ! @ #"); return ""; }
    const cmd = "hashcat -m 22000 -a 3 /data/wifi/wifi.22000 '" + mask +
      "' --potfile-path /data/wifi/hashcat.pot -O -w 3 --status --status-timer 15 --force";
    this.lastCmd.gpu = cmd;
    return cmd;
  },

  previewGpu() {
    const cmd = this.buildGpu();
    if (!cmd) return;
    if (this.$("wf-gpu-cmd")) this.$("wf-gpu-cmd").textContent = cmd;
  },

  runGpu() {
    const cmd = this.buildGpu();
    if (!cmd) return;
    if (this.$("wf-gpu-cmd")) this.$("wf-gpu-cmd").textContent = cmd;
    this.toTerminal(cmd, "掩码爆破已在终端开跑；命中会直接打印明文，跑完可点「看命中结果」");
  },

  showGpu() {
    const cmd = "hashcat -m 22000 /data/wifi/wifi.22000 --show --potfile-path /data/wifi/hashcat.pot";
    this.toTerminal(cmd, "下面是已命中的口令（没有输出说明还没破出来）");
  },

  /* ---------- 分阶段破解：先 GPU 掩码（含 ! @ # !@#）→ 再 rockyou，命中即停，全程终端流式 ---------- */
  async stageCrack() {
    const btn = this.$("wf-btn-stage");
    const old = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = "正在下发脚本…"; }
    this.err("wf-gpu-err", "");
    try {
      const r = await api("/api/wifi/crack", {
        method: "POST",
        body: JSON.stringify({ hashfile: "/data/wifi/wifi.22000", runtime: 900 }),
      });
      if (!r || !r.cmd) { this.err("wf-gpu-err", "脚本下发失败"); return; }
      if (this.$("wf-gpu-cmd")) this.$("wf-gpu-cmd").textContent = "bash /data/wifi/crack.sh";
      this.toTerminal(r.cmd, "分阶段破解已开始：先 GPU 掩码（数字 6/8 位、手机号、拼音形态，各带 ! @ # !@# 后缀），掩码全不中再跑 rockyou + 规则；命中即停，每阶段最长 15 分钟，全程在终端流式输出");
    } catch (e) {
      this.err("wf-gpu-err", e.message || "脚本下发失败");
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = old; }
    }
  },

  /* ---------- 字典：从加速源拉取 + 解压（终端流式） ---------- */
  async pullDict() {
    const name = (this.$("wf-dict-name") ? this.$("wf-dict-name").value || "" : "").trim();
    const base = (this.$("wf-dict-base") ? this.$("wf-dict-base").value || "" : "").trim();
    this.err("wf-dict-err", "");
    if (!name) { this.err("wf-dict-err", "先填字典文件名，如 rockyou.txt.gz"); return; }
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(name)) { this.err("wf-dict-err", "文件名只能字母、数字、下划线、点、短横线"); return; }
    if (!/^https?:\/\/[A-Za-z0-9_.:/%?=&+-]{4,200}$/.test(base)) { this.err("wf-dict-err", "字典源需为 http(s) 地址"); return; }
    try {
      const r = await api("/api/wifi/dict", {
        method: "POST",
        body: JSON.stringify({ name, base }),
      });
      if (!r || !r.cmd) { this.err("wf-dict-err", "生成拉取命令失败"); return; }
      this.toTerminal(r.cmd, "正在从字典源拉取 " + name + " 并解压到 /data/wifi/wordlists/（进度见上，大文件会跑一会儿）");
    } catch (e) {
      this.err("wf-dict-err", e.message || "拉取失败");
    }
  },

  /* ---------- AI 接管：只给无线名称 ---------- */
  async aiStart() {
    const g = (id) => { const el = this.$(id); return el ? (el.value || "").trim() : ""; };
    const ssid = g("wf-ai-ssid"), bssid = g("wf-ai-bssid"), chan = g("wf-ai-chan");
    const auth = this.$("wf-ai-auth");
    this.err("wf-ai-err", "");
    if (!ssid) { this.err("wf-ai-err", "先填无线名称（SSID），区分大小写"); return; }
    if (bssid && !this._bssid(bssid)) { this.err("wf-ai-err", "BSSID 格式应为 AA:BB:CC:DD:EE:FF，或留空让 AI 自己扫"); return; }
    if (chan && !/^\d{1,3}$/.test(chan)) { this.err("wf-ai-err", "信道应为数字，或留空让 AI 自己扫"); return; }
    if (!auth || !auth.checked) { this.err("wf-ai-err", "先勾选授权确认：已有客户对该无线网络的书面授权"); return; }
    const btn = this.$("wf-btn-ai");
    const meta = this.$("wf-ai-meta");
    if (btn) { btn.disabled = true; btn.textContent = "正在启动…"; }
    if (meta) meta.textContent = "";
    try {
      const r = await api("/api/wifi/ai", {
        method: "POST",
        body: JSON.stringify({
          ssid, bssid, chan,
          iface: (this.$("wf-iface") ? (this.$("wf-iface").value || "").trim() : ""),
          tier: this.tier, authorized: true,
        }),
      });
      const tid = r.task_id;
      if (!tid) { this.err("wf-ai-err", "启动失败：未返回任务编号"); return; }
      toast("WiFi 专项任务已启动，AI 开始接管（" + ssid + "）", "ok", 4200);
      closeOverlays();
      state.scanTid = tid;
      state.termTaskTid = tid;
      openStream(tid, tcScanTerm, scanHooks());
      TC.running = true;
      setTcRunningUI(true);
      const st = $("tc-state");
      if (st) st.textContent = "WiFi 专项执行中…";
      loadTasks();
    } catch (e) {
      this.err("wf-ai-err", e.message || "启动失败");
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "启动 AI 无线审计"; }
    }
  },


  toTerminal(cmd, hint) {
    // 抓包/爆破都是长任务：回到主终端跑，才有实时输出、计时与中断按钮。
    closeOverlays();
    setTimeout(() => {
      const inp = document.getElementById("tc-input");
      if (inp) inp.value = "";
      tcExecute(cmd);
      if (hint) tcSys(hint);
    }, 80);
  },
};

function initWifiView() {
  WifiUI.bind();
  WifiUI.loadStatus(false);
  WifiUI.loadGpu(false);
}

