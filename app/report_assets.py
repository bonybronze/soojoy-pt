"""客户报告 HTML 的透明化外观 + 3D 资产云（无外部依赖，单文件内嵌）。

设计要点：
- 报告正文不再用实色底：body 透明，另起一层固定 #pt-bg 铺主站同一张动态背景图，
  表格/代码块/引用只留极淡半透明底，保证在白底或 GIF 上都可读；
- 资产云按 graph.asset_list() 的真实条目渲染，**有多少资产就是多少个光点**（不抽样、不封顶），
  点大小按资产类型/是否有漏洞区分，可拖拽旋转、滚轮缩放、悬停查看资产详情。
"""
from __future__ import annotations

import json
from typing import Any

# 主站/控制台同一张动态背景（报告与控制台同源，相对路径可用；离线打开时退化为深色底）
BG_URL = "/static/assets/bg.gif"

REPORT_EXTRA_CSS = """
/* ===== 报告透明化 + 3D 资产云 ===== */
html{background:#101210}
body{background:transparent !important;position:relative;padding:30px 18px 48px}
/* 数字雨底：逐条对齐主站 www.soojoy.net 的 body 写法 ——
   background-color:#101210 + url(/bg.gif) + repeat + 50px 42px + fixed，
   不加 opacity、不加遮罩层（主站也没有），否则雨点会被压成灰糊一片。 */
#pt-bg{position:fixed;inset:0;z-index:-2;background-color:#101210;
  background-image:url('__BG__');background-repeat:repeat;background-size:50px 42px;
  background-attachment:fixed;background-position:0 0;pointer-events:none}
/* 保留该层只为兼容旧结构，主站无遮罩，这里同样不铺任何颜色 */
#pt-veil{position:fixed;inset:0;z-index:-1;pointer-events:none;background:none}
.wrap{position:relative;z-index:1}
.bar,h1,h2,h3,p,li,th,td,strong,blockquote{text-shadow:0 1px 3px rgba(0,0,0,.75)}
table{background:transparent !important;table-layout:auto}
th{background:rgba(63,208,122,.10) !important;white-space:normal}
tbody tr{background:transparent !important}
tbody tr:nth-child(even){background:rgba(255,255,255,.02) !important}
th,td{word-break:break-word;overflow-wrap:anywhere}
/* 黑底块全部去掉：代码/引用只留一条细边和文字，不再铺实色板 */
pre,code,blockquote{background:transparent !important;-webkit-backdrop-filter:none;backdrop-filter:none}
pre{border:0;border-left:2px solid rgba(63,208,122,.34);border-radius:0;padding:6px 0 6px 12px;
  overflow-x:visible;max-width:none}
pre code{white-space:pre-wrap;word-break:break-all;color:#d3dae1}
code{border:0;padding:0 2px;color:#5be58f}
/* 报告里不出现任何滚动条（横向也不出现，长行直接换行） */
html,body{overflow-x:hidden}
table,pre,div,section{scrollbar-width:none}
table::-webkit-scrollbar,pre::-webkit-scrollbar,div::-webkit-scrollbar{width:0;height:0}
.hp-cloud{margin:26px 0 8px}
.hp-cloud .cloud-stat{color:#8fa0ad;font-size:12.5px;margin:2px 0 10px}
.cloud-box{position:relative;height:390px;border:1px solid var(--line);border-radius:12px;
  overflow:hidden;background:transparent}
#pt-cloud{display:block;width:100%;height:100%;background:transparent;cursor:grab;touch-action:none}
#pt-cloud:active{cursor:grabbing}
.cloud-tip{position:absolute;left:12px;bottom:8px;right:12px;font-size:12px;color:#8fa0ad;
  pointer-events:none;text-shadow:0 1px 3px #000}
/* 点击资产后的详情卡（悬停只看一行，点击看完整字段） */
.cloud-detail{position:absolute;right:10px;top:10px;width:min(320px,72%);max-height:calc(100% - 44px);
  overflow:auto;padding:10px 12px;border:1px solid rgba(120,200,160,.28);border-radius:10px;
  background:rgba(8,16,20,.72);-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px);
  font-size:12.5px;line-height:1.75;color:#cdd9e2;display:none;z-index:3}
.cloud-detail.on{display:block}
.cloud-detail b{color:#8ff5c8;font-weight:600}
.cloud-detail .cd-h{display:flex;justify-content:space-between;gap:10px;align-items:center;
  border-bottom:1px dashed rgba(120,200,160,.24);padding-bottom:6px;margin-bottom:6px}
.cloud-detail .cd-x{cursor:pointer;color:#8fa0ad;border:0;background:none;font-size:14px;padding:0 2px}
.cloud-detail .cd-row{margin:3px 0;color:#b9c7d2}
.cloud-detail .cd-row span{color:#8fa0ad}
.cloud-detail .cd-find{margin:6px 0 0;padding-left:16px;color:#ffb4b4}
@media (max-width:820px){.cloud-box{height:280px}}
"""

_CLOUD_JS = r"""
(function(){
  var A = window.__PT_ASSETS__ || [];
  var cv = document.getElementById('pt-cloud');
  if(!cv || !A.length) return;
  var ctx = cv.getContext('2d');
  var tip = document.getElementById('pt-cloud-tip');
  var W=0,H=0,DPR=1, rotY=.4, rotX=-.26, zoom=1, auto=true, drag=null, hover=null, nodes=[], edges=[];
  var COL={domain:'#7ef9d0',subdomain:'#4fd1ff',ip:'#ffd166',host:'#ffd166',port:'#ff9f43',
           service:'#b18cff',endpoint:'#6ee7b7',url:'#6ee7b7'};
  function size(){
    var b = cv.parentElement;
    W = Math.max(240, Math.floor(b.clientWidth - 2));
    H = Math.max(200, Math.floor(b.clientHeight - 2));
    DPR = Math.min(2, window.devicePixelRatio || 1);
    cv.width = Math.floor(W*DPR); cv.height = Math.floor(H*DPR);
    cv.style.width = W+'px'; cv.style.height = H+'px';
  }
  function build(){
    var n = A.length, g = Math.PI*(1+Math.sqrt(5));
    nodes = A.map(function(a,i){
      var t=(i+.5)/n, phi=Math.acos(Math.max(-1,Math.min(1,1-2*t))), th=g*i, r=.62+.38*((i%9)/8);
      return {a:a, p:[Math.sin(phi)*Math.cos(th)*r, Math.cos(phi)*r, Math.sin(phi)*Math.sin(th)*r]};
    });
    var idx={}; nodes.forEach(function(nd,i){ if(nd.a.id) idx[nd.a.id]=i; });
    edges=[];
    nodes.forEach(function(nd,i){
      var p=nd.a.parent_id;
      if(p && idx[p]!=null && idx[p]!==i) edges.push([i, idx[p]]);
    });
  }
  function project(){
    var cy=Math.cos(rotY), sy=Math.sin(rotY), cx=Math.cos(rotX), sx=Math.sin(rotX);
    var R=Math.min(W,H)*.42*zoom, ox=W/2, oy=H/2, F=2.4;
    nodes.forEach(function(nd){
      var p=nd.p, x=p[0]*cy-p[2]*sy, z=p[0]*sy+p[2]*cy, y=p[1]*cx-z*sx;
      z=p[1]*sx+z*cx;
      var k=F/(F+z);
      nd.x=ox+x*R*k; nd.y=oy+y*R*k; nd.z=z; nd.s=k;
    });
  }
  function paint(){
    if(!W) size();
    ctx.setTransform(DPR,0,0,DPR,0,0); ctx.clearRect(0,0,W,H);
    project();
    edges.forEach(function(e){
      var a=nodes[e[0]], b=nodes[e[1]]; if(!a||!b) return;
      var d=(a.z+b.z)/2;
      ctx.strokeStyle='rgba(120,240,200,'+Math.max(.05,.32*(.6-d))+')';
      ctx.lineWidth=1; ctx.beginPath(); ctx.moveTo(a.x,a.y); ctx.lineTo(b.x,b.y); ctx.stroke();
    });
    nodes.slice().sort(function(i,j){return j.z-i.z;}).forEach(function(nd){
      var risky = !!(nd.a.findings && nd.a.findings.length);
      var col = risky ? '#ff6b6b' : (COL[nd.a.kind] || '#a3b8c8');
      var r = Math.max(1.6, 3.6*nd.s);
      ctx.globalAlpha = Math.max(.25, Math.min(1,.5+nd.s*.55));
      ctx.fillStyle = col; ctx.beginPath(); ctx.arc(nd.x,nd.y,r,0,6.2832); ctx.fill();
      if(risky || hover===nd || nd===sel){
        ctx.globalAlpha=.22; ctx.beginPath(); ctx.arc(nd.x,nd.y,r*3.4,0,6.2832); ctx.fill();
      }
      ctx.globalAlpha=1;
    });
    nodes.filter(function(nd){return nd.z<-.1;}).slice(0,18).forEach(function(nd){
      var v=String(nd.a.value||''); if(!v) return;
      ctx.font='11px Consolas,Menlo,monospace'; ctx.textAlign='center';
      ctx.fillStyle='rgba(225,255,240,.85)';
      ctx.fillText(v.length>24? v.slice(0,23)+'…' : v, nd.x, nd.y-7*nd.s-3);
    });
  }
  function loop(){ requestAnimationFrame(loop); if(auto && !drag) rotY+=.0042; paint(); }
  // —— 点击看详情 ——
  var det = document.getElementById('pt-cloud-detail'), sel = null;
  var NAME={domain:'域名',subdomain:'子域名',ip:'IP 主机',host:'主机',port:'端口',service:'服务',
            endpoint:'路径/接口',url:'URL'};
  function esc(s){
    return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;')
      .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }
  function byId(id){
    for(var i=0;i<nodes.length;i++){ if(nodes[i].a.id===id) return nodes[i].a; }
    return null;
  }
  function showDetail(nd){
    sel = nd; if(!det) return;
    if(!nd){ det.className='cloud-detail'; det.innerHTML=''; return; }
    var a = nd.a, p = a.parent_id ? byId(a.parent_id) : null;
    var fs = a.findings || [];
    var rows = ''
      + '<div class="cd-row"><span>类型</span> · <b>' + esc(NAME[a.kind] || a.kind || '-') + '</b>'
      +   ' <span>(' + esc(a.kind) + ')</span></div>'
      + '<div class="cd-row"><span>资产</span> · <b>' + esc(a.value || '-') + '</b></div>'
      + '<div class="cd-row"><span>ID</span> · ' + esc(a.id || '-') + '</div>'
      + '<div class="cd-row"><span>上级</span> · ' + (p ? esc(p.value || p.kind || '-') : '无（入口资产）') + '</div>'
      + '<div class="cd-row"><span>状态</span> · ' + (a.tested ? '已测试' : '未测试') + '</div>'
      + '<div class="cd-row"><span>关联漏洞</span> · ' + (fs.length ? fs.length + ' 项' : '无') + '</div>';
    if(fs.length){
      rows += '<ul class="cd-find">' + fs.slice(0,12).map(function(f){
        var t = typeof f === 'string' ? f : (f.title || f.name || f.summary || JSON.stringify(f));
        return '<li>' + esc(t).slice(0,300) + '</li>';
      }).join('') + '</ul>';
    }
    det.innerHTML = '<div class="cd-h"><b>资产详情</b>'
      + '<button type="button" class="cd-x" aria-label="关闭">×</button></div>' + rows;
    det.className = 'cloud-detail on';
    var xb = det.querySelector('.cd-x');
    if(xb) xb.onclick = function(e){ e.stopPropagation(); showDetail(null); };
  }
  if(tip){ tip.textContent = '拖动旋转 · 滚轮缩放 · 点光点看资产详情（本图 ' + A.length + ' 个资产，一点一资产）'; }
  cv.addEventListener('pointerdown', function(e){
    drag={x:e.clientX,y:e.clientY,y0:rotX,x0:rotY,mv:0}; auto=false;
    try{cv.setPointerCapture(e.pointerId);}catch(_){}
  });
  cv.addEventListener('pointermove', function(e){
    if(drag){
      drag.mv = Math.max(drag.mv, Math.abs(e.clientX-drag.x) + Math.abs(e.clientY-drag.y));
      rotY=drag.x0+(e.clientX-drag.x)*.008;
      rotX=Math.max(-1.3,Math.min(1.3,drag.y0+(e.clientY-drag.y)*.006)); return;
    }
    var r=cv.getBoundingClientRect(), mx=e.clientX-r.left, my=e.clientY-r.top, best=null, bd=26;
    nodes.forEach(function(nd){ var d=Math.hypot(nd.x-mx,nd.y-my); if(d<bd){bd=d;best=nd;} });
    hover=best;
    if(tip){ tip.textContent = best ? (best.a.kind+' · '+(best.a.value||'-')
        + (best.a.findings&&best.a.findings.length? ' · 关联漏洞 '+best.a.findings.length : '')
        + (best.a.tested? ' · 已测':'') + ' · 点击看详情')
      : '拖动旋转 · 滚轮缩放 · 点光点看资产详情（本图 '+A.length+' 个资产，一点一资产）'; }
  });
  function nodeAt(e){
    var r=cv.getBoundingClientRect(), mx=e.clientX-r.left, my=e.clientY-r.top, best=null, bd=26;
    nodes.forEach(function(nd){ var d=Math.hypot(nd.x-mx,nd.y-my); if(d<bd){bd=d;best=nd;} });
    return best;
  }
  function stop(e){
    if(drag){
      var clicked = drag.mv < 6;
      drag=null; setTimeout(function(){auto=true;},2600);
      if(clicked && e && e.clientX != null){
        var nd = nodeAt(e);
        if(nd) showDetail(nd); else if(sel) showDetail(null);
      }
    } else if(sel){ showDetail(null); }
  }
  cv.addEventListener('pointerup', stop); cv.addEventListener('pointercancel', function(){ if(drag){drag=null; setTimeout(function(){auto=true;},2600);} });
  cv.addEventListener('pointerleave', function(){ hover=null; if(drag){drag=null; setTimeout(function(){auto=true;},2600);} });
  cv.addEventListener('wheel', function(e){ e.preventDefault();
    zoom=Math.max(.6,Math.min(2.6, zoom*(e.deltaY>0?.94:1.06))); }, {passive:false});
  window.addEventListener('resize', function(){ size(); });
  size(); build(); loop();
})();
"""


def _json_for_script(obj: Any) -> str:
    """内联到 <script> 的 JSON：转义 </ 防止提前闭合，并避免非 ASCII 转义膨胀。"""
    s = json.dumps(obj, ensure_ascii=False)
    return s.replace("</", "<\\/")


def build_cloud_html(assets: list[dict[str, Any]]) -> tuple[str, str]:
    """返回 (资产云 HTML 片段, 需要内联的脚本片段)。资产条数=光点条数。"""
    slim = []
    for a in assets or []:
        slim.append({
            "id": str(a.get("id") or ""),
            "kind": str(a.get("kind") or ""),
            "value": str(a.get("value") or "")[:120],
            "parent_id": str(a.get("parent_id") or ""),
            "findings": list(a.get("findings") or [])[:50],
            "tested": bool(a.get("tested")),
        })
    n = len(slim)
    risky = sum(1 for a in slim if a["findings"])
    section = (
        '<section class="hp-cloud">'
        '<h2>附录 · 资产云</h2>'
        f'<p class="cloud-stat">本次共记录 {n} 个资产，图上就有 {n} 个光点（一点一资产，未抽样）；'
        f'其中 {risky} 个资产关联到漏洞（红色光点）。</p>'
        '<div class="cloud-box"><canvas id="pt-cloud" aria-label="资产云（一点一资产）"></canvas>'
        '<div class="cloud-detail" id="pt-cloud-detail"></div>'
        '<div class="cloud-tip" id="pt-cloud-tip">拖动旋转 · 滚轮缩放 · 点光点看资产详情</div></div>'
        '</section>'
    )
    script = (
        "<script>window.__PT_ASSETS__=" + _json_for_script(slim) + ";</script>"
        "<script>" + _CLOUD_JS + "</script>"
    )
    return section, script
