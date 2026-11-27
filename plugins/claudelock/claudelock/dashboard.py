"""Single-file local dashboard (no external assets, no framework)."""

from __future__ import annotations

from . import __version__

HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ClaudeLock · 出口锁</title>
<style>
  :root{
    --bg:#0b0f14; --panel:#111823; --panel2:#0e141d; --line:#1f2b3a;
    --text:#dbe6f3; --muted:#7d8ea3; --ok:#3ddc97; --bad:#ff5d6c; --warn:#ffc857;
    --accent:#5aa9ff; --mono:ui-monospace,SFMono-Regular,Menlo,monospace;
  }
  *{box-sizing:border-box}
  body{margin:0;background:
    radial-gradient(1200px 600px at 10% -10%, #12263f 0%, transparent 55%),
    radial-gradient(900px 500px at 110% 0%, #1b1430 0%, transparent 50%), var(--bg);
    color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC","Hiragino Sans GB",sans-serif;}
  .wrap{max-width:1180px;margin:0 auto;padding:28px 22px 60px}
  header{display:flex;align-items:baseline;justify-content:space-between;gap:16px;flex-wrap:wrap}
  h1{font-size:19px;letter-spacing:.5px;margin:0;font-weight:650}
  h1 .dot{color:var(--accent)}
  .sub{color:var(--muted);font-size:12px;font-family:var(--mono)}
  .card{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--line);
        border-radius:14px;padding:18px 20px;margin-top:16px;box-shadow:0 10px 30px rgba(0,0,0,.25)}
  .hero{display:grid;grid-template-columns:1.35fr 1fr;gap:18px}
  @media(max-width:860px){.hero{grid-template-columns:1fr}}
  .statusline{display:flex;align-items:center;gap:14px}
  .pill{font-family:var(--mono);font-size:12px;letter-spacing:1.5px;padding:5px 11px;border-radius:999px;
        border:1px solid currentColor;text-transform:uppercase}
  .state-ok{color:var(--ok)} .state-blocked{color:var(--bad)} .state-verifying,.state-stale{color:var(--warn)}
  .state-paused,.state-disarmed{color:var(--muted)}
  .bignum{font-family:var(--mono);font-size:30px;line-height:1.1;letter-spacing:-.5px;margin:8px 0 2px}
  .reason{color:var(--text);font-size:13.5px;margin-top:8px;min-height:40px}
  .layout2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
  @media(max-width:860px){.layout2{grid-template-columns:1fr}}
  h2{font-size:12px;text-transform:uppercase;letter-spacing:1.6px;color:var(--muted);margin:0 0 12px;font-weight:600}
  .kv{display:grid;grid-template-columns:118px 1fr;gap:6px 12px;font-size:13px}
  .kv .k{color:var(--muted)}
  .kv .v{font-family:var(--mono);word-break:break-all}
  .bad{color:var(--bad)} .good{color:var(--ok)} .warn{color:var(--warn)} .muted{color:var(--muted)}
  table{width:100%;border-collapse:collapse;font-size:12.5px}
  td,th{padding:7px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
  th{color:var(--muted);font-weight:500;font-size:11px;text-transform:uppercase;letter-spacing:1px}
  tr:last-child td{border-bottom:0}
  .mono{font-family:var(--mono)}
  .check{display:flex;gap:10px;padding:7px 0;border-bottom:1px solid var(--line);font-size:13px}
  .check:last-child{border-bottom:0}
  .check .ico{width:18px;text-align:center;flex:0 0 18px;font-family:var(--mono)}
  .check .det{color:var(--muted);font-size:12px;margin-top:1px}
  .check .nm{font-family:var(--mono);font-size:12px;color:var(--text)}
  .ev{display:grid;grid-template-columns:64px 92px 1fr;gap:8px;padding:6px 0;border-bottom:1px dashed var(--line);font-size:12px}
  .ev:last-child{border-bottom:0}
  .ev .t{color:var(--muted);font-family:var(--mono)}
  .ev .k{font-family:var(--mono);font-size:11px;text-transform:uppercase}
  .k-allow{color:var(--ok)} .k-block,.k-verdict_block{color:var(--bad)} .k-verdict_pass{color:var(--ok)}
  .k-network,.k-tunnel_close{color:var(--warn)} .k-arm,.k-pause,.k-resume{color:var(--accent)}
  .btns{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}
  button{background:#172233;color:var(--text);border:1px solid var(--line);border-radius:9px;padding:8px 13px;
         font-size:12.5px;cursor:pointer;font-family:inherit}
  button:hover{border-color:var(--accent);color:#fff}
  button.primary{border-color:var(--ok);color:var(--ok)}
  button.danger{border-color:var(--bad);color:var(--bad)}
  .foot{margin-top:18px;color:var(--muted);font-size:11.5px;font-family:var(--mono)}
  .tag{display:inline-block;font-family:var(--mono);font-size:11px;border:1px solid var(--line);
       border-radius:5px;padding:1px 6px;color:var(--muted)}
  .err{color:var(--bad);font-size:12px;margin-top:8px;min-height:16px}
  .history-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px}
  .history-head h2{margin:0;color:var(--text);font-size:15px;letter-spacing:.4px}
  .history-tools{display:flex;align-items:center;gap:12px}
  .history-tools select{font:inherit;font-size:12px;background:var(--panel2);color:var(--text);
        border:1px solid var(--line);border-radius:6px;padding:5px 8px;color-scheme:dark}
  .history-list{max-height:305px;overflow:auto;overscroll-behavior:contain}
  .history-list table{table-layout:fixed}
  .history-list th{position:sticky;top:0;background:var(--panel)}
  .history-list th:nth-child(1){width:150px}
  .history-list th:nth-child(2){width:100px}
  .history-list th:nth-child(3){width:26%}
  .history-list td{overflow-wrap:anywhere;padding-block:10px}
  .history-list .tag{white-space:nowrap;color:var(--text)}
  .history-list .history-empty{text-align:center;padding:20px 8px;color:var(--muted)}
  @media(max-width:640px){
    .history-list table,.history-list tbody{display:block}
    .history-list thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
    .history-list tr{display:grid;grid-template-columns:1fr auto;gap:4px 8px;padding:10px 0;border-top:1px solid var(--line)}
    .history-list td{border:0;padding:0}
    .history-list td:nth-child(n+3),.history-list .history-empty{grid-column:1/-1}
    .history-list td:first-child{font-size:12px}
    .history-tools{gap:6px}
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>ClaudeLock <span class="dot">·</span> 出口锁</h1>
      <div class="sub">FAIL-CLOSED EGRESS GUARD FOR CLAUDE · v__VERSION__</div>
    </div>
    <div class="sub" id="meta">connecting…</div>
  </header>

  <div class="card hero">
    <div>
      <div class="statusline"><span class="pill" id="state">…</span><span class="mono muted" id="statecn"></span></div>
      <div class="bignum mono" id="egress">—</div>
      <div class="mono muted" id="egresssub">正在读取出口身份…</div>
      <div class="reason" id="reason"></div>
      <div class="btns">
        <button class="primary" onclick="act('/check','重新校验',false)">重新校验</button>
        <button onclick="act('/lock','上锁')">立即上锁</button>
        <button class="danger" onclick="act('/pause?minutes=5','暂停 5 分钟')">暂停 5 分钟</button>
        <button onclick="act('/resume','恢复锁定')">恢复锁定</button>
      </div>
      <div class="err" id="err"></div>
    </div>
    <div>
      <h2>锁定目标</h2>
      <div class="kv" id="policy"></div>
      <div class="btns">
        <button onclick="refresh()">刷新</button>
      </div>
    </div>
  </div>

  <section class="card" aria-labelledby="history-title">
    <div class="history-head">
      <h2 id="history-title">拦截记录</h2>
      <div class="history-tools">
        <span class="sub" id="history-count"></span>
        <select id="history-source" aria-label="筛选拦截来源">
          <option value="">全部来源</option>
          <option value="proxy">代理</option>
          <option value="hook">工具钩子</option>
        </select>
      </div>
    </div>
    <div class="history-list" tabindex="0" aria-label="最近的拦截记录">
      <table><thead><tr><th>本地时间</th><th>来源</th><th>目标</th><th>拦截原因</th></tr></thead>
        <tbody id="history-rows"><tr><td colspan="4" class="history-empty">正在读取…</td></tr></tbody>
      </table>
    </div>
    <div class="bad" id="history-error" role="status"></div>
  </section>

  <div class="layout2">
    <div class="card">
      <h2>判定项</h2>
      <div id="checks"><span class="muted">尚无判定</span></div>
    </div>
    <div class="card">
      <h2>探测源</h2>
      <table><thead><tr><th>源</th><th>结果</th><th>时延</th></tr></thead><tbody id="probes"></tbody></table>
      <h2 style="margin-top:16px">本机网络</h2>
      <div class="kv" id="net"></div>
    </div>
  </div>

  <div class="layout2">
    <div class="card">
      <h2>放行 / 阻断</h2>
      <div class="kv" id="stats"></div>
      <h2 style="margin-top:16px">活跃外发连接</h2>
      <table><thead><tr><th>目标</th><th>时长</th></tr></thead><tbody id="tunnels"></tbody></table>
    </div>
    <div class="card">
      <h2>事件</h2>
      <div id="events"><span class="muted">暂无事件</span></div>
    </div>
  </div>

  <div class="foot">
    proxy <span id="proxy">—</span> · control <span id="control">—</span> · pid <span id="pid">—</span> ·
    uptime <span id="uptime">—</span>
  </div>
</div>

<script>
const $ = (s) => document.querySelector(s);
const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtT = (ts) => ts ? new Date(ts * 1000).toLocaleTimeString('zh-CN', {hour12:false}) : '—';
const fmtDur = (s) => s == null ? '—' : (s < 60 ? Math.round(s) + 's' : Math.floor(s/60) + 'm' + String(Math.round(s%60)).padStart(2,'0') + 's');
const STATE_CN = {ok:'已锁定 · 持续校验通过', blocked:'阻断中 · 外发被拒绝', verifying:'校验中 · 未通过前一律阻断',
  stale:'校验过期 · 重新校验期间阻断', paused:'已暂停 · 仍然全部阻断', disarmed:'未上锁 · 全部阻断'};
const CHECKS_CN = {probe_quorum:'探测数量', ip_agreement:'出口 IP 一致性', country_agreement:'出口国家一致性',
  country_allowed:'出口国家白名单', country_not_blocked:'出口国家黑名单', asn_allowed:'出口 ASN 白名单',
  asn_not_blocked:'出口 ASN 黑名单', org_match:'运营商关键词', ip_prefix:'出口 IP 前缀',
  wifi_ssid:'Wi-Fi SSID 锁定', wifi_interface:'必须为 Wi-Fi', interface_allowed:'默认接口白名单',
  dns_servers:'DNS 白名单', guard_state:'guard 状态', internal_error:'内部错误'};

function token(force) {
  let t = sessionStorage.getItem('claudelock_token');
  if (!t || force) { t = prompt('控制令牌（~/.claudelock/control.token）') || ''; if (t) sessionStorage.setItem('claudelock_token', t); }
  return t;
}

async function act(path, label, needToken = true) {
  const t = needToken ? token(false) : '';
  if (needToken && !t) return;
  $('#err').textContent = label + '中…';
  try {
    const r = await fetch(path, {method:'POST', headers:{'X-ClaudeLock-Token': t}});
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || r.status);
    $('#err').textContent = label + '完成';
    await refresh();
  } catch (e) { $('#err').textContent = label + '失败：' + e.message; }
}

function renderChecks(checks) {
  if (!checks || !checks.length) return '<span class="muted">尚无判定</span>';
  return checks.map(c => {
    const ico = !c.required
      ? '<span class="muted">–</span>'
      : (c.ok ? '<span class="good">✓</span>' : '<span class="bad">✗</span>');
    return `<div class="check"><div class="ico">${ico}</div><div><div class="nm">${esc(CHECKS_CN[c.name] || c.name)}</div><div class="det">${esc(c.detail)}</div></div></div>`;
  }).join('');
}

function render(d) {
  const v = d.verdict || {};
  const st = d.state || 'verifying';
  $('#state').textContent = st;
  $('#state').className = 'pill state-' + st;
  $('#statecn').textContent = STATE_CN[st] || '';
  const e = v.egress || {};
  $('#egress').textContent = e.ip || '—';
  $('#egresssub').textContent = e.ip ? `${e.country || '?'} · ${e.asn || 'ASN?'} · ${e.org || ''}` : '尚无可用出口身份';
  $('#reason').textContent = v.reason || '尚未完成首次验证';
  $('#reason').className = 'reason ' + (st === 'ok' ? 'good' : (st === 'blocked' ? 'bad' : 'muted'));

  const c = d.config || {};
  $('#policy').innerHTML = [
    ['允许国家', (c.countries || []).join(', ') || '—'],
    ['阻断国家', (c.blocked_countries || []).join(', ') || '—'],
    ['ASN 白名单', (c.asns || []).join(', ') || '未限制'],
    ['运营商', (c.org_contains || []).join(', ') || '未限制'],
    ['IP 前缀', (c.ip_prefixes || []).join(', ') || '未限制'],
    ['SSID', (c.wifi_ssids || []).join(', ') || '未限制'],
    ['DNS 白名单', (c.dns_servers || []).join(', ') || '未限制'],
    ['校验节奏', `每 ${c.interval_seconds}s 探测 / 结果 ${c.ttl_seconds}s 有效 / quorum ${c.quorum}`],
  ].map(([k, val]) => `<div class="k">${esc(k)}</div><div class="v">${esc(val)}</div>`).join('');

  $('#checks').innerHTML = renderChecks(v.checks);

  const probes = (v.probes && v.probes.results) || [];
  $('#probes').innerHTML = probes.length ? probes.map(p =>
    `<tr><td class="mono">${esc(p.name)}</td><td>${p.ok ? '<span class="good">✓ ' + esc(p.country || '') + '</span>' : '<span class="bad">✗</span> <span class="muted">' + esc(p.error || '') + '</span>'}</td><td class="mono muted">${p.latency_ms == null ? '—' : p.latency_ms + 'ms'}</td></tr>`
  ).join('') : '<tr><td colspan="3" class="muted">—</td></tr>';

  const n = v.net || {};
  $('#net').innerHTML = [
    ['默认接口', n.interface || '—'],
    ['网关', n.gateway || '—'],
    ['本机 IP', n.local_ip || '—'],
    ['Wi-Fi SSID', n.ssid || ('未知' + (n.ssid_error ? ' · ' + n.ssid_error : ''))],
    ['系统 DNS', (n.dns_servers || []).join(', ') || '—'],
    ['判定时刻', fmtT(v.checked_at) + (v.age_seconds != null ? ` · ${v.age_seconds}s 前` : '')],
  ].map(([k, val]) => `<div class="k">${esc(k)}</div><div class="v">${esc(val)}</div>`).join('');

  const ctr = d.counters || {};
  $('#stats').innerHTML = [
    ['放行请求', ctr.allowed ?? 0],
    ['阻断请求', ctr.blocked ?? 0],
    ['被断开连接', ctr.tunnels_closed ?? 0],
    ['当前状态', d.armed ? 'armed' : 'not armed'],
  ].map(([k, val]) => `<div class="k">${esc(k)}</div><div class="v">${esc(val)}</div>`).join('');

  const tunnels = d.tunnels || [];
  $('#tunnels').innerHTML = tunnels.length ? tunnels.map(t =>
    `<tr><td class="mono">${esc(t.host)}:${esc(t.port)}</td><td class="mono muted">${fmtDur(t.age_seconds)}</td></tr>`
  ).join('') : '<tr><td colspan="2" class="muted">无</td></tr>';

  const ev = (d.events || []).slice().reverse();
  $('#events').innerHTML = ev.length ? ev.map(x =>
    `<div class="ev"><div class="t">${fmtT(x.ts)}</div><div class="k k-${esc(x.kind)}">${esc(x.kind)}</div><div>${esc(x.message)}</div></div>`
  ).join('') : '<span class="muted">暂无事件</span>';

  $('#proxy').textContent = (d.config || {}).proxy || '—';
  $('#control').textContent = (d.config || {}).control || '—';
  $('#pid').textContent = d.pid ?? '—';
  $('#uptime').textContent = fmtDur(d.uptime_seconds);
  $('#meta').textContent = `epoch ${d.epoch} · ${new Date().toLocaleTimeString('zh-CN', {hour12:false})}`;
}

let historyRows = null;
const historyDate = new Intl.DateTimeFormat('zh-CN', {
  year:'numeric', month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit', second:'2-digit', hour12:false
});
function renderHistory() {
  if (historyRows === null) return;
  const source = $('#history-source').value;
  const rows = historyRows.filter(x => !source || x.source === source);
  $('#history-count').textContent = rows.length + ' 条';
  const empty = source ? '暂无该来源的拦截记录' : '暂无拦截记录';
  $('#history-rows').innerHTML = rows.length ? rows.map(x =>
    `<tr><td class="mono muted">${esc(historyDate.format(x.ts * 1000))}</td><td><span class="tag">${x.source === 'proxy' ? '代理' : '工具钩子'}</span></td><td class="mono">${esc(x.target)}</td><td>${esc(x.reason)}</td></tr>`
  ).join('') : `<tr><td colspan="4" class="history-empty">${empty}</td></tr>`;
}
$('#history-source').addEventListener('change', renderHistory);

async function refreshHistory() {
  try {
    const r = await fetch('/interceptions', {cache:'no-store'});
    if (!r.ok) throw new Error(r.status);
    const {records} = await r.json();
    if (!historyRows || records.length !== historyRows.length || records[0]?.id !== historyRows[0]?.id) {
      historyRows = records;
      renderHistory();
    }
    $('#history-error').textContent = '';
  } catch (e) {
    if (historyRows === null) $('#history-rows').textContent = '';
    $('#history-error').textContent = '拦截记录暂时无法更新';
  } finally {
    setTimeout(refreshHistory, 2000);
  }
}

async function refresh() {
  try {
    const r = await fetch('/status', {cache: 'no-store'});
    if (!r.ok) throw new Error(r.status);
    render(await r.json());
  } catch (e) {
    $('#state').textContent = 'unreachable';
    $('#state').className = 'pill state-blocked';
    $('#reason').textContent = '无法连接 guard 控制端口：' + e.message;
  }
}

refreshHistory();
refresh();
setInterval(refresh, 1000);
</script>
</body>
</html>
"""


def render() -> str:
    return HTML.replace("__VERSION__", __version__)
