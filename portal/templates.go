// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import (
	"html"
	"html/template"
	"net/http"
	"strings"
	"sync"
)

var (
	brandMu       sync.RWMutex
	brandSubtitle = "HOME WI-FI"
)

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) > max {
		return string(r[:max])
	}
	return s
}

func setBrandSubtitle(s string) {
	s = strings.TrimSpace(s)
	if s == "" {
		s = "HOME WI-FI"
	}
	s = truncateRunes(s, 42)
	brandMu.Lock()
	brandSubtitle = s
	brandMu.Unlock()
}

func getBrandSubtitle() string {
	brandMu.RLock()
	defer brandMu.RUnlock()
	return brandSubtitle
}

func renderLogoSVG() template.HTML {
	return template.HTML(strings.Replace(docaraLogoSVG, "__BRAND_SUBTITLE__", html.EscapeString(getBrandSubtitle()), 1))
}

type loginView struct {
	Username string
	Error    string
	LogoSVG  template.HTML
}

const docaraLogoSVG = `<svg class="docara-svg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 740 215">
<defs>
<linearGradient id="docaraGrad1" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#1b65f6"/><stop offset="50%" stop-color="#00d2ff"/><stop offset="100%" stop-color="#8b5cf6"/></linearGradient>
<linearGradient id="docaraGrad2" x1="0%" y1="100%" x2="100%" y2="0%"><stop offset="0%" stop-color="#4f46e5"/><stop offset="55%" stop-color="#0ea5e9"/><stop offset="100%" stop-color="#22d3ee"/></linearGradient>
<linearGradient id="pulseGrad" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" stop-color="#00f2fe"/><stop offset="40%" stop-color="#38bdf8"/><stop offset="70%" stop-color="#a855f7"/><stop offset="100%" stop-color="#00d2ff" stop-opacity="0.2"/></linearGradient>
<linearGradient id="araGrad" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" stop-color="#00d2ff"/><stop offset="100%" stop-color="#38bdf8"/></linearGradient>
<filter id="glow" x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="3.5" result="blur"/><feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
</defs>
<g transform="translate(148, 62) rotate(36)" filter="url(#glow)">
<path d="M -20,-28 A 34,34 0 0,1 20,-28" style="fill:none;stroke:url(#araGrad);stroke-width:7.5;stroke-linecap:round;"/>
<path d="M -31,-40 A 50,50 0 0,1 31,-40" style="fill:none;stroke:url(#araGrad);stroke-width:7.5;stroke-linecap:round;"/>
<path d="M -42,-52 A 66,66 0 0,1 42,-52" style="fill:none;stroke:url(#araGrad);stroke-width:7.5;stroke-linecap:round;"/>
</g>
<path d="M 70,42 H 122 A 58,58 0 0,1 180,100 A 58,58 0 0,1 122,158 H 60 L 69,146 H 122 A 46,46 0 0,0 168,100 A 46,46 0 0,0 122,54 H 70 Z" style="fill:url(#docaraGrad1);"/>
<path d="M 52,61 H 122 A 38,38 0 0,1 152,75 L 143,83 A 27,27 0 0,0 122,72 H 64 V 115 L 52,126 Z" style="fill:url(#docaraGrad2);"/>
<path d="M 140,77 H 150 V 103 L 140,94 Z" style="fill:#38bdf8;"/>
<path d="M 114,70 L 171,123 L 163,132 L 114,86 L 52,143 V 127 Z" style="fill:url(#docaraGrad2);"/>
<path d="M 109,102 H 119 V 111 H 128 V 121 H 119 V 130 H 109 V 121 H 100 V 111 H 109 Z" style="fill:#00f2fe;" filter="url(#glow)"/>
<path d="M 225,56 H 252 C 275,56 291,71 291,94 C 291,117 275,132 252,132 H 225 Z M 241,70 V 118 H 251 C 265,118 275,109 275,94 C 275,79 265,70 251,70 Z" style="fill:#fff;fill-rule:evenodd;"/>
<path d="M 341,55 C 364,55 381,72 381,94 C 381,116 364,133 341,133 C 318,133 301,116 301,94 C 301,72 318,55 341,55 Z M 341,69 C 327,69 317,80 317,94 C 317,108 327,119 341,119 C 355,119 365,108 365,94 C 365,80 355,69 341,69 Z" style="fill:#fff;fill-rule:evenodd;"/>
<path d="M 458,70 L 447,81 C 442,73 435,69 426,69 C 412,69 402,80 402,94 C 402,108 412,119 426,119 C 435,119 442,115 447,107 L 458,118 C 450,128 439,133 426,133 C 403,133 386,116 386,94 C 386,72 403,55 426,55 C 439,55 450,60 458,70 Z" style="fill:#fff;"/>
<path d="M 496,56 H 506 L 539,132 H 529 L 520,111 H 482 L 473,132 H 463 Z M 501,67 L 486,102 H 516 Z" style="fill:url(#araGrad);fill-rule:evenodd;"/>
<path d="M 551,56 H 579 C 595,56 605,65 605,79 C 605,91 597,99 585,101 L 606,132 H 595 L 575,102 H 560 V 132 H 551 Z M 560,65 V 93 H 578 C 589,93 596,88 596,79 C 596,70 589,65 578,65 Z" style="fill:url(#araGrad);fill-rule:evenodd;"/>
<path d="M 648,56 H 658 L 691,132 H 681 L 672,111 H 634 L 625,132 H 615 Z M 653,67 L 638,102 H 668 Z" style="fill:url(#araGrad);fill-rule:evenodd;"/>
<path d="M 85,152 H 215 L 228,136 L 242,174 L 258,118 L 274,166 L 286,144 L 298,152 H 690" style="fill:none;stroke:url(#pulseGrad);stroke-width:4.5;stroke-linecap:round;stroke-linejoin:round;" filter="url(#glow)"/>
<text x="462" y="182" text-anchor="middle" fill="#7dd3fc" font-family="'Segoe UI',Arial,sans-serif" font-size="14" font-weight="600" letter-spacing="4.5" opacity="0.85">__BRAND_SUBTITLE__</text>
</svg>`

const portalBaseCSS = `
*{margin:0;padding:0;border:0;font-family:'Segoe UI',system-ui,Arial,sans-serif;box-sizing:border-box}
html,body{width:100%;min-height:100vh;overflow-x:hidden;overflow-y:auto;-webkit-text-size-adjust:100%;background-color:#030914;background-image:radial-gradient(circle at 50% 35%,#0a2246 0%,#040d21 45%,#02050d 100%);background-attachment:fixed;color:#e2e8f0}
a{color:#00d2ff;text-decoration:none;font-weight:600}
.main{width:100%;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px 10px 28px}
.wrap{width:100%;max-width:430px;margin:0 auto;padding:22px 16px}
.docara-svg{width:100%;max-width:360px;height:auto;display:block;margin:0 auto 12px;overflow:visible}
h1{text-align:center;color:#fff;font-size:1.4rem;margin:4px 0 14px;word-break:break-word}
@keyframes fadeIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
.fadeIn{animation:fadeIn .5s both}
.info{color:#e2e8f0;text-align:center;margin-bottom:20px;font-size:14px;line-height:1.5}
.info.alert{color:#ff6b6b;font-weight:700}
.bt{opacity:.7;color:#7dd3fc;margin-top:16px;margin-bottom:0;font-size:12px;text-align:center}
.adm{display:block;text-align:center;margin-top:10px;color:#64748b;font-size:12px}
.ltr{direction:ltr;unicode-bidi:isolate;display:inline-block}
label.fld{position:relative;display:block;margin-bottom:14px}
.ico{width:16px;height:16px;position:absolute;top:14px;left:14px;color:#64748b;pointer-events:none}
input[type=text],input[type=password]{width:100%;border:1px solid rgba(255,255,255,.85);height:44px;padding:3px 16px 3px 40px;border-radius:6px;background:#fff;color:#0f172a;font-size:14px;outline:0}
input[type=text]:focus,input[type=password]:focus{border-color:#00d2ff;box-shadow:0 0 10px rgba(0,210,255,.6)}
.btn-grad,input[type=submit]{background:linear-gradient(90deg,#1b65f6 0%,#00d2ff 100%);color:#fff;border:0;cursor:pointer;text-align:center;width:100%;height:44px;line-height:44px;border-radius:6px;font-weight:700;font-size:15px;box-shadow:0 4px 15px rgba(0,210,255,.25);display:block}
.btn-sub{background:rgba(30,41,59,.85);border:1px solid rgba(0,210,255,.28);color:#cbd5e1;height:40px;line-height:38px;border-radius:6px;text-align:center;font-weight:700;font-size:13px;display:block;margin-top:8px}
table{width:100%;table-layout:fixed;border-collapse:collapse;margin-bottom:14px;background:rgba(10,34,70,.42);border:1px solid rgba(0,210,255,.22);border-radius:10px;overflow:hidden}
table td{padding:8px 8px;border-bottom:1px solid rgba(0,210,255,.12);color:#e2e8f0;font-size:13px;line-height:1.4;vertical-align:top;word-wrap:break-word;overflow-wrap:anywhere}
table td:first-child{color:#7dd3fc;font-weight:600;text-align:right;width:36%;border-right:1px solid rgba(0,210,255,.12)}
table td:last-child{padding-left:10px;text-align:left;width:64%}
table tr:last-child td{border-bottom:none}
.main-val{color:#fff;font-weight:700;display:block}
.device-val{color:#38bdf8;font-weight:700;display:block}
.mac-val{color:#e2e8f0;font-family:Consolas,monospace;font-size:12.5px;font-weight:600;display:block}
.quota-val{color:#00f2fe;font-weight:700;display:block}
.session-val{color:#38bdf8;font-weight:700;display:block}
.stack-main{display:block;line-height:1.4;font-weight:700}
.stack-main span{display:block}
.sub-line{font-size:11.5px;color:#94a3b8;display:block;margin-top:3px;line-height:1.45}
.badge-online{display:inline-block;font-size:.78em;padding:1px 7px;border-radius:10px;background:rgba(34,197,94,.18);color:#4ade80;margin-top:3px}
.badge-vpn{display:inline-block;font-size:.78em;padding:2px 8px;border-radius:10px;background:rgba(99,102,241,.22);color:#c7d2fe;border:1px solid rgba(129,140,248,.45);margin-top:4px}
.dev-item{display:block;margin-top:7px;padding-top:7px;border-top:1px dashed rgba(255,255,255,.14);line-height:1.45}
.dev-item:first-child{margin-top:0;padding-top:0;border-top:none}
.dev-title{display:block;color:#f8fafc;font-weight:700;margin-bottom:2px}
.quota-bar-wrap{width:100%;height:7px;background:rgba(255,255,255,.1);border-radius:10px;margin-top:6px;overflow:hidden}
.quota-bar-fill{height:100%;background:linear-gradient(90deg,#00f2fe 0%,#1b65f6 100%);border-radius:10px;transition:width .4s ease}
.exp-box{direction:rtl;text-align:right;padding:7px 9px;border-radius:8px;font-weight:700;font-size:12.5px;line-height:1.5;border:1px solid rgba(74,222,128,.35);background:rgba(16,185,129,.12);color:#4ade80}
.exp-box.warn{border-color:rgba(251,191,36,.45);background:rgba(245,158,11,.14);color:#fcd34d}
.exp-box.crit{border-color:rgba(248,113,113,.55);background:rgba(220,38,38,.18);color:#fca5a5}
.exp-box .exp-sub{display:block;font-size:11px;font-weight:600;color:#cbd5e1;margin-top:3px}
`

var loginTpl = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta http-equiv="pragma" content="no-cache"><meta http-equiv="expires" content="-1">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>DOCARA Hotspot - Log in</title>
<style>` + portalBaseCSS + `</style>
</head><body class="dark"><div class="main"><div class="wrap fadeIn">
<form name="login" action="/login" method="post">
{{.LogoSVG}}
<p class="info {{if .Error}}alert{{end}}">{{if .Error}}{{.Error}}{{else}}Please log in to use DOCARA internet hotspot service{{end}}</p>
<label class="fld">
  <svg class="ico" viewBox="0 0 24 24" fill="currentColor"><path d="M12 12c2.7 0 5-2.3 5-5s-2.3-5-5-5-5 2.3-5 5 2.3 5 5 5zm0 2c-3.3 0-10 1.7-10 5v3h20v-3c0-3.3-6.7-5-10-5z"/></svg>
  <input name="username" type="text" value="{{.Username}}" placeholder="Username / Voucher Code" required autofocus autocomplete="username">
</label>
<label class="fld">
  <svg class="ico" viewBox="0 0 24 24" fill="currentColor"><path d="M18 8h-1V6c0-2.8-2.2-5-5-5S7 3.2 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.7 1.4-3.1 3.1-3.1s3.1 1.4 3.1 3.1v2z"/></svg>
  <input name="password" type="password" placeholder="Password (optional for code-only voucher)" autocomplete="current-password">
</label>
<input type="submit" value="Connect">
</form>
<a class="adm" href="/admin">Admin Control Panel</a>
<p class="bt">Powered by Dr. Ahmed Reda Abdella</p>
</div></div></body></html>`))

var statusTpl = template.Must(template.New("status").Parse(`<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta http-equiv="pragma" content="no-cache"><meta http-equiv="expires" content="-1">
<meta name="viewport" content="width=device-width,initial-scale=1.0,maximum-scale=1.0,user-scalable=no">
<title>DOCARA Hotspot - Status</title>
<style>` + portalBaseCSS + `</style>
</head><body class="dark"><div class="main"><div class="wrap fadeIn">
{{.LogoSVG}}
<h1>Hi, {{.Username}}!</h1>
<table>
<tr>
  <td>Username</td>
  <td>
    <span class="main-val">🟢 {{.Username}}</span>
    <span id="devCountBadge" class="badge-online">{{.ActiveCount}} / {{.MaxDevices}} Dev</span>
    <div id="voucherModeWrap" style="{{if not .IsVoucher}}display:none{{end}};margin-top:4px">
      <span id="voucherModeBadge" class="badge-vpn" style="background:rgba(168,85,247,.22);color:#e9d5ff;border-color:rgba(192,132,252,.55)">🎟️ Voucher{{if .VoucherBatch}} • {{.VoucherBatch}}{{end}}</span>
    </div>
    <span id="quotaModeSub" class="sub-line">{{if .IsPS}}🎮 PlayStation Quota (VPN Locked){{else}}🌐 Main Internet Quota{{end}}</span>
    <div id="vpnStatusWrap" style="{{if not .VPNLock}}display:none{{end}}">
      <span class="badge-vpn" id="vpnStatusBadge">🔒 SNI: {{if .LastSNI}}{{.LastSNI}}{{else}}Waiting VPN{{end}} (T:{{.ActiveTunnels}} B:{{.BlockedCount}})</span>
    </div>
  </td>
</tr>
<tr id="expRow" style="{{if not .HasExpiry}}display:none{{end}}">
  <td>Subscription</td>
  <td>
    <div id="expBox" class="exp-box">
      <div id="expCountdown">⏳ جاري الحساب...</div>
      <span id="expDateLine" class="exp-sub"></span>
    </div>
  </td>
</tr>
<tr><td>Device Name</td><td><span id="devName" class="device-val">{{.DeviceName}}</span></td></tr>
<tr><td>IP Address</td><td><span class="main-val">{{.IP}}</span></td></tr>
<tr><td>MAC Address</td><td><span class="mac-val">{{.MAC}}</span></td></tr>
<tr>
  <td>Live Speed</td>
  <td>
    <span class="main-val" id="liveSpd">↓ {{.SpeedDn}} | ↑ {{.SpeedUp}}</span>
    <span class="sub-line" id="spdLimit">Limit: {{.SpeedLimitStr}}</span>
  </td>
</tr>
<tr><td>Session Uptime</td><td><span class="main-val" id="uptime">{{.Uptime}}</span></td></tr>
<tr>
  <td>Device Used</td>
  <td><div id="sessMain" class="session-val stack-main"></div><div id="sessSub" class="sub-line"></div></td>
</tr>
<tr id="multiDevRow" style="{{if eq .ActiveCount 0}}display:none{{end}}">
  <td>Active Devices</td>
  <td><div id="multiDevList" class="sub-line" style="margin-top:0"></div></td>
</tr>
<tr id="allSessRow" style="{{if not .ShowAllSess}}display:none{{end}}">
  <td>All Devs Session</td>
  <td><div id="allSessMain" class="session-val stack-main"></div><div id="allSessSub" class="sub-line"></div></td>
</tr>
<tr>
  <td>Total Used</td>
  <td><div id="totUsedMain" class="session-val stack-main"></div><div id="totUsedSub" class="sub-line"></div></td>
</tr>
<tr>
  <td>Total Quota</td>
  <td><div id="startMain" class="main-val stack-main"></div><div id="startSub" class="sub-line"></div></td>
</tr>
<tr>
  <td>Remaining Quota</td>
  <td>
    <div id="remMain" class="quota-val stack-main"></div>
    <div id="remSub" class="sub-line"></div>
    <div class="quota-bar-wrap"><div id="qBarFill" class="quota-bar-fill" style="width:{{.RemPct}}%"></div></div>
  </td>
</tr>
</table>
<a class="btn-grad" href="/logout">Log out</a>
<a class="btn-sub" href="/logout?all=1">Log out all devices</a>
<p class="bt">Powered by Dr. Ahmed Reda Abdella</p>
</div></div>
<script>
function escH(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
function fmtShortWE(b){b=Math.max(0,Number(b)||0);if(b>=1e9)return(b/1e9).toFixed(2)+' GB';if(b>=1e6)return(b/1e6).toFixed(2)+' MB';return(b/1e3).toFixed(2)+' KB';}
function fmtShortMK(b){b=Math.max(0,Number(b)||0);if(b>=1073741824)return(b/1073741824).toFixed(2)+' GB';if(b>=1048576)return(b/1048576).toFixed(2)+' MB';return(b/1024).toFixed(2)+' KB';}
function fmtDualShort(b){return '<span>WE: '+fmtShortWE(b)+'</span><span>MK: '+fmtShortMK(b)+'</span>';}
function fmtWEP(b){b=Math.max(0,Math.floor(Number(b)||0));return Math.floor(b/1e9)+'GB '+Math.floor((b%1e9)/1e6)+'MB '+Math.floor((b%1e6)/1e3)+'KB';}
function fmtMKP(b){b=Math.max(0,Math.floor(Number(b)||0));return Math.floor(b/1073741824)+'GB '+Math.floor((b%1073741824)/1048576)+'MB '+Math.floor((b%1048576)/1024)+'KB';}
function fmtDualFull(b){b=Math.max(0,Math.floor(Number(b)||0));return 'WE: '+fmtWEP(b)+'<br>MK: '+fmtMKP(b)+'<br>'+b+' B';}
function pad2(n){return n<10?'0'+n:String(n);}

var expState={has:false,remSec:0,syncMono:0,dateStr:'',pending:false,clockOK:false};
function monoNow(){return (window.performance&&performance.now)?performance.now():Date.now();}

function renderExpiryTick(){
  var row=document.getElementById('expRow');
  if(!expState.has){row.style.display='none';return;}
  row.style.display='';
  var box=document.getElementById('expBox');
  var cd=document.getElementById('expCountdown');
  var dl=document.getElementById('expDateLine');
  if(expState.pending){
    box.className='exp-box';
    cd.textContent='⏳ يبدأ العد عند أول تسجيل دخول';
    dl.textContent='';
    return;
  }
  if(!expState.clockOK && expState.remSec<0){
    box.className='exp-box warn';
    cd.textContent='🕒 جاري مزامنة ساعة القاهرة...';
    dl.innerHTML=expState.dateStr?('تاريخ الانتهاء: <span class="ltr">'+escH(expState.dateStr)+'</span>'):'';
    return;
  }
  var elapsed=Math.floor((monoNow()-expState.syncMono)/1000);
  var rem=Math.max(0,Math.floor(expState.remSec-elapsed));
  if(rem<=0){
    box.className='exp-box crit';
    cd.textContent='⌛ انتهت صلاحية الاشتراك';
    dl.innerHTML=expState.dateStr?('انتهى في: <span class="ltr">'+escH(expState.dateStr)+'</span> (القاهرة)'):'';
    return;
  }
  var d=Math.floor(rem/86400);
  var h=Math.floor((rem%86400)/3600);
  var m=Math.floor((rem%3600)/60);
  var s=rem%60;
  if(rem<=86400){box.className='exp-box crit';}
  else if(rem<=3*86400){box.className='exp-box warn';}
  else{box.className='exp-box';}
  cd.innerHTML='⏳ <span class="ltr">'+pad2(d)+'</span> يوم : <span class="ltr">'+pad2(h)+'</span> ساعة : <span class="ltr">'+pad2(m)+'</span> دقيقة : <span class="ltr">'+pad2(s)+'</span> ثانية';
  dl.innerHTML=expState.dateStr?('ينتهي في: <span class="ltr">'+escH(expState.dateStr)+'</span> (توقيت القاهرة)'):'';
}

function applyData(d){
  if(!d.active){window.location.href='/login';return;}
  expState.has=!!d.has_expiry;
  expState.remSec=Number(d.expiry_rem_sec||0);
  expState.syncMono=monoNow();
  expState.dateStr=d.expiry_date_cairo||'';
  expState.pending=!!d.expiry_pending;
  expState.clockOK=!!d.clock_synced;
  renderExpiryTick();

  document.getElementById('devName').textContent=d.device_name;
  document.getElementById('devCountBadge').textContent=d.active_count+' / '+d.max_devices+(d.active_count>1?' Devs':' Dev');
  var vmw=document.getElementById('voucherModeWrap');
  if(vmw){
    vmw.style.display=d.is_voucher?'':'none';
    if(d.is_voucher){
      document.getElementById('voucherModeBadge').textContent='🎟️ Voucher'+(d.voucher_batch?(' • '+d.voucher_batch):'');
    }
  }
  document.getElementById('quotaModeSub').textContent=d.is_ps?'🎮 PlayStation Quota (VPN Locked)':'🌐 Main Internet Quota';
  var vw=document.getElementById('vpnStatusWrap');
  vw.style.display=d.vpn_lock?'':'none';
  if(d.vpn_lock){
    document.getElementById('vpnStatusBadge').textContent='🔒 SNI: '+(d.last_sni||'Waiting VPN')+' (T:'+d.active_tunnels+' B:'+d.blocked_count+')';
  }
  document.getElementById('liveSpd').textContent='↓ '+d.speed_dn+' | ↑ '+d.speed_up;
  document.getElementById('spdLimit').textContent='Limit: '+d.speed_limit_str;
  document.getElementById('uptime').textContent=d.uptime;
  document.getElementById('sessMain').innerHTML=fmtDualShort(d.dev_sess_bytes);
  document.getElementById('sessSub').innerHTML=fmtDualFull(d.dev_sess_bytes);
  document.getElementById('allSessRow').style.display=d.show_all_sess?'':'none';
  document.getElementById('allSessMain').innerHTML=fmtDualShort(d.all_sess_bytes);
  document.getElementById('allSessSub').innerHTML=fmtDualFull(d.all_sess_bytes);
  document.getElementById('totUsedMain').innerHTML=fmtDualShort(d.tot_used_bytes);
  document.getElementById('totUsedSub').innerHTML=fmtDualFull(d.tot_used_bytes);
  if(d.tot_quota_bytes>0){
    document.getElementById('startMain').innerHTML=fmtDualShort(d.tot_quota_bytes);
    document.getElementById('startSub').innerHTML=fmtDualFull(d.tot_quota_bytes);
    document.getElementById('remMain').innerHTML=fmtDualShort(d.rem_bytes);
    document.getElementById('remSub').innerHTML=fmtDualFull(d.rem_bytes);
    document.getElementById('qBarFill').style.width=d.rem_pct+'%';
  }else{
    document.getElementById('startMain').innerHTML='<span>∞ Unlimited Data</span>';
    document.getElementById('startSub').textContent='Time-based voucher (no data cap)';
    document.getElementById('remMain').innerHTML='<span>∞ Unlimited</span>';
    document.getElementById('remSub').textContent='Tracked by remaining time';
    document.getElementById('qBarFill').style.width='100%';
  }
  if(d.devices&&d.devices.length>0){
    document.getElementById('multiDevRow').style.display='';
    document.getElementById('multiDevList').innerHTML=d.devices.map(function(x){
      var lbl=escH(x.name)+(x.is_self?' (This Device)':'')+' • '+escH(x.speed);
      return '<div class="dev-item"><span class="dev-title">📱 '+lbl+'</span>'+fmtDualFull(x.bytes)+'</div>';
    }).join('');
  }
}

async function poll(){try{var r=await fetch('/api/status',{cache:'no-store'});var d=await r.json();applyData(d);}catch(e){}}
poll();
setInterval(poll,3000);
setInterval(renderExpiryTick,1000);
</script></body></html>`))

var logoutTpl = template.Must(template.New("logout").Parse(`<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta http-equiv="pragma" content="no-cache"><meta http-equiv="expires" content="-1">
<meta name="viewport" content="width=device-width,initial-scale=1.0,maximum-scale=1.0,user-scalable=no">
<title>DOCARA Hotspot - Log out</title>
<style>` + portalBaseCSS + `</style>
</head><body class="dark"><div class="main"><div class="wrap fadeIn">
{{.LogoSVG}}
<h1>You have just logged out!</h1>
<table>
<tr><td>Username</td><td><span class="main-val">🔴 {{.Username}}</span></td></tr>
<tr><td>Device Name</td><td><span class="device-val">{{.DeviceName}}</span></td></tr>
<tr><td>IP Address</td><td><span class="main-val">{{.IP}}</span></td></tr>
<tr><td>MAC Address</td><td><span class="mac-val">{{.MAC}}</span></td></tr>
<tr><td>Cause</td><td><span class="main-val">{{.Cause}}</span></td></tr>
<tr><td>Session Uptime</td><td><span class="main-val">{{.Uptime}}</span></td></tr>
<tr><td>Device Session Used</td><td><div id="sM" class="session-val stack-main"></div><div id="sS" class="sub-line"></div></td></tr>
<tr style="{{if not .ShowAllSess}}display:none{{end}}"><td>All Devs Session</td><td><div id="aM" class="session-val stack-main"></div><div id="aS" class="sub-line"></div></td></tr>
<tr><td>Total Used</td><td><div id="uM" class="session-val stack-main"></div><div id="uS" class="sub-line"></div></td></tr>
<tr><td>Total Quota</td><td><div id="qM" class="main-val stack-main"></div><div id="qS" class="sub-line"></div></td></tr>
<tr><td>Remaining Quota</td><td><div id="rM" class="quota-val stack-main"></div><div id="rS" class="sub-line"></div></td></tr>
</table>
<a class="btn-grad" href="/login?nocookie=1">Log in again</a>
<p class="bt">Powered by Dr. Ahmed Reda Abdella</p>
</div></div>
<script>
function fmtSWE(b){b=Math.max(0,Number(b)||0);if(b>=1e9)return(b/1e9).toFixed(2)+' GB';if(b>=1e6)return(b/1e6).toFixed(2)+' MB';return(b/1e3).toFixed(2)+' KB';}
function fmtSMK(b){b=Math.max(0,Number(b)||0);if(b>=1073741824)return(b/1073741824).toFixed(2)+' GB';if(b>=1048576)return(b/1048576).toFixed(2)+' MB';return(b/1024).toFixed(2)+' KB';}
function dS(b){return '<span>WE: '+fmtSWE(b)+'</span><span>MK: '+fmtSMK(b)+'</span>';}
function dF(b){b=Math.max(0,Math.floor(Number(b)||0));return 'WE: '+Math.floor(b/1e9)+'GB '+Math.floor((b%1e9)/1e6)+'MB '+Math.floor((b%1e6)/1e3)+'KB<br>MK: '+Math.floor(b/1073741824)+'GB '+Math.floor((b%1073741824)/1048576)+'MB '+Math.floor((b%1048576)/1024)+'KB<br>'+b+' B';}
function setB(m,s,v){document.getElementById(m).innerHTML=dS(v);document.getElementById(s).innerHTML=dF(v);}
setB('sM','sS',{{.DevSessBytes}});
setB('aM','aS',{{.AllSessBytes}});
setB('uM','uS',{{.TotUsedBytes}});
var qVal={{.TotQuotaBytes}};
if(qVal>0){
  setB('qM','qS',qVal);
  setB('rM','rS',{{.RemBytes}});
}else{
  document.getElementById('qM').innerHTML='<span>∞ Unlimited Data</span>';
  document.getElementById('qS').textContent='Time-based voucher';
  document.getElementById('rM').innerHTML='<span>∞ Unlimited</span>';
  document.getElementById('rS').textContent='Time-based voucher';
}
</script></body></html>`))

var adminLoginTpl = template.Must(template.New("admin_login").Parse(`<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DOCARA Admin Login {{.AppVersion}}</title>
<style>
body{font-family:'Segoe UI',system-ui,sans-serif;background:#030914;background-image:radial-gradient(circle at 50% 35%,#0a2246 0%,#040d21 45%,#02050d 100%);color:#e2e8f0;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:14px}
.card{background:rgba(16,32,58,.82);border:1px solid rgba(0,210,255,.28);padding:28px;border-radius:16px;width:92%;max-width:360px;box-shadow:0 15px 35px rgba(0,0,0,.55)}
.docara-svg{width:100%;max-width:265px;height:auto;display:block;margin:0 auto 10px}
small{display:block;text-align:center;color:#94a3b8;margin-bottom:16px;font-size:12.5px}
input{width:100%;padding:12px;margin:8px 0;border:1px solid #334155;border-radius:10px;background:#0b1120;color:#fff;box-sizing:border-box;direction:ltr}
input:focus{outline:none;border-color:#00d2ff;box-shadow:0 0 8px rgba(0,210,255,.35)}
button{width:100%;padding:12px;margin-top:12px;border:0;border-radius:10px;background:linear-gradient(90deg,#1b65f6,#00d2ff);color:#fff;font-weight:700;font-size:15px;cursor:pointer;box-shadow:0 4px 15px rgba(0,210,255,.25)}
.err{background:#7f1d1d;color:#fecaca;padding:10px;border-radius:8px;text-align:center;font-size:13px;margin-bottom:10px}
.bt{text-align:center;color:#7dd3fc;opacity:.7;font-size:11.5px;margin-top:16px}
</style></head><body><div class="card">
{{.LogoSVG}}<small>لوحة تحكم الأدمن • DOCARA {{.AppVersion}}</small>
{{if .Error}}<div class="err">{{.Error}}</div>{{end}}
<form method="POST" action="/admin/login">
<input name="username" placeholder="اسم الأدمن" value="admin" required>
<input name="password" type="password" placeholder="كلمة مرور الأدمن" required autofocus>
<button type="submit">دخول لوحة التحكم</button>
</form>
<div class="bt">Powered by Dr. Ahmed Reda Abdella</div>
</div></body></html>`))

func renderLogin(w http.ResponseWriter, username, errMsg string) {
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = loginTpl.Execute(w, loginView{Username: username, Error: errMsg, LogoSVG: renderLogoSVG()})
}

func renderStatus(w http.ResponseWriter, data StatusPayload) {
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = statusTpl.Execute(w, struct {
		StatusPayload
		LogoSVG template.HTML
	}{StatusPayload: data, LogoSVG: renderLogoSVG()})
}

func renderLogout(w http.ResponseWriter, rec *LogoutReceipt) {
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = logoutTpl.Execute(w, struct {
		*LogoutReceipt
		LogoSVG template.HTML
	}{LogoutReceipt: rec, LogoSVG: renderLogoSVG()})
}

func renderAdminLogin(w http.ResponseWriter, errMsg string) {
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = adminLoginTpl.Execute(w, struct {
		Error      string
		LogoSVG    template.HTML
		AppVersion string
	}{Error: errMsg, LogoSVG: renderLogoSVG(), AppVersion: appVersion})
}

func renderAdminPage(w http.ResponseWriter) {
	setNoCacheHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = adminTpl.Execute(w, struct {
		LogoSVG    template.HTML
		AppVersion string
	}{LogoSVG: renderLogoSVG(), AppVersion: appVersion})
}
