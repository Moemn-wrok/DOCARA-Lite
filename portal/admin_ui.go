// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

const adminHTMLHeadAndBody = `<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DOCARA Admin Panel {{.AppVersion}}</title>
<style>
*{box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,sans-serif;background:#030914;background-image:radial-gradient(circle at 50% 18%,#0a2246 0%,#040d21 52%,#02050d 100%);background-attachment:fixed;color:#e2e8f0;margin:0;padding:14px}
.wrap{max-width:1260px;margin:0 auto}
.hdr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:12px;background:rgba(16,32,58,.84);padding:14px 18px;border-radius:14px;border:1px solid rgba(0,210,255,.28);box-shadow:0 10px 28px rgba(0,0,0,.38)}
.hdr-brand{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.hdr-brand .docara-svg{width:175px;height:auto;display:block;margin:0;flex-shrink:0}
.hdr h1{margin:0;font-size:18px;color:#38bdf8;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.hdr .sub{font-size:12px;color:#94a3b8;margin-top:4px;line-height:1.5}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:12px}
.stat{background:rgba(16,32,58,.78);border:1px solid rgba(0,210,255,.22);border-radius:12px;padding:10px 12px;text-align:center}
.stat .k{font-size:11px;color:#94a3b8}
.stat .v{font-size:14.5px;font-weight:800;color:#38bdf8;margin-top:4px}
.tabs{display:flex;gap:7px;flex-wrap:wrap;margin-bottom:12px}
.tab{padding:9px 13px;border-radius:10px;border:1px solid rgba(56,189,248,.22);background:rgba(16,32,58,.72);color:#cbd5e1;cursor:pointer;font-weight:700;font-size:12.5px;transition:.15s}
.tab:hover{border-color:#00d2ff;color:#fff}
.tab.act{background:linear-gradient(90deg,#1b65f6,#00d2ff);border-color:#38bdf8;color:#fff;box-shadow:0 4px 14px rgba(0,210,255,.28)}
.panel{display:none;background:rgba(16,32,58,.84);border:1px solid rgba(0,210,255,.22);border-radius:14px;padding:16px;margin-bottom:14px}
.panel.act{display:block}
.ltr{direction:ltr;unicode-bidi:isolate;display:inline-block}
div.ltr{display:block}
.if-router-banner{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;border-radius:12px;padding:11px 14px;margin-bottom:12px;border:2px solid rgba(0,210,255,.45);background:linear-gradient(90deg,rgba(14,116,144,.25),rgba(15,23,42,.92))}
.if-router-banner.we{border-color:rgba(192,132,252,.52);background:linear-gradient(90deg,rgba(109,40,217,.28),rgba(15,23,42,.92))}
.bidi{direction:ltr;unicode-bidi:isolate;font-family:Consolas,monospace}
td.ltr{display:table-cell !important;direction:ltr;unicode-bidi:plaintext;text-align:center;white-space:nowrap}
.tbl-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{width:100%;border-collapse:collapse;font-size:12.5px;min-width:620px}
th,td{padding:9px 7px;border-bottom:1px solid rgba(56,189,248,.13);text-align:center;vertical-align:middle}
th{color:#7dd3fc;background:rgba(10,22,44,.85);white-space:nowrap;font-weight:700}
tr:hover td{background:rgba(0,210,255,.04)}
.bar{background:#0b1326;height:7px;border-radius:99px;overflow:hidden;min-width:74px;margin:4px auto 0}
.fill{background:linear-gradient(90deg,#00f2fe,#1b65f6);height:100%}
.fill.warn{background:#f59e0b}
.fill.full{background:#ef4444}
.vtag{background:#312e81;color:#c7d2fe;border:1px solid #6366f1;padding:1px 6px;border-radius:6px;font-size:10px;margin-right:4px;font-weight:700}
.stag{background:#0f3a4a;color:#67e8f9;border:1px solid #0891b2;padding:2px 7px;border-radius:6px;font-size:11px;font-weight:700}
.pill-on{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;background:rgba(16,185,129,.18);color:#34d399;border:1px solid rgba(16,185,129,.45);white-space:nowrap}
.pill-off{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;background:rgba(148,163,184,.14);color:#94a3b8;border:1px solid rgba(148,163,184,.35);white-space:nowrap}
.pill-err{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;background:rgba(239,68,68,.18);color:#fca5a5;border:1px solid rgba(239,68,68,.45);white-space:nowrap}
.pill-warn{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;background:rgba(245,158,11,.18);color:#fcd34d;border:1px solid rgba(245,158,11,.45);white-space:nowrap}
.pill-pri{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;background:rgba(0,210,255,.16);color:#7dd3fc;border:1px solid rgba(0,210,255,.4);white-space:nowrap}
.pill-pur{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;background:rgba(168,85,247,.18);color:#d8b4fe;border:1px solid rgba(168,85,247,.42);white-space:nowrap}
.pill-good{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;background:rgba(56,189,248,.18);color:#7dd3fc;border:1px solid rgba(56,189,248,.48);white-space:nowrap}
.pill-weak{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;background:rgba(249,115,22,.20);color:#fdba74;border:1px solid rgba(249,115,22,.52);white-space:nowrap}
.pill-blk{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;background:#020617;color:#94a3b8;border:1px solid #475569;white-space:nowrap}
.stat-sub{font-size:10.5px;color:#94a3b8;margin-top:3px;line-height:1.45}
.ka-presets{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0 14px;align-items:center}
.ka-presets span{font-size:11.5px;color:#94a3b8}
.sec-box{border-top:1px solid rgba(56,189,248,.18);padding-top:14px;margin-top:18px}
.hint{font-size:11.5px;color:#94a3b8;margin:4px 0 10px;line-height:1.55}
.set-desc{font-size:11.2px;color:#94a3b8;line-height:1.6;margin-top:4px;display:block;direction:rtl;unicode-bidi:plaintext;text-align:right}
.warn-box{background:rgba(217,119,6,.14);border:1px solid rgba(245,158,11,.42);border-radius:10px;padding:10px 12px;font-size:12px;color:#fde68a;margin-bottom:12px;line-height:1.65}
.ok-box{background:rgba(16,185,129,.12);border:1px solid rgba(16,185,129,.38);border-radius:10px;padding:10px 12px;font-size:12px;color:#bbf7d0;margin-bottom:12px;line-height:1.65}
.err-box{background:rgba(220,38,38,.15);border:1px solid rgba(239,68,68,.45);border-radius:10px;padding:10px 12px;font-size:12px;color:#fecaca;margin-bottom:12px;line-height:1.65}
.clean-box{background:rgba(11,17,32,.68);border:1px solid rgba(0,210,255,.26);border-radius:12px;padding:14px;margin-top:10px}
button,.btn{padding:6px 10px;border:0;border-radius:8px;font-size:12px;font-weight:700;cursor:pointer;color:#fff;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:4px;transition:.15s}
button:hover,.btn:hover{filter:brightness(1.1)}
button:disabled{opacity:.48;cursor:not-allowed}
.b-blue{background:linear-gradient(90deg,#1b65f6,#0ea5e9)}.b-green{background:#059669}.b-amber{background:#d97706}.b-red{background:#dc2626}.b-gray{background:#475569}.b-purple{background:#6d28d9}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(215px,1fr));gap:12px;margin-bottom:12px}
input,select,textarea{width:100%;padding:9px 11px;border:1px solid #334155;border-radius:8px;background:#091124;color:#fff;font-size:13px}
input:focus,select:focus,textarea:focus{outline:none;border-color:#00d2ff}
textarea{min-height:95px;font-family:Consolas,monospace;direction:ltr}
.pw-row{display:flex;gap:5px;align-items:stretch}
.pw-row input{flex:1;min-width:0}
.pw-btn{background:#1e293b;border:1px solid rgba(56,189,248,.32);color:#7dd3fc;padding:0 9px;border-radius:8px;font-size:12px;white-space:nowrap}
.pw-btn:hover{background:#0f2744;color:#fff}
.toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#065f46;color:#ecfdf5;padding:10px 18px;border-radius:10px;font-weight:700;font-size:13px;display:none;z-index:1200;box-shadow:0 8px 24px rgba(0,0,0,.55);border:1px solid rgba(52,211,153,.45);max-width:92vw;text-align:center}
.toast.err{background:#991b1b;border-color:rgba(252,165,165,.45)}
.toast.warn{background:#92400e;color:#fef3c7;border-color:rgba(251,191,36,.55)}
.modal{position:fixed;inset:0;background:rgba(2,6,23,.82);display:none;justify-content:center;align-items:center;padding:14px;z-index:900}
.modal.open{display:flex}
.mbox{background:#0e1d36;border:1px solid #00d2ff;border-radius:14px;padding:18px;width:100%;max-width:490px;max-height:92vh;overflow-y:auto;box-shadow:0 18px 45px rgba(0,0,0,.6)}
.mbox h3{margin:0 0 10px;color:#38bdf8}
label{display:block;font-size:12px;color:#cbd5e1;margin:6px 0 4px;font-weight:600}
.row-btns{display:flex;gap:6px;flex-wrap:wrap;justify-content:center;align-items:center}
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.foot{text-align:center;color:#7dd3fc;opacity:.68;font-size:12px;margin:14px 0 8px}

/* Dual-Router Cards, Ports, PON/Optical, LEDs, Creds & Smart Config Explorer */
.rcards{display:grid;grid-template-columns:repeat(auto-fit,minmax(310px,1fr));gap:14px;margin-bottom:14px}
.rcard{background:linear-gradient(145deg,rgba(10,34,70,.72),rgba(15,23,42,.92));border:2px solid rgba(0,210,255,.22);border-radius:15px;padding:15px;cursor:pointer;transition:.2s;display:flex;align-items:center;gap:14px}
.rcard:hover{border-color:#00d2ff;transform:translateY(-2px)}
.rcard.sel{border-color:#00d2ff;box-shadow:0 0 0 3px rgba(0,210,255,.2),0 12px 30px rgba(0,0,0,.45)}
.rcard.we{background:linear-gradient(145deg,rgba(46,16,101,.55),rgba(15,23,42,.92));border-color:rgba(168,85,247,.28)}
.rcard.we.sel{border-color:#c084fc;box-shadow:0 0 0 3px rgba(192,132,252,.22),0 12px 30px rgba(0,0,0,.45)}
.rcard svg{width:100px;height:76px;flex-shrink:0}
.rcard h4{margin:0 0 4px;font-size:15px;color:#fff}
.rcard .rmeta{font-size:12px;color:#cbd5e1;margin-bottom:6px}
.ssid-pills{display:flex;gap:5px;flex-wrap:wrap;margin-top:6px}
.subtabs{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:14px;border-bottom:1px solid rgba(56,189,248,.18);padding-bottom:10px}
.subtab{background:rgba(11,17,32,.75);border:1px solid #334155;color:#cbd5e1;padding:7px 12px;border-radius:8px;font-size:12px;font-weight:700;cursor:pointer}
.subtab.act{background:linear-gradient(90deg,#1b65f6,#00d2ff);color:#fff;border-color:transparent}
.rsub{display:none}.rsub.act{display:block}
.ports-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:10px;margin-top:10px}
.port-box{border-radius:12px;padding:12px;border:2px solid #334155;background:rgba(9,17,36,.85);text-align:center}
.port-box.up{border-color:#22c55e;background:rgba(34,197,94,.08)}
.port-box.down{border-color:#ef4444;background:rgba(239,68,68,.08)}
.port-box .rj{width:46px;height:36px;margin:0 auto 6px;border-radius:6px;display:flex;align-items:center;justify-content:center;font-weight:900;font-size:12px;color:#fff}
.port-box.up .rj{background:#16a34a;box-shadow:0 0 12px rgba(34,197,94,.45)}
.port-box.down .rj{background:#dc2626;box-shadow:0 0 10px rgba(239,68,68,.38)}
.port-box.disabled{border-color:#475569;background:rgba(2,6,23,.94);opacity:.92}
.port-box.disabled .rj{background:#020617;color:#94a3b8;border:2px solid #475569;box-shadow:inset 0 0 8px rgba(0,0,0,.85)}
.port-rear-strip{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;background:linear-gradient(180deg,#0b1220,#050914);border:1px solid rgba(56,189,248,.22);border-radius:12px;padding:10px 14px;margin-bottom:10px}
.port-rear-slots{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.rear-rj{min-width:68px;padding:6px 8px;border-radius:8px;text-align:center;font-size:10.5px;font-weight:800;border:2px solid #334155;cursor:pointer;transition:.15s}
.rear-rj:hover{transform:translateY(-1px)}
.rear-rj.up{background:#14532d;border-color:#22c55e;color:#dcfce7;box-shadow:0 0 10px rgba(34,197,94,.35)}
.rear-rj.down{background:#7f1d1d;border-color:#ef4444;color:#fee2e2;box-shadow:0 0 8px rgba(239,68,68,.28)}
.rear-rj.disabled{background:#020617;border-color:#475569;color:#94a3b8}
.hw-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-bottom:12px}
.hw-card{background:rgba(9,17,36,.86);border:1px solid rgba(56,189,248,.22);border-radius:11px;padding:11px 13px}
.hw-card .hk{font-size:11.5px;color:#94a3b8;margin-bottom:4px;font-weight:700}
.hw-card .hv{font-size:14.5px;color:#fff;font-weight:800}
.hw-card .hs{font-size:11px;color:#cbd5e1;margin-top:4px;line-height:1.55}
.hw-bar{height:6px;background:#1e293b;border-radius:99px;overflow:hidden;margin-top:6px}
.hw-bar > i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,#0ea5e9,#22c55e)}
.hw-bar > i.warn{background:linear-gradient(90deg,#f59e0b,#f97316)}
.hw-bar > i.crit{background:linear-gradient(90deg,#ef4444,#b91c1c)}
.port-box .pname{font-size:14px;font-weight:700;color:#fff}
.port-box .pmeta{font-size:11.5px;color:#94a3b8;margin:4px 0 8px}
.opt-card{background:rgba(9,17,36,.84);border:1px solid rgba(56,189,248,.2);border-radius:12px;padding:14px;margin-bottom:12px}
.opt-hdr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px;padding-bottom:8px;border-bottom:1px solid rgba(56,189,248,.14)}
.opt-hdr h4{margin:0;color:#38bdf8;font-size:14.5px}
.toggles-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(255px,1fr));gap:10px;margin-top:10px}
.tog-item{background:rgba(16,32,58,.65);border:1px solid rgba(56,189,248,.15);border-radius:10px;padding:9px 11px}
.tog-item label{display:flex;align-items:center;gap:8px;cursor:pointer;color:#f1f5f9;margin:0;font-size:12.5px}
.tog-item input[type=checkbox]{width:16px;height:16px;accent-color:#00d2ff;flex-shrink:0}
.kv-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px}
.kv-item{background:rgba(16,32,58,.62);border:1px solid rgba(56,189,248,.16);border-radius:10px;padding:10px 12px}
.kv-k{font-size:11px;color:#94a3b8;margin-bottom:4px;display:flex;justify-content:space-between;align-items:center;gap:6px}
.kv-v{font-size:13.5px;font-weight:700;color:#fff;word-break:break-all}
.optic-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:12px}
.optic-card{background:rgba(10,24,48,.86);border:1px solid rgba(0,210,255,.25);border-radius:12px;padding:12px;text-align:center}
.optic-card.good{border-color:#22c55e;background:rgba(34,197,94,.08)}
.optic-card.warn{border-color:#f59e0b;background:rgba(245,158,11,.1)}
.optic-card.crit{border-color:#ef4444;background:rgba(239,68,68,.12)}
.optic-card .ok-lbl{font-size:11px;color:#94a3b8}
.optic-card .ok-val{font-size:18px;font-weight:800;color:#fff;margin:5px 0 2px}
.optic-card .ok-sub{font-size:10.5px;color:#94a3b8}
.dict-box{background:rgba(7,15,32,.92);border-right:3px solid #38bdf8;border-radius:8px;padding:10px 12px;margin-top:6px;text-align:right;font-size:12px;line-height:1.65;color:#cbd5e1;display:none}
.dict-box.open{display:block}
.dict-box b{color:#7dd3fc}
.dict-box .d-row{margin-bottom:4px}
.lvl-green{color:#34d399;font-weight:700}
.lvl-yellow{color:#fcd34d;font-weight:700}
.lvl-red{color:#fca5a5;font-weight:700}
.led-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:12px;margin-bottom:14px}
.led-card{background:rgba(9,17,36,.86);border:1px solid rgba(56,189,248,.24);border-radius:12px;padding:14px}
.devinfo-bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px;background:rgba(9,17,36,.75);border:1px solid rgba(56,189,248,.18);border-radius:10px;padding:8px 12px;font-size:11.5px;color:#cbd5e1}
.ota-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(285px,1fr));gap:12px;margin:12px 0}
.ota-card{background:rgba(9,17,36,.88);border:1px solid rgba(56,189,248,.24);border-radius:12px;padding:14px;display:flex;flex-direction:column;gap:8px}
.ota-card.ready{border-color:#22c55e;background:rgba(16,185,129,.08)}
.ota-prog{width:100%;height:9px;background:#0b1326;border-radius:99px;overflow:hidden;border:1px solid rgba(56,189,248,.22);display:none}
.ota-prog-fill{height:100%;width:0%;background:linear-gradient(90deg,#1b65f6,#00f2fe);transition:width .15s}
.ota-hash{font-family:Consolas,monospace;font-size:11px;color:#94a3b8;word-break:break-all;direction:ltr;text-align:left}
.ota-spin{width:42px;height:42px;border:4px solid rgba(56,189,248,.22);border-top-color:#00f2fe;border-radius:50%;animation:otaSpin 1s linear infinite;margin:0 auto 12px}
@keyframes otaSpin{to{transform:rotate(360deg)}}
</style></head><body><div class="wrap">

<div class="hdr">
  <div class="hdr-brand">
    {{.LogoSVG}}
    <div>
      <h1>لوحة تحكم DOCARA-Lite <span id="app_ver">{{.AppVersion}}</span> <span id="hdr_clock" class="pill-pri ltr">🕒 --:--:--</span></h1>
      <div class="sub">
        آخر حفظ: <span class="ltr" id="saved_at">-</span> •
        SEQ: <b class="ltr" id="mt_seq">0</b> •
        Keepalive: <b class="ltr" id="ka_hdr">-</b> •
        QoS: <b class="ltr" id="qos_eng">-</b> •
        PinID: <b class="ltr" id="pin_id">0</b>
      </div>
    </div>
  </div>
  <div class="row-btns">
    <button class="b-purple" onclick="forcePin()">تحديث المثبتة (تليجرام)</button>
    <button class="b-green" onclick="syncMT()">مزامنة الخزنة</button>
    <button class="b-amber" id="btn_heal_hdr" style="display:none" onclick="healVault()">إصلاح الفلاشة (Heal)</button>
    <a class="btn b-gray" href="/status">صفحة الحالة</a>
    <a class="btn b-red" href="/admin/logout">خروج</a>
  </div>
</div>

<div class="stats">
  <div class="stat"><div class="k">الحسابات / المتصلين</div><div class="v"><span id="st_users">0</span> / <span id="st_sess">0</span></div></div>
  <div class="stat"><div class="k">سرعة الخط (WAN)</div><div class="v ltr" id="st_wan">↓ 0 | ↑ 0</div></div>
  <div class="stat"><div class="k">سرعة المستخدمين</div><div class="v ltr" id="st_usr_spd">↓ 0 | ↑ 0</div></div>
  <div class="stat"><div class="k">المعالج / الرام المتاحة / الحرارة</div><div class="v" id="st_sys">-</div><div class="stat-sub" id="st_sys_sub"></div></div>
  <div class="stat"><div class="k">البنج / الخزنة</div><div class="v ltr" id="st_ping">-</div></div>
  <div class="stat"><div class="k">توقيت القاهرة / اللوج</div><div class="v ltr" id="st_time">-</div></div>
</div>

<div class="tabs">
  <button class="tab act" onclick="showTab('t_users',this)">الحسابات والصلاحية</button>
  <button class="tab" onclick="showTab('t_vouchers',this)">🎟️ الكروت (Vouchers) <span id="tab_v_cnt" class="pill-pri" style="margin-right:4px">0</span></button>
  <button class="tab" onclick="showTab('t_sess',this)">الأجهزة المتصلة</button>
  <button class="tab" onclick="showTab('t_routers',this)">تحكم الراوترين &amp; PON</button>
  <button class="tab" onclick="showTab('t_events',this)">سجل الأحداث والوقت</button>
  <button class="tab" onclick="showTab('t_dhcp',this)">تثبيت IP تلقائي (DHCP)</button>
  <button class="tab" onclick="showTab('t_vpn',this)">قفل VPN SNI</button>
  <button class="tab" onclick="showTab('t_devs',this)">أسماء الأجهزة</button>
  <button class="tab" onclick="showTab('t_mt',this)">مزامنة الخزنة والميكروتيك</button>
  <button class="tab" onclick="showTab('t_ota',this)">تحديثات النظام (OTA)</button>
  <button class="tab" onclick="showTab('t_cfg',this)">الاستثناءات والإعدادات</button>
</div>

<!-- TAB 1: USERS WITH CALENDAR EXPIRY -->
<div id="t_users" class="panel act">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px">
    <strong>إدارة المشتركين، الباقات، السرعة، والصلاحية التقويمية</strong>
    <div class="row-btns">
      <button class="b-blue" onclick="openUserModal(null)">+ إضافة حساب</button>
      <button class="b-amber" onclick="resetAll()">تصفير الكل</button>
    </div>
  </div>
  <div class="tbl-wrap">
    <table>
      <thead><tr><th>الحساب</th><th>الحالة</th><th>الصلاحية الزمنية</th><th>حد السرعة</th><th>المستهلك</th><th>المتبقي</th><th>الإجمالي</th><th>أجهزة</th><th>تحكم سريع</th></tr></thead>
      <tbody id="users_tb"></tbody>
    </table>
  </div>
</div>

<!-- TAB 1B: ISOLATED VOUCHERS MANAGER (USER MANAGER STYLE) -->
<div id="t_vouchers" class="panel">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
    <div>
      <strong>🎟️ نظام توليد وإدارة الكروت المعزول (User Manager — <span class="ltr">vouchers.json</span>)</strong>
      <div class="set-desc">ملف معزول بالكامل على فلاشة الخزنة بعيداً عن الحسابات العادية والرسالة المثبتة، مع حذف تلقائي فور انتهاء الكوتة أو الوقت.</div>
    </div>
    <div class="row-btns">
      <button type="button" class="b-blue" onclick="toggleVoucherGen()">➕ توليد كروت جديدة</button>
      <button type="button" class="b-purple" onclick="printVouchers()">🖨️ طباعة المحدد / الكل</button>
      <button type="button" class="b-amber" onclick="copyVoucherCodes()">📋 نسخ الأكواد</button>
      <button type="button" class="b-gray" onclick="loadVouchers()">🔄 تحديث</button>
    </div>
  </div>

  <div class="stats" id="v_stats_bar" style="margin-bottom:12px">
    <div class="stat"><div class="k">إجمالي الكروت</div><div class="v" id="vst_tot">0</div></div>
    <div class="stat"><div class="k">جاهز (غير مستخدم)</div><div class="v" style="color:#38bdf8" id="vst_unused">0</div></div>
    <div class="stat"><div class="k">متصل الآن</div><div class="v" style="color:#4ade80" id="vst_online">0</div></div>
    <div class="stat"><div class="k">مستخدم (أوفلاين)</div><div class="v" style="color:#fbbf24" id="vst_active">0</div></div>
    <div class="stat"><div class="k">معطّل</div><div class="v" style="color:#f87171" id="vst_dis">0</div></div>
    <div class="stat"><div class="k">ملف الفلاشة</div><div class="v ltr" style="font-size:13px" id="vst_file">vouchers.json</div></div>
  </div>

  <div id="v_gen_box" class="sec-box" style="border-color:rgba(56,189,248,.38)">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
      <h3 style="margin:0;color:#38bdf8">⚡ مولّد الكروت العشوائية (1 إلى 1000 كرت دفعة واحدة)</h3>
      <button type="button" class="b-gray" onclick="toggleVoucherGen()">إخفاء / إظهار</button>
    </div>
    <div class="ka-presets" style="margin-bottom:10px">
      <span>باقات سريعة:</span>
      <button type="button" class="b-blue" onclick="setVoucherPreset(500,'mb',1,0,0,5,2)">500MB • يوم</button>
      <button type="button" class="b-blue" onclick="setVoucherPreset(1,'gb',1,0,0,8,3)">1GB • يوم</button>
      <button type="button" class="b-blue" onclick="setVoucherPreset(2,'gb',3,0,0,10,4)">2GB • 3 أيام</button>
      <button type="button" class="b-blue" onclick="setVoucherPreset(5,'gb',7,0,0,15,5)">5GB • أسبوع</button>
      <button type="button" class="b-purple" onclick="setVoucherPreset(0,'unlimited',0,1,0,6,2)">ساعة مفتوح (وقت فقط)</button>
      <button type="button" class="b-purple" onclick="setVoucherPreset(0,'unlimited',0,0,30,6,2)">30 دقيقة مفتوح</button>
    </div>
    <div class="form-grid">
      <div>
        <label>عدد الكروت (1 – 1000)</label>
        <input id="vg_count" type="number" min="1" max="1000" value="10" style="direction:ltr">
      </div>
      <div>
        <label>اسم المجموعة / الباقة (Batch)</label>
        <input id="vg_batch" placeholder="اتركه فارغاً للتسمية التلقائية بالتاريخ" style="direction:ltr">
      </div>
      <div>
        <label>بادئة الكود (Prefix اختياري)</label>
        <input id="vg_prefix" placeholder="مثال: V- أو NET-" maxlength="12" style="direction:ltr">
      </div>
      <div>
        <label>طول الكود العشوائي (4 – 16)</label>
        <input id="vg_len" type="number" min="4" max="16" value="6" style="direction:ltr">
      </div>
      <div>
        <label>نوع رموز الكود</label>
        <select id="vg_charset">
          <option value="alnum_upper">أحرف كبيرة وأرقام واضحة (مُوصى به)</option>
          <option value="digits">أرقام فقط (0–9)</option>
          <option value="lower">أحرف صغيرة وأرقام</option>
        </select>
      </div>
      <div>
        <label>وضع كلمة المرور</label>
        <select id="vg_passmode" onchange="toggleVoucherPassLen()">
          <option value="none">كود فقط بدون باسورد (أسهل للموبايل)</option>
          <option value="same">نفس الكود (User = Pass)</option>
          <option value="random">أرقام عشوائية منفصلة</option>
        </select>
      </div>
      <div id="vg_passlen_wrap" style="display:none">
        <label>طول كلمة المرور العشوائية (4 – 16)</label>
        <input id="vg_passlen" type="number" min="4" max="16" value="4" style="direction:ltr">
      </div>
      <div>
        <label>الكوتة (الكمية + الوحدة)</label>
        <div style="display:flex;gap:6px">
          <input id="vg_qval" type="number" step="0.1" min="0" value="1" style="direction:ltr;flex:1">
          <select id="vg_qunit" onchange="toggleVoucherQuotaVal()" style="width:140px">
            <option value="gb">جيجا (GB)</option>
            <option value="mb">ميجا (MB)</option>
            <option value="unlimited">مفتوح (وقت فقط ∞)</option>
          </select>
        </div>
      </div>
      <div>
        <label>مدة الصلاحية (أيام / ساعات / دقائق)</label>
        <div style="display:flex;gap:6px">
          <input id="vg_days" type="number" min="0" value="1" placeholder="أيام" title="الأيام" style="direction:ltr">
          <input id="vg_hrs" type="number" min="0" value="0" placeholder="ساعات" title="الساعات" style="direction:ltr">
          <input id="vg_mins" type="number" min="0" value="0" placeholder="دقائق" title="الدقائق" style="direction:ltr">
        </div>
        <span class="set-desc">أيام | ساعات | دقائق (اترك الكل 0 لمدة مفتوحة مع كوتة محددة).</span>
      </div>
      <div>
        <label>السرعة (تحميل / رفع Mbps — 0 مفتوحة)</label>
        <div style="display:flex;gap:6px">
          <input id="vg_dl" type="number" step="0.1" min="0" value="0" placeholder="تحميل" title="سرعة التحميل Mbps" style="direction:ltr">
          <input id="vg_ul" type="number" step="0.1" min="0" value="0" placeholder="رفع" title="سرعة الرفع Mbps" style="direction:ltr">
        </div>
      </div>
      <div>
        <label>أقصى أجهزة متزامنة للكرت</label>
        <input id="vg_shared" type="number" min="1" max="50" value="1" style="direction:ltr">
      </div>
    </div>
    <div class="toggles-grid" style="margin-top:8px">
      <div class="tog-item"><label><input id="vg_start_first" type="checkbox" checked> بدء عدّاد الوقت من أول تسجيل دخول فعلي للكرت</label></div>
      <div class="tog-item"><label><input id="vg_autodel" type="checkbox" checked> حذف الكرت تلقائياً فور استنفاد الكوتة أو انتهاء الوقت</label></div>
      <div class="tog-item"><label><input id="vg_vpn" type="checkbox"> قفل VPN (كرت باقة PS / ألعاب فقط)</label></div>
    </div>
    <div class="row-btns" style="margin-top:12px">
      <button type="button" class="b-green" style="flex:1;padding:10px" onclick="generateVouchers()">⚡ توليد وحفظ الكروت فوراً على الفلاشة</button>
    </div>
  </div>

  <div class="sec-box" style="margin-bottom:10px">
    <div class="form-grid" style="margin-bottom:8px">
      <div>
        <label>بحث في الكروت أو المجموعات</label>
        <input id="vf_search" placeholder="ابحث بالكود أو اسم الباقة..." oninput="renderVouchersTable()" style="direction:ltr">
      </div>
      <div>
        <label>تصفية حسب المجموعة (Batch)</label>
        <select id="vf_batch" onchange="renderVouchersTable()"><option value="all">كل المجموعات</option></select>
      </div>
      <div>
        <label>تصفية حسب الحالة</label>
        <select id="vf_status" onchange="renderVouchersTable()">
          <option value="all">كل الحالات</option>
          <option value="unused">جاهز (غير مستخدم)</option>
          <option value="online">متصل الآن</option>
          <option value="active">مستخدم (أوفلاين)</option>
          <option value="disabled">معطّل</option>
        </select>
      </div>
      <div>
        <label>عدد الصفوف بالعرض</label>
        <select id="vf_limit" onchange="renderVouchersTable()">
          <option value="100">100 كرت</option>
          <option value="250">250 كرت</option>
          <option value="500">500 كرت</option>
          <option value="0">عرض الكل</option>
        </select>
      </div>
    </div>
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px">
      <div class="row-btns">
        <span id="v_sel_badge" class="pill-pri">المحدد: 0 كرت</span>
        <button type="button" class="b-gray" onclick="selectAllFilteredVouchers(true)">تحديد كل المطابق</button>
        <button type="button" class="b-gray" onclick="selectAllFilteredVouchers(false)">إلغاء التحديد</button>
      </div>
      <div class="row-btns">
        <button type="button" class="b-red" onclick="voucherBulkAction('delete_selected')">🗑️ حذف المحدد</button>
        <button type="button" class="b-amber" onclick="voucherBulkAction('toggle_selected', true)">⏸️ تعطيل المحدد</button>
        <button type="button" class="b-green" onclick="voucherBulkAction('toggle_selected', false)">▶️ تفعيل المحدد</button>
        <button type="button" class="b-gray" onclick="voucherBulkAction('kick_selected')">⏏️ فصل المحدد</button>
        <button type="button" class="b-amber" onclick="voucherBulkAction('delete_unused')">🧹 حذف غير المستخدم</button>
        <button type="button" class="b-red" onclick="voucherBulkAction('delete_batch')">📦 حذف المجموعة</button>
        <button type="button" class="b-red" onclick="voucherBulkAction('delete_all')">💣 حذف كل الكروت</button>
      </div>
    </div>
  </div>

  <div class="tbl-wrap">
    <table>
      <thead>
        <tr>
          <th style="width:34px"><input type="checkbox" id="v_chk_all" onchange="toggleVisibleVouchersChk(this.checked)" style="width:16px;height:16px"></th>
          <th>كود الكرت / الباسورد</th>
          <th>المجموعة</th>
          <th>الحالة</th>
          <th>الاستهلاك / الباقة</th>
          <th>السرعة</th>
          <th>الصلاحية / المتبقي</th>
          <th>الخصائص</th>
          <th>إجراء</th>
        </tr>
      </thead>
      <tbody id="vouchers_tb"></tbody>
    </table>
  </div>
</div>

<!-- TAB 2: ACTIVE SESSIONS & ALL WIFI CLIENTS -->
<div id="t_sess" class="panel">
  <strong style="display:block;margin-bottom:10px">الأجهزة النشطة حالياً على الشبكة (البورتال)</strong>
  <div class="tbl-wrap">
    <table>
      <thead><tr><th>الحساب</th><th>اسم الجهاز</th><th>IP / MAC</th><th>إشارة الواي فاي</th><th>وضع VPN / SNI</th><th>الجلسة</th><th>السرعة</th><th>المدة</th><th>الخمول</th><th>إجراء</th></tr></thead>
      <tbody id="sess_tb"></tbody>
    </table>
  </div>
  <div class="sec-box">
    <strong style="display:block;margin-bottom:10px;color:#7dd3fc">جميع أجهزة الواي فاي المرصودة على الراوترين (فودافون + WE)</strong>
    <div class="tbl-wrap">
      <table>
        <thead><tr><th>الراوتر</th><th>الجهاز</th><th>IP / MAC</th><th>التردد</th><th>قوة الإشارة (RSSI / SNR)</th><th>السرعة / الوضع</th><th>Beamforming</th><th>إجراء</th></tr></thead>
        <tbody id="wifi_all_tb"></tbody>
      </table>
    </div>
  </div>
  <div class="sec-box" style="margin-top:12px;border-color:rgba(248,113,113,.38)">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
      <strong style="color:#fca5a5">🚫 الأجهزة المحظورة من الشبكة (Blocked MACs — حظر فوري على الفايروول)</strong>
      <div style="display:flex;gap:6px;flex-wrap:wrap">
        <input id="new_block_mac" placeholder="AA:BB:CC:DD:EE:FF" style="direction:ltr;width:190px">
        <button type="button" class="b-red" onclick="blockMACAction('add', document.getElementById('new_block_mac').value)">🚫 حظر MAC</button>
      </div>
    </div>
    <div id="blocked_mac_list" style="display:flex;gap:8px;flex-wrap:wrap"></div>
  </div>
</div>

<!-- TAB 3: DUAL-ROUTER CONTROL CENTER v7.0 -->
<div id="t_routers" class="panel">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px">
    <h3 style="margin:0;color:#38bdf8">مركز التحكم الشامل في الراوترين — DOCARA {{.AppVersion}}</h3>
    <div class="row-btns">
      <span id="vf_auth_badge" class="pill-on">فودافون: تحكم محلي فوري ✓</span>
      <button class="b-gray" onclick="toggleAuthBox()">إعداد تلنت فودافون (لـ watchdog)</button>
      <button class="b-blue" onclick="loadRouterStatus(curRouter)">تحديث البيانات الآن</button>
    </div>
  </div>

  <div id="vf_auth_box" style="display:none" class="opt-card">
    <div class="warn-box">يتم حفظ بيانات تلنت فودافون في <span class="bidi">routers_auth.json</span> وملف <span class="bidi">/userconfig/vf_creds.env</span> على WE لتزامن الإقلاع التلقائي في <span class="bidi">watchdog.sh</span>.</div>
    <div class="form-grid">
      <div><label>IP راوتر فودافون</label><input id="ra_host" value="10.0.0.1" style="direction:ltr"></div>
      <div><label>اسم المستخدم</label><input id="ra_user" value="admin" style="direction:ltr"></div>
      <div>
        <label>كلمة مرور Telnet</label>
        <div class="pw-row">
          <input id="ra_pass" type="password" placeholder="أدخل كلمة مرور تلنت فودافون" style="direction:ltr">
          <button type="button" class="pw-btn" onclick="togglePw('ra_pass',this)">👁️</button>
        </div>
      </div>
    </div>
    <button class="b-green" onclick="saveRouterAuth()">حفظ ومزامنة watchdog واختبار الاتصال</button>
  </div>

  <div class="rcards">
    <div class="rcard sel" id="rcard_vf" onclick="selectRouter('vf')">
      <svg viewBox="0 0 120 90" fill="none">
        <rect x="26" y="6" width="5" height="30" rx="2.5" fill="#94a3b8"/>
        <rect x="89" y="6" width="5" height="30" rx="2.5" fill="#94a3b8"/>
        <rect x="12" y="34" width="96" height="44" rx="10" fill="#0f2342" stroke="#00d2ff" stroke-width="2.5"/>
        <rect x="22" y="45" width="38" height="8" rx="4" fill="#040d21"/>
        <circle cx="29" cy="49" r="2.5" fill="#22c55e"/>
        <circle cx="38" cy="49" r="2.5" fill="#22c55e"/>
        <circle cx="47" cy="49" r="2.5" fill="#00d2ff"/>
        <circle cx="56" cy="49" r="2.5" fill="#f59e0b"/>
        <text x="66" y="53" fill="#00f2fe" font-size="11" font-weight="bold">Wi-Fi 6</text>
        <rect x="24" y="62" width="12" height="8" rx="1.5" fill="#334155"/>
        <rect x="40" y="62" width="12" height="8" rx="1.5" fill="#334155"/>
        <rect x="56" y="62" width="12" height="8" rx="1.5" fill="#22c55e"/>
        <rect x="76" y="62" width="16" height="8" rx="1.5" fill="#0284c7"/>
      </svg>
      <div>
        <h4 id="rcard_vf_title">راوتر فودافون — ZTE H1601P V9</h4>
        <div class="rmeta ltr" id="rcard_vf_meta">10.0.0.1 • Wi-Fi 6 (MT7916 • 160MHz) • Portal</div>
        <div class="ssid-pills" id="card_vf_ssids"><span class="pill-pri">جاري قراءة شبكات الواي فاي...</span></div>
      </div>
    </div>

    <div class="rcard we" id="rcard_we" onclick="selectRouter('we')">
      <svg viewBox="0 0 120 90" fill="none">
        <rect x="22" y="8" width="5" height="28" rx="2.5" fill="#a78bfa"/>
        <rect x="93" y="8" width="5" height="28" rx="2.5" fill="#a78bfa"/>
        <rect x="12" y="34" width="96" height="44" rx="10" fill="#1e1b4b" stroke="#c084fc" stroke-width="2.5"/>
        <rect x="22" y="45" width="38" height="8" rx="4" fill="#0f172a"/>
        <circle cx="29" cy="49" r="2.5" fill="#22c55e"/>
        <circle cx="38" cy="49" r="2.5" fill="#c084fc"/>
        <circle cx="47" cy="49" r="2.5" fill="#22c55e"/>
        <circle cx="56" cy="49" r="2.5" fill="#38bdf8"/>
        <text x="67" y="53" fill="#d8b4fe" font-size="11" font-weight="bold">GPON</text>
        <rect x="22" y="62" width="14" height="8" rx="1.5" fill="#22c55e"/>
        <rect x="40" y="62" width="14" height="8" rx="1.5" fill="#22c55e"/>
        <rect x="58" y="62" width="14" height="8" rx="1.5" fill="#334155"/>
        <rect x="76" y="62" width="14" height="8" rx="1.5" fill="#334155"/>
      </svg>
      <div>
        <h4>راوتر WE — ZTE F670L</h4>
        <div class="rmeta ltr">10.0.0.2 • GPON ONT (Wi-Fi 5 • 80MHz) + Vault</div>
        <div class="ssid-pills" id="card_we_ssids"><span class="pill-pur">جاري قراءة شبكات الواي فاي...</span></div>
      </div>
    </div>
  </div>

  <div id="router_err" class="err-box" style="display:none"></div>
  <div id="r_devinfo_bar" class="devinfo-bar" style="display:none"></div>
  <div id="router_summary" class="stats" style="margin-bottom:12px"></div>
<div id="r_hw_panel" class="hw-grid" style="display:none"></div>
<div id="r_services_panel" style="display:none;margin-top:12px"></div>

  <div class="subtabs">
    <button class="subtab act" data-rsub="ports" onclick="showRSub('ports',this)">بورتات LAN والأجهزة</button>
    <button class="subtab" data-rsub="interfaces" onclick="showRSub('interfaces',this)">واجهات الشبكة (Interfaces)</button>
    <button class="subtab" data-rsub="wifi" onclick="showRSub('wifi',this)">إعدادات الواي فاي</button>
    <button class="subtab" data-rsub="pon" onclick="showRSub('pon',this)">الفايبر PON &amp; VoIP (WE)</button>
    <button class="subtab" data-rsub="leds_creds" onclick="showRSub('leds_creds',this)">اللمبات 💡 وكلمات المرور 🔐</button>
    <button class="subtab" data-rsub="wan" onclick="showRSub('wan',this)">PPPoE وخط DSL</button>
    <button class="subtab" data-rsub="db" onclick="showRSub('db',this)">مستكشف الكونفيج الذكي</button>
    <button class="subtab" data-rsub="backup" onclick="showRSub('backup',this)">تصدير الكونفيج للفلاشة</button>
  </div>

  <!-- RSUB 1: PORTS -->
  <div id="rsub_ports" class="rsub act">
    <div class="ok-box">
<strong>دليل ألوان البورتات والتحكم الكامل:</strong> اللون <b style="color:#4ade80">الأخضر</b> = شغّال ومتصل بكابل، <b style="color:#f87171">الأحمر</b> = مفعّل لكن لا يوجد كابل، <b style="color:#cbd5e1;background:#020617;padding:1px 6px;border-radius:4px;border:1px solid #475569">الأسود</b> = معطّل هاردويرياً من السويتش (<span class="bidi">PHY Off</span>). يقوم النظام عند كل تشغيل بـ <b>توزيع ماكات متسلسلة فريدة تلقائياً</b> على بورتات السويتش لمنع <span class="bidi">MAC Flapping</span>، والتحكم مفتوح بالكامل على جميع البورتات (مع تأكيد مزدوج لبورت البريدج وكابل الربط).
    </div>
    <div id="r_ports_rear" class="port-rear-strip" style="display:none"></div>
    <div id="r_ports_grid" class="ports-grid"></div>
    <div class="sec-box">
      <strong style="display:block;margin-bottom:8px;color:#7dd3fc">أجهزة الواي فاي المتصلة بهذا الراوتر حالياً (WLANAD)</strong>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th>الجهاز</th><th>IP / MAC</th><th>التردد</th><th>قوة الإشارة</th><th>السرعة / الوضع</th><th>مدة الاتصال</th></tr></thead>
          <tbody id="r_clients_tb"></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- RSUB 1.5: INTERFACES (MIKROTIK-STYLE LIVE CONTROL) -->
  <div id="rsub_interfaces" class="rsub">
    <div id="r_ifaces_banner" class="if-router-banner"></div>
    <div class="ok-box">
      <strong>مركز واجهات الشبكة (<span class="bidi">Interfaces</span> — تحكم كامل بأسلوب <span class="bidi">MikroTik</span>):</strong> يعرض جميع واجهات الإيثرنت والواي فاي والـ <span class="bidi">Bridge</span> وخط الإنترنت (<span class="bidi">WAN / PPP / PON</span>) بالسرعة الحية للتحميل والرفع، مع إمكانية تشغيل أو تعطيل الواجهات وتخصيص الاسم وعنوان <span class="bidi">MAC</span> وسرعة الربط والـ <span class="bidi">MTU</span> مع <b>التطبيق التلقائي عند كل تشغيل للراوتر</b>.
    </div>
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
      <div class="row-btns" style="justify-content:flex-start">
        <button type="button" class="b-blue if-flt" data-ift="all" onclick="setIfaceFilter('all',this)">الكل</button>
        <button type="button" class="b-gray if-flt" data-ift="ethernet" onclick="setIfaceFilter('ethernet',this)">بورتات الإيثرنت</button>
        <button type="button" class="b-gray if-flt" data-ift="wifi" onclick="setIfaceFilter('wifi',this)">واجهات الواي فاي</button>
        <button type="button" class="b-gray if-flt" data-ift="wan" onclick="setIfaceFilter('wan',this)">WAN &amp; Bridge</button>
      </div>
      <div class="row-btns">
        <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;font-size:12px;color:#cbd5e1">
          <input type="checkbox" id="if_live_auto" style="width:auto" onchange="toggleIfaceAutoRefresh(this.checked)"> تحديث حي تلقائي (كل 4 ثوانٍ)
        </label>
        <button type="button" class="b-green" onclick="loadRouterStatus(curRouter, true)">🔄 تحديث الآن</button>
      </div>
    </div>
    <div class="tbl-wrap">
      <table>
        <thead>
          <tr>
            <th>الواجهة / الاسم</th>
            <th>الحالة</th>
            <th>الربط / التردد</th>
            <th>عنوان MAC / MTU</th>
            <th>السرعة الحية (↓ تحميل / ↑ رفع)</th>
            <th>إجمالي البيانات</th>
            <th>التحكم والإعدادات</th>
          </tr>
        </thead>
        <tbody id="r_ifaces_tb"></tbody>
      </table>
    </div>
  </div>

  <!-- RSUB 2: WIFI & WIFI 6 (VERIFIED DROPDOWNS) -->
  <div id="rsub_wifi" class="rsub">
    <div id="r_mt7916_live"></div>
    <div id="r_dualband_wrap"></div>
    <h4 style="margin:6px 0 10px;color:#7dd3fc">شبكات الواي فاي النشطة (اسم الشبكة + كلمة المرور مع زر الإظهار 👁️)</h4>
    <div id="r_ssids_wrap"></div>
    <div class="sec-box">
      <h4 style="margin:0 0 10px;color:#7dd3fc">إعدادات راديو الواي فاي (قوائم موثّقة من سوفتوير كل راوتر بدون تخمين)</h4>
      <div id="r_radios_wrap"></div>
    </div>
  </div>

  <!-- RSUB 3: WE PON / OPTICAL / VOIP / VLAN / TR-069 -->
  <div id="rsub_pon" class="rsub">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
      <strong style="color:#d8b4fe">مركز بيانات خط الفايبر WE F670L (قراءة حية عند الطلب — صفر حمل في الخلفية)</strong>
      <div class="row-btns">
        <button class="b-blue" onclick="loadPONVoIP()">🔄 تحديث قراءات الليزر والـ PON</button>
        <button class="b-amber" id="btn_pon_secrets" onclick="togglePONSecrets(this)">👁️ إظهار القيم السرية</button>
        <button class="b-green" onclick="exportPONBackup('txt')">⬇️ تصدير TXT</button>
        <button class="b-purple" onclick="exportPONBackup('json')">⬇️ تصدير JSON</button>
      </div>
    </div>
    <div id="pon_status_bar"></div>
    <div id="pon_content_wrap"><div class="hint">اضغط «تحديث قراءات الليزر والـ PON» لسحب بيانات الخط والليزر الآن.</div></div>
  </div>

  <!-- RSUB 4: HARDWARE LED MONITOR & CREDENTIALS MANAGER -->
  <div id="rsub_leds_creds" class="rsub">
    <div class="opt-card">
      <div class="opt-hdr">
        <h4 id="leds_card_title">💡 حالة لمبات الراوترين (قراءة هاردوير حية)</h4>
        <div class="row-btns">
          <button class="b-blue" onclick="loadLEDsAndCreds()">🔄 تحديث قراءة الهاردوير</button>
        </div>
      </div>
      <div class="led-grid">
        <div class="led-card" id="led_card_vf">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
            <strong>راوتر فودافون (H1601P V9)</strong>
            <span id="led_vf_state" class="pill-off">-</span>
          </div>
          <div class="hint" id="led_vf_persist">قراءة مباشرة من <span class="bidi">/proc/zte/ledkey_m/led</span> — إطفاء/تشغيل اللمبات يتم عبر الزرار الفعلي على جسم الراوتر لأن ملف الدرايفر محمي بصلاحية <span class="bidi">root</span>.</div>
        </div>
        <div class="led-card" id="led_card_we">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
            <strong>راوتر WE (F670L)</strong>
            <span id="led_we_state" class="pill-warn">غير مدعوم برمجياً بأمان</span>
          </div>
          <div class="hint" id="led_we_persist">تم تعطيل أوامر <span class="bidi">tso alloff</span> نهائياً لأن نواة الفيرموير تتجاهلها وعبث الـ <span class="bidi">GPIO</span> يؤثر على دائرة ليزر الفايبر (<span class="bidi">LOS</span>).</div>
        </div>
      </div>
    </div>

    <div class="opt-card">
      <div class="opt-hdr">
        <h4 id="creds_card_title">🔐 إدارة كلمات المرور والحسابات (حماية Anti-Lockout + اختبار دخول حي)</h4>
      </div>
      <div class="warn-box" id="creds_warn_box">
        <strong>قواعد الأمان المدمجة:</strong> يُمنع إدخال المسافات أو الرموز <span class="bidi">' " \ &#96; ;</span>. عند تعديل حساب فودافون الرئيسي (<span class="bidi">DevAuthInfo Row 0</span>) يتم إجراء <b>اختبار Telnet فوري</b> عبر WE، وإذا أدخلت البيانات القديمة وفشل الاختبار يتم التراجع التلقائي فوراً. عند النجاح تتحدّث ملفات <span class="bidi">routers_auth.json</span> و<span class="bidi">vf_creds.env</span> لـ <span class="bidi">watchdog.sh</span> تلقائياً.
      </div>
      <div id="creds_summary_wrap" class="hint" style="margin-bottom:12px"></div>

      <div class="form-grid">
        <!-- Card 1: Vodafone Auth -->
        <div class="led-card" id="cred_card_vf">
          <h4 style="margin:0 0 8px;color:#38bdf8">حساب فودافون (ويب + Telnet • DevAuthInfo)</h4>
          <label>صف الحساب في DevAuthInfo</label>
          <select id="cred_vf_row" style="direction:ltr">
            <option value="0">Row 0 — IGD.AU1 (Admin الرئيسي — ويب + Telnet)</option>
            <option value="1">Row 1 — IGD.AU2 (User ثانوي)</option>
            <option value="2">Row 2 — IGD.AU3 (AppID 2)</option>
            <option value="4">Row 4 — IGD.AU5 (AppID 4)</option>
          </select>
          <label>اسم المستخدم الجديد</label><input id="cred_vf_user" value="admin" style="direction:ltr">
          <label>كلمة المرور الجديدة</label>
          <div class="pw-row"><input id="cred_vf_pass" type="password" style="direction:ltr"><button type="button" class="pw-btn" onclick="togglePw('cred_vf_pass',this)">👁️</button></div>
          <label>بيانات الدخول القديمة (اختياري للتراجع التلقائي لو فشل الاختبار)</label>
          <div class="two-col">
            <input id="cred_vf_old_user" placeholder="القديم (admin)" style="direction:ltr">
            <input id="cred_vf_old_pass" type="password" placeholder="كلمة السر القديمة" style="direction:ltr">
          </div>
          <button class="b-blue" style="width:100%;margin-top:10px" onclick="saveRouterCreds('vf_auth')">تطبيق + اختبار دخول حي + مزامنة Watchdog</button>
        </div>

        <!-- Card 2: WE Web & Telnet -->
        <div class="led-card" id="cred_card_we">
          <h4 style="margin:0 0 8px;color:#d8b4fe">حسابات راوتر WE (F670L)</h4>
          <div style="font-size:12px;color:#7dd3fc;font-weight:700;margin-bottom:4px">أ) صفحة الويب (DevAuthInfo)</div>
          <label>صف الحساب</label>
          <select id="cred_we_web_row" style="direction:ltr">
            <option value="0">Row 0 — IGD.AU1 (Admin ويب WE)</option>
            <option value="1">Row 1 — IGD.AU2 (User ثانوي)</option>
          </select>
          <div class="two-col">
            <div><label>اسم المستخدم</label><input id="cred_we_web_user" placeholder="اتركه فارغاً بلا تغيير" style="direction:ltr"></div>
            <div><label>كلمة المرور</label><input id="cred_we_web_pass" type="password" placeholder="جديدة" style="direction:ltr"></div>
          </div>
          <button class="b-purple" style="width:100%;margin-top:8px" onclick="saveRouterCreds('we_web')">تحديث حساب ويب WE</button>

          <div style="font-size:12px;color:#7dd3fc;font-weight:700;margin:14px 0 4px;border-top:1px solid #334155;padding-top:10px">ب) حساب Telnet (TelnetCfg)</div>
          <div class="two-col">
            <div><label>TS_UName</label><input id="cred_we_tel_user" value="admin" style="direction:ltr"></div>
            <div><label>TS_UPwd</label><input id="cred_we_tel_pass" type="password" placeholder="جديدة" style="direction:ltr"></div>
          </div>
          <button class="b-purple" style="width:100%;margin-top:8px" onclick="saveRouterCreds('we_telnet')">تحديث Telnet WE + اختبار دخول فوري</button>
        </div>

        <!-- Card 3: Portal Admin -->
        <div class="led-card" id="cred_card_portal">
          <h4 style="margin:0 0 8px;color:#34d399">حساب أدمن البورتال (config.json)</h4>
          <label>اسم مستخدم أدمن البورتال</label><input id="cred_adm_user" style="direction:ltr">
          <label>كلمة مرور أدمن البورتال الجديدة</label>
          <div class="pw-row"><input id="cred_adm_pass" type="password" placeholder="كلمة مرور جديدة" style="direction:ltr"><button type="button" class="pw-btn" onclick="togglePw('cred_adm_pass',this)">👁️</button></div>
          <span class="set-desc">يحدّث دخول لوحة <span class="bidi">/admin</span> فوراً ويحفظه في <span class="bidi">config.json</span> على فودافون والفلاشة مع إنهاء الجلسات الأخرى.</span>
          <button class="b-green" style="width:100%;margin-top:12px" onclick="saveRouterCreds('portal_admin')">حفظ بيانات أدمن البورتال</button>
        </div>
      </div>
    </div>
  </div>

  <!-- RSUB 5: PPPoE & DSL -->
  <div id="rsub_wan" class="rsub">
    <div id="r_wan_wrap"></div>
  </div>

  <!-- RSUB 6: SMART CONFIG EXPLORER (VF + WE + config.json) -->
  <div id="rsub_db" class="rsub">
    <div class="warn-box">
      <strong>مستكشف الكونفيج الذكي الشامل:</strong> اضغط على زر <b>📖 شرح ونصيحة</b> بجانب أي إعداد لمعرفة (1) ما هو الإعداد، (2) القيم الموثّقة، (3) أثر التعديل، (4) النصيحة الأنسب لشبكتك، و(5) مستوى الأمان:
      <span class="lvl-green">🟢 آمن</span> • <span class="lvl-yellow">🟡 يفصل لحظياً</span> • <span class="lvl-red">🔴 حرج/محمي</span>.
      أي إعداد مصنع غير موثّق يظهر بوضوح كـ <i>«إعداد داخلي للمصنع — يُنصح بعدم تعديله»</i>.
    </div>
    <div class="form-grid">
      <div>
        <label>مصدر الكونفيج</label>
        <select id="db_source" onchange="onDBSourceChange()">
          <option id="db_opt_router" value="router">قاعدة بيانات الراوتر المختار (sendcmd DB)</option>
          <option id="db_opt_portal_cfg" value="portal_cfg">إعدادات البورتال (config.json)</option>
        </select>
      </div>
      <div id="db_filter_wrap"><label>بحث في أسماء الجداول</label><input id="db_filter" placeholder="مثل: WLANBase, LEDCfg, DevAuthInfo, EthPort" oninput="filterDBTables()" style="direction:ltr"></div>
      <div id="db_select_wrap"><label>اختر جدول الإعدادات</label><select id="db_select" style="direction:ltr"></select></div>
      <div style="display:flex;align-items:flex-end;gap:6px">
        <button class="b-blue" style="flex:1;height:38px" onclick="loadSmartConfigView()">عرض الجدول</button>
      </div>
    </div>
    <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#fca5a5;margin:4px 0 12px">
      <input type="checkbox" id="db_expert_chk" style="width:16px;height:16px;accent-color:#ef4444" onchange="onExpertToggle()">
      🔓 تفعيل «وضع الخبير» (يفتح تعديل الجداول الحرجة 🔴 مثل <span class="bidi">PortBinding / GPONCFG / VLAN / MgtServer</span> مع تأكيد مزدوج)
    </label>
    <div id="db_rows_wrap"></div>
  </div>

  <!-- RSUB 7: BACKUPS -->
  <div id="rsub_backup" class="rsub">
    <div class="ok-box" id="backup_info_box">
      <strong>النسخ الاحتياطي لملفات الكونفيج (<span class="bidi">db_user_cfg.xml</span>):</strong> يحفظ نسخة طبق الأصل ومشفرة من إعدادات راوتر فودافون أو راوتر WE داخل مجلد <span class="bidi">apps/backups/</span> على الفلاشة بتوقيت القاهرة للرجوع إليها في أي وقت.
    </div>
    <div class="row-btns" style="justify-content:flex-start;margin-bottom:14px">
      <button id="btn_backup_vf" class="b-blue" onclick="backupRouter('vf')">تصدير كونفيج فودافون (H1601P) للفلاشة الآن</button>
      <button id="btn_backup_we" class="b-purple" onclick="backupRouter('we')">تصدير كونفيج WE (F670L) للفلاشة الآن</button>
      <button class="b-gray" onclick="loadBackupsList()">تحديث القائمة</button>
    </div>
    <div class="tbl-wrap">
      <table>
        <thead><tr><th id="th_backups_name">اسم النسخة الاحتياطية على الفلاشة</th><th>الحجم</th><th>إجراء</th></tr></thead>
        <tbody id="tb_backups"></tbody>
      </table>
    </div>
  </div>
</div>

<!-- TAB 4: EVENTS & CAIRO TIME -->
<div id="t_events" class="panel">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
    <h3 style="margin:0;color:#38bdf8">سجل الأحداث الموحد (MikroTik-Style) وسيرفر توقيت القاهرة</h3>
    <div class="row-btns">
      <button class="b-blue" onclick="eventAction('sync_time')">مزامنة توقيت القاهرة + WE الآن</button>
      <button class="b-green" onclick="eventAction('save_usb')">حفظ اللوج للفلاشة الآن</button>
      <button class="b-red" onclick="if(confirm('مسح السجل من الرام؟')) eventAction('clear')">مسح الرام</button>
    </div>
  </div>
  <div id="ev_time_banner" class="ok-box">جاري فحص حالة الوقت...</div>
  <div class="form-grid">
    <div>
      <label>فلترة بالمصدر</label>
      <select id="ev_f_router" onchange="loadEvents()">
        <option value="all">الكل (فودافون + WE + النظام)</option>
        <option value="vf">راوتر فودافون (VF)</option>
        <option value="we">راوتر WE (Vault)</option>
        <option value="sys">النظام والوقت (SYS)</option>
      </select>
    </div>
    <div>
      <label>فلترة بنوع الحدث</label>
      <select id="ev_f_cat" onchange="loadEvents()">
        <option value="all">كل الأحداث</option>
        <option value="portal">البورتال والمشتركين</option>
        <option value="wifi">الواي فاي والإشارة</option>
        <option value="router">تعديلات الراوترين</option>
        <option value="vault">الخزنة والفلاشة</option>
        <option value="time">سيرفر الوقت</option>
        <option value="telnet">جلسات التلنت</option>
        <option value="firewall">الفايروول والاستثناءات</option>
      </select>
    </div>
    <div>
      <label>الحفظ الدوري (دقيقة) &amp; أقصى سجل بالرام (10–2000)</label>
      <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">
        <input type="checkbox" id="ev_save_en" style="width:18px;height:18px" title="تفعيل الحفظ الدوري على الفلاشة">
        <input type="number" id="ev_save_min" min="1" max="1440" value="15" style="direction:ltr;width:85px" title="كل كم دقيقة">
        <input type="number" id="ev_max_ram" min="10" max="2000" value="400" style="direction:ltr;width:95px" title="أقصى عدد سجلات في الرام">
        <button class="b-green" onclick="saveEventLogCfg()">حفظ</button>
      </div>
      <span class="set-desc">يحفظ السجل في <span class="bidi">events_log.json</span> ويقصّ الرام تلقائياً عند تجاوز الحد المحدد لتفريغ الذاكرة.</span>
    </div>
  </div>
  <div class="tbl-wrap">
    <table>
      <thead><tr><th>التوقيت (القاهرة)</th><th>المصدر</th><th>الفئة</th><th>الحدث</th><th>التفاصيل التقنية</th></tr></thead>
      <tbody id="events_tb"></tbody>
    </table>
  </div>
</div>

<!-- TAB 5: AUTO-STATIC DHCP -->
<div id="t_dhcp" class="panel">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
    <h3 style="margin:0;color:#38bdf8">سيرفر التثبيت التلقائي الدائم للـ IP (Auto-Static DHCP على راوتر WE)</h3>
    <span id="dhcp_badge" class="pill-off">غير محمّل</span>
  </div>
  <div class="warn-box">
    <strong>كيف يعمل:</strong> أول ما أي جهاز يتصل بالشبكة ياخد IP ويتم تثبيته تلقائياً للأبد في ملف <span class="bidi">dhcp_leases.json</span> على الفلاشة (حتى بعد قطع الكهرباء).<br>
    <strong>تأكيد مهم:</strong> سيرفر الـ DHCP الأصلي على راوتر WE يجب أن يظل مغلقاً حتى لا يتعارض مع هذا السيرفر.
  </div>

  <div class="form-grid">
    <div><label>بداية النطاق (Pool Start)</label><input id="dhcp_start" value="10.0.0.50" style="direction:ltr"><span class="set-desc">أول عنوان IP يبدأ السيرفر في توزيعه للأجهزة الجديدة.</span></div>
    <div><label>نهاية النطاق (Pool End)</label><input id="dhcp_end" value="10.0.0.220" style="direction:ltr"><span class="set-desc">آخر عنوان IP في نطاق التوزيع التلقائي.</span></div>
    <div><label>بوابة الإنترنت (Gateway)</label><input id="dhcp_gw" value="10.0.0.1" style="direction:ltr"><span class="set-desc">عنوان راوتر فودافون الرئيسي الذي يخرج منه الإنترنت والبورتال.</span></div>
    <div><label>سيرفرات DNS (افصل بفاصلة)</label><input id="dhcp_dns" value="10.0.0.1" style="direction:ltr"><span class="set-desc">خادم أسماء النطاقات الموزّع للأجهزة (يُنصح بـ <span class="bidi">10.0.0.1</span> لعمل البورتال بسلاسة).</span></div>
    <div><label>مدة الـ Lease (ثانية)</label><input id="dhcp_lease" type="number" min="300" value="86400" style="direction:ltr"><span class="set-desc">مدة تجديد العنوان (86400 ثانية = 24 ساعة)، والتثبيت دائم بـ MAC الجهاز.</span></div>
  </div>
  <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#e2e8f0;margin-bottom:12px">
    <input id="dhcp_enabled" type="checkbox" style="width:auto"> تفعيل سيرفر Auto-Static DHCP على راوتر WE (<span class="bidi">10.0.0.2:67</span>)
  </label>
  <div class="row-btns" style="justify-content:flex-start;margin-bottom:14px">
    <button class="b-green" onclick="saveDHCPConfig()">حفظ وتطبيق إعدادات DHCP</button>
    <button class="b-purple" onclick="importARPToDHCP()">استيراد الأجهزة المتصلة الآن (تثبيت فوري)</button>
    <button class="b-gray" onclick="loadDHCP()">تحديث الجدول</button>
  </div>

  <div class="sec-box">
    <h3 style="margin:0 0 8px;color:#38bdf8">تثبيت / تعديل IP لجهاز يدوياً</h3>
    <div class="form-grid">
      <div><label>عنوان MAC</label><input id="dhcp_mac" placeholder="AA:BB:CC:DD:EE:FF" style="direction:ltr"></div>
      <div><label>عنوان IP الثابت</label><input id="dhcp_ip" placeholder="10.0.0.60" style="direction:ltr"></div>
      <div><label>اسم الجهاز (اختياري)</label><input id="dhcp_host" placeholder="مثال: My-Laptop"></div>
    </div>
    <button class="b-blue" style="margin-bottom:14px" onclick="saveDHCPLease()">تثبيت IP للجهاز</button>
    <div class="tbl-wrap">
      <table>
        <thead><tr><th>IP الثابت</th><th>عنوان MAC</th><th>اسم الجهاز / Hostname</th><th>إجراء</th></tr></thead>
        <tbody id="dhcp_tb"></tbody>
      </table>
    </div>
  </div>
</div>

<!-- TAB 6: VPN SNI -->
<div id="t_vpn" class="panel">
  <h3 style="margin:0 0 8px;color:#38bdf8">قفل VPN SNI لحسابات باقة البلايستيشن والألعاب (بورت <span class="ltr" id="vpn_port">8443</span>)</h3>
  <p style="font-size:12.5px;color:#cbd5e1;margin-top:0;line-height:1.6">
    أي حساب مفعّل عليه <strong>قفل VPN</strong> يُمنع تماماً من سحب أي إنترنت عادي عند فصل الـ VPN ولا يعمل إلا عبر SNI من القائمة أو أي Subdomain تابع لها.
  </p>
  <label>الدومينات المسموحة (دومين واحد في كل سطر — يشمل تلقائياً *.domain):</label>
  <textarea id="vpn_domains" style="min-height:220px"></textarea>
  <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#e2e8f0;margin:10px 0 14px">
    <input id="vpn_allow_http" type="checkbox" style="width:auto"> السماح أيضاً بـ HTTP Host / X-Online-Host Payload (غير المشفر) بجانب SSL/TLS SNI
  </label>
  <div class="row-btns" style="justify-content:flex-start">
    <button class="b-green" onclick="saveVPNSettings(false)">حفظ الدومينات</button>
    <button class="b-amber" onclick="saveVPNSettings(true)">استعادة القائمة الافتراضية (WE PS + Game On + EA)</button>
  </div>
</div>

<!-- TAB 7: DEVICE NAMES -->
<div id="t_devs" class="panel">
  <h3 style="margin:0 0 10px;color:#38bdf8">تسمية الأجهزة (MAC ⇄ الاسم في الإشعارات والرسالة المثبتة وسجل الأحداث)</h3>
  <div class="form-grid">
    <div><label>عنوان MAC</label><input id="dev_mac" placeholder="AA:BB:CC:DD:EE:FF" style="direction:ltr"></div>
    <div><label>اسم الجهاز</label><input id="dev_name" placeholder="مثال: My-Phone"></div>
  </div>
  <button class="b-blue" style="margin-bottom:14px" onclick="saveDevName()">حفظ / تعديل اسم الجهاز</button>
  <div class="tbl-wrap">
    <table>
      <thead><tr><th>اسم الجهاز</th><th>MAC</th><th>إجراء</th></tr></thead>
      <tbody id="devs_tb"></tbody>
    </table>
  </div>
</div>

<!-- TAB 8: MIKROTIK SYNC -->
<div id="t_mt" class="panel">
  <h3 style="margin:0 0 10px;color:#38bdf8">المزامنة الثنائية مع الخزنة والميكروتيك (<span class="bidi">docara_a.txt ⇄ docara_b.txt</span>)</h3>
  <p style="font-size:13px;color:#cbd5e1;margin-top:0">
    التخزين: <strong class="ltr" id="mt_dir">/mnt/usb1_1</strong> |
    ملف A: <strong class="ltr" id="usb_a">-</strong> |
    ملف B: <strong class="ltr" id="usb_b">-</strong>
  </p>
  <div class="row-btns" style="justify-content:flex-start;margin-bottom:14px">
    <button class="b-green" onclick="syncMT()">حفظ ومزامنة الملفين الآن</button>
    <button class="b-amber" id="btn_heal_mt" style="display:none" onclick="healVault()">إصلاح الفلاشة بـ fsck.fat</button>
    <button class="b-blue" onclick="importMT('auto')">استيراد الأحدث</button>
    <button class="b-gray" onclick="importMT('a')">استيراد docara_a.txt</button>
    <button class="b-gray" onclick="importMT('b')">استيراد docara_b.txt</button>
    <a class="btn b-purple" href="/admin/api/mikrotik/download">تحميل docara_a.txt</a>
  </div>
  <label>المحتوى الحالي الجاهز للميكروتيك:</label>
  <textarea id="mt_preview" readonly></textarea>
  <label>استيراد يدوي (الصق محتوى docara_a.txt أو docara_b.txt هنا):</label>
  <textarea id="mt_paste" placeholder="DOCARA:user1~...:|SYS=...|SEQ=...|END"></textarea>
  <button class="b-blue" style="margin-top:8px" onclick="importMTText()">استيراد النص وتحديث الأرصدة</button>
</div>

<!-- TAB 8.5: OTA SYSTEM UPDATES & ROLLBACK (v7.1) -->
<div id="t_ota" class="panel">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
    <h3 style="margin:0;color:#38bdf8">🔄 تحديثات النظام الهوائية (OTA Firmware Upgrade)</h3>
    <div class="row-btns">
      <span id="ota_ver_badges" class="pill-pri ltr">Portal: - | Vault: -</span>
      <button class="b-gray" onclick="loadOTAStatus()">تحديث الحالة</button>
    </div>
  </div>
  <div class="ok-box">
    <strong>نظام تحديث آمن بمستوى الراوترات الاحترافية (Zero-RAM Streaming + Anti-Brick + Auto-Rollback):</strong><br>
    • ارفع ملف <b>البورتال</b> أو <b>الـ Vault</b> أو <b>watchdog.sh</b> كلٌ في خانته المستقلة — يمكنك تحديث ملف واحد فقط أو الكل معاً في ضغطة واحدة.<br>
    • يفحص النظام تلقائياً معمارية <span class="bidi">Linux ARM 32-bit (ELF)</span> وتوقيع كل ملف (لمنع رفع <span class="bidi">vault</span> مكان <span class="bidi">portal</span>)، ويفحص صياغة <span class="bidi">watchdog.sh</span> بـ <span class="bidi">/bin/sh -n</span> مع تحويل أسطر ويندوز تلقائياً.<br>
    • قبل التبديل تُحفظ الأرصدة والنسخة السابقة (<span class="bidi">.prev</span>)، وإذا فشلت النسخة الجديدة في الإقلاع يعود النظام تلقائياً للنسخة السابقة السليمة.
  </div>
  <div id="ota_err_box" class="err-box" style="display:none"></div>

  <div class="tbl-wrap" style="margin-bottom:14px">
    <table style="min-width:560px">
      <thead><tr><th>المكوّن</th><th>الحالة الحالية على الراوتر/الفلاشة</th><th>الحجم</th><th>بصمة SHA-256</th><th>نسخة الاسترجاع (.prev)</th></tr></thead>
      <tbody id="ota_cur_tb"><tr><td colspan="5" style="color:#94a3b8;padding:12px">جارٍ فحص الملفات الحالية...</td></tr></tbody>
    </table>
  </div>

  <h4 style="margin:6px 0 8px;color:#7dd3fc">اختر ملفات التحديث (كل مكوّن في زرار مستقل):</h4>
  <div class="ota-grid">
    <div class="ota-card" id="ota_card_portal">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
        <strong>1. ملف البورتال (<span class="bidi">docara_portal</span>)</strong>
        <span id="ota_st_portal" class="pill-off">غير محدد</span>
      </div>
      <span class="set-desc">يعمل على راوتر فودافون (<span class="bidi">10.0.0.1</span>) — يُفحص كـ <span class="bidi">ARM32 ELF</span> + توقيع البورتال.</span>
      <input type="file" id="ota_file_portal" style="display:none" onchange="uploadOTAFile('portal',this)">
      <div class="row-btns" style="justify-content:flex-start">
        <button type="button" class="b-blue" onclick="document.getElementById('ota_file_portal').click()">📂 اختيار ملف docara_portal</button>
        <button type="button" class="b-gray" id="ota_clr_portal" style="display:none" onclick="clearOTAStage('portal')">إزالة</button>
      </div>
      <div class="ota-prog" id="ota_prog_portal"><div class="ota-prog-fill" id="ota_fill_portal"></div></div>
      <div class="ota-hash" id="ota_info_portal"></div>
    </div>

    <div class="ota-card" id="ota_card_vault">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
        <strong>2. ملف الخزنة (<span class="bidi">docara_vault</span>)</strong>
        <span id="ota_st_vault" class="pill-off">غير محدد</span>
      </div>
      <span class="set-desc">يعمل على راوتر WE (<span class="bidi">10.0.0.2</span>) — يُفحص كـ <span class="bidi">ARM32 ELF</span> + توقيع الخزنة.</span>
      <input type="file" id="ota_file_vault" style="display:none" onchange="uploadOTAFile('vault',this)">
      <div class="row-btns" style="justify-content:flex-start">
        <button type="button" class="b-purple" onclick="document.getElementById('ota_file_vault').click()">📂 اختيار ملف docara_vault</button>
        <button type="button" class="b-gray" id="ota_clr_vault" style="display:none" onclick="clearOTAStage('vault')">إزالة</button>
      </div>
      <div class="ota-prog" id="ota_prog_vault"><div class="ota-prog-fill" id="ota_fill_vault"></div></div>
      <div class="ota-hash" id="ota_info_vault"></div>
    </div>

    <div class="ota-card" id="ota_card_watchdog">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
        <strong>3. ملف المراقبة (<span class="bidi">watchdog.sh</span>)</strong>
        <span id="ota_st_watchdog" class="pill-off">غير محدد</span>
      </div>
      <span class="set-desc">يعمل على راوتر WE (<span class="bidi">/userconfig/watchdog.sh</span>) — تحويل <span class="bidi">LF</span> + فحص <span class="bidi">sh -n</span>.</span>
      <input type="file" id="ota_file_watchdog" accept=".sh,text/plain" style="display:none" onchange="uploadOTAFile('watchdog',this)">
      <div class="row-btns" style="justify-content:flex-start">
        <button type="button" class="b-amber" onclick="document.getElementById('ota_file_watchdog').click()">📂 اختيار ملف watchdog.sh</button>
        <button type="button" class="b-gray" id="ota_clr_watchdog" style="display:none" onclick="clearOTAStage('watchdog')">إزالة</button>
      </div>
      <div class="ota-prog" id="ota_prog_watchdog"><div class="ota-prog-fill" id="ota_fill_watchdog"></div></div>
      <div class="ota-hash" id="ota_info_watchdog"></div>
    </div>
  </div>

  <div class="opt-card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
    <div>
      <strong style="color:#34d399">تنفيذ التحديث وإعادة التشغيل التلقائي</strong>
      <div id="ota_ready_summary" class="hint" style="margin:3px 0 0">اختر ملفاً واحداً على الأقل بالأعلى ليتم تفعيل زر التحديث.</div>
    </div>
    <div class="row-btns">
      <button type="button" class="b-green" id="btn_ota_apply" style="padding:10px 18px;font-size:13.5px" disabled onclick="startOTAApply()">🚀 ابدأ التحديث الآن</button>
      <button type="button" class="b-gray" onclick="clearOTAStage('all')">مسح المجهّز</button>
    </div>
  </div>

  <div class="sec-box">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
      <strong style="color:#fcd34d">↩️ استرجاع النسخة السابقة (Rollback بضغطة واحدة)</strong>
      <div class="row-btns" id="ota_rollback_btns"></div>
    </div>
    <label>سجل آخر عملية تحديث على راوتر WE (<span class="bidi">/tmp/ota_last.log</span>):</label>
    <textarea id="ota_last_log" readonly style="min-height:115px;font-size:11.5px" placeholder="لا توجد عمليات تحديث OTA مسجلة بعد"></textarea>
  </div>
</div>

<!-- TAB 9: BYPASS & SETTINGS -->
<div id="t_cfg" class="panel">
  <h3 style="margin:0 0 10px;color:#38bdf8">الأجهزة المستثناة من الهوتسبوت (Bypass MACs)</h3>
  <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap">
    <input id="new_mac" placeholder="AA:BB:CC:DD:EE:FF" style="direction:ltr;max-width:260px">
    <button class="b-blue" onclick="bypassAction('add', document.getElementById('new_mac').value)">إضافة MAC</button>
  </div>
  <div id="mac_list" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px"></div>

  <div class="sec-box">
    <h3 style="margin:0 0 10px;color:#38bdf8">إعدادات الأدمن، Keepalive Timeout والمزامنة</h3>
    <div class="form-grid">
      <div><label>اسم الشبكة في الشعار (Brand Subtitle)</label><input id="set_brand" placeholder="HOME WI-FI" style="direction:ltr"><span class="set-desc">يظهر أسفل شعار DOCARA في صفحات الدخول والحالة.</span></div>
      <div><label>اسم مستخدم الأدمن</label><input id="set_user" style="direction:ltr"></div>
      <div>
        <label>كلمة مرور جديدة (اتركها فارغة بدون تغيير)</label>
        <div class="pw-row">
          <input id="set_pass" type="password" style="direction:ltr">
          <button type="button" class="pw-btn" onclick="togglePw('set_pass',this)">👁️</button>
        </div>
      </div>
      <div><label>تحديث الرسالة المثبتة كل (ثانية)</label><input id="set_pin_sec" type="number" min="15" max="3600" style="direction:ltr"><span class="set-desc">الفاصل الزمني بين تحديثات الرسالة المثبتة على تليجرام عند تغير الاستهلاك.</span></div>
      <div><label>مهلة Keepalive Timeout (ثانية — 0 تعطيل، أدنى 5)</label><input id="set_keepalive_sec" type="number" min="0" max="86400" style="direction:ltr"><span class="set-desc">فصل الجلسة تلقائياً لو اختفى الجهاز من الشبكة (عبر فحص ARP الحقيقي) لمدة تتجاوز هذه المهلة.</span></div>
      <div><label>الحد الأقصى لسجل الأحداث بالرام (10 – 2000)</label><input id="set_ev_max_ram" type="number" min="10" max="2000" value="400" style="direction:ltr"><span class="set-desc">يحذف أقدم الأحداث تلقائياً من الرام عند تجاوز هذا العدد لتفريغ الذاكرة دورياً.</span></div>
    </div>
    <div class="ka-presets" style="margin-bottom:6px">
      <span>ضبط سريع لحد السجل بالرام:</span>
      <button type="button" class="b-blue" onclick="setEventMaxRAMPreset(50)">50</button>
      <button type="button" class="b-blue" onclick="setEventMaxRAMPreset(100)">100</button>
      <button type="button" class="b-blue" onclick="setEventMaxRAMPreset(200)">200</button>
      <button type="button" class="b-blue" onclick="setEventMaxRAMPreset(400)">400</button>
      <button type="button" class="b-blue" onclick="setEventMaxRAMPreset(1000)">1000</button>
    </div>
    <div class="ka-presets">
      <span>ضبط سريع لـ Keepalive:</span>
      <button type="button" class="b-gray" onclick="setKeepalivePreset(0)">تعطيل (0)</button>
      <button type="button" class="b-blue" onclick="setKeepalivePreset(15)">15 ثانية</button>
      <button type="button" class="b-blue" onclick="setKeepalivePreset(30)">30 ثانية</button>
      <button type="button" class="b-blue" onclick="setKeepalivePreset(60)">60 ثانية</button>
      <button type="button" class="b-blue" onclick="setKeepalivePreset(120)">دقيقتان</button>
      <button type="button" class="b-blue" onclick="setKeepalivePreset(300)">5 دقائق</button>
      <button type="button" class="b-blue" onclick="setKeepalivePreset(600)">10 دقائق</button>
    </div>
    <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#e2e8f0;margin-bottom:8px">
      <input id="set_autosync" type="checkbox" style="width:auto"> تفعيل المزامنة الذكية (Dirty-Flag) مع docara_a.txt و docara_b.txt عند تغير الاستهلاك
    </label>
  </div>

  <div class="sec-box">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:6px">
      <h3 style="margin:0;color:#38bdf8">إعدادات بوت التليجرام والبينج (تعديل مباشر بدون ريستارت)</h3>
      <div class="row-btns">
        <span id="tg_ping_badge" class="pill-on">البينج: مفعّل ✓</span>
        <span id="tg_status_badge" class="pill-off">معطّل</span>
      </div>
    </div>
    <div class="hint" id="tg_tok_hint">لم يتم ضبط توكن بوت التليجرام بعد.</div>
    <div class="form-grid">
      <div>
        <label>توكن بوت التليجرام (Bot Token)</label>
        <div class="pw-row">
          <input id="set_tg_token" type="password" placeholder="اتركه فارغاً للإبقاء على التوكن الحالي" autocomplete="off" style="direction:ltr">
          <button type="button" class="pw-btn" onclick="togglePw('set_tg_token',this)">👁️</button>
        </div>
      </div>
      <div>
        <label>معرّف المحادثة / الجروب (Chat ID)</label>
        <input id="set_tg_chat_id" type="text" placeholder="مثال: -1001234567890 أو 123456789" style="direction:ltr">
      </div>
    </div>
    <div class="tog-item" style="margin:8px 0 12px">
      <label><input id="set_tg_ping" type="checkbox" checked> 🏓 تشغيل قياس وإظهار البينج (<span class="bidi">Ping</span>) في رسائل التليجرام (دقة عالية — وسيط 4 عينات)</label>
      <span class="set-desc">عند <b>التشغيل</b>: يقيس البينج بدقة عالية عبر 4 عينات متتالية (مع استبعاد القفزات الشاذة) ويعرضه في الرسالة المثبتة و<span class="bidi">/status</span>. عند <b>الإيقاف</b>: يتوقف القياس تماماً في الخلفية (صفر باكيتات) ويختفي سطر البينج من رسائل التليجرام.</span>
    </div>
    <div class="row-btns" style="justify-content:flex-start;margin-top:8px">
      <button type="button" class="b-green" onclick="saveSettings()">حفظ جميع الإعدادات</button>
      <button type="button" class="b-purple" onclick="testTelegram()">اختبار اتصال البوت</button>
      <button type="button" class="b-red" onclick="clearTelegram()">تعطيل / مسح التليجرام</button>
    </div>
  </div>

  <div class="sec-box" id="hw_caps_card">
    <h3 style="margin:0 0 6px;color:#38bdf8">🧠 محرك التكيّف وقدرات الهاردوير (Adaptive Engine)</h3>
    <div class="hint" style="margin-bottom:8px">
      يفحص البورتال شريحة الراوتر وموديولات الكيرنل تلقائياً عند الإقلاع لتشغيل أفضل مسار لتحديد السرعة وتجاوز تسريع الهاردوير بدون أي تعديل يدوي.
    </div>
    <div class="form-grid" style="margin-bottom:8px">
      <div class="stat" style="margin:0"><div class="k">الشريحة / المعمارية</div><div class="v ltr" id="cap_vendor" style="font-size:14px">-</div></div>
      <div class="stat" style="margin:0"><div class="k">واجهات الشبكة (LAN / WAN)</div><div class="v ltr" id="cap_ifaces" style="font-size:14px">-</div></div>
      <div class="stat" style="margin:0"><div class="k">تجاوز تسريع الهاردوير (Offload)</div><div class="v ltr" id="cap_offload" style="font-size:14px">-</div></div>
      <div class="stat" style="margin:0"><div class="k">محرك تحديد السرعة (QoS Mode)</div><div class="v ltr" id="cap_qos" style="font-size:14px">-</div></div>
    </div>
    <div id="cap_modules" style="display:flex;flex-wrap:wrap;gap:6px;margin-top:4px"></div>
    <div id="cap_warnings" class="hint" style="display:none;margin-top:8px;padding:8px 10px;border-radius:8px;background:#78350f33;border:1px solid #f59e0b55;color:#fde68a"></div>
  </div>

  <div class="sec-box" id="persist_card">
    <h3 style="margin:0 0 6px;color:#34d399">🔒 الاستمرارية التلقائية بعد الريستارت (Adaptive Persistence Engine)</h3>
    <div class="hint" style="margin-bottom:8px">
      يفحص المحرك صلاحيات الراوتر ونظام الملفات (للقراءة فقط) ليختار آمن طريقة للتشغيل التلقائي بعد انقطاع الكهرباء بدون أي مخاطرة بالسوفتوير.
    </div>
    <div class="form-grid" style="margin-bottom:8px">
      <div class="stat" style="margin:0"><div class="k">المستوى والوضع (Tier)</div><div class="v" id="ps_tier" style="font-size:13px">-</div></div>
      <div class="stat" style="margin:0"><div class="k">حالة التشغيل التلقائي</div><div class="v" id="ps_state" style="font-size:13px">-</div></div>
      <div class="stat" style="margin:0"><div class="k">بيئة النظام / الفلاش</div><div class="v ltr" id="ps_env" style="font-size:13px">-</div></div>
      <div class="stat" style="margin:0"><div class="k">الهدف / ملف الإقلاع</div><div class="v ltr" id="ps_target" style="font-size:13px">-</div></div>
    </div>
    <div id="ps_summary" class="hint" style="margin-top:4px;padding:8px 10px;border-radius:8px;background:#0f172a;border:1px solid #334155;color:#e2e8f0">جاري فحص بيئة الإقلاع...</div>
    <div id="ps_warnings" class="hint" style="display:none;margin-top:8px;padding:8px 10px;border-radius:8px;background:#78350f33;border:1px solid #f59e0b55;color:#fde68a"></div>
    <div id="ps_rootfs_optin_wrap" style="display:none;margin-top:8px;padding:8px 10px;border-radius:8px;background:#7c2d1233;border:1px solid #f9731655">
      <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#fed7aa;font-size:12px;margin:0">
        <input type="checkbox" id="ps_allow_rootfs" style="width:auto">
        <span>أوافق صراحةً على إعادة رفع <b class="ltr">/ (JFFS2)</b> مؤقتاً للكتابة لتعديل/إزالة خطاف <b class="ltr">/etc/init.d/rcS</b> (مع نسخة احتياطية <b class="ltr">.docara.bak</b> وفحص <b class="ltr">sh -n</b> وإعادة القفل فوراً).</span>
      </label>
    </div>
    <div class="row-btns" style="justify-content:flex-start;flex-wrap:wrap;gap:8px;margin-top:10px">
      <button type="button" class="b-blue" id="btn_ps_refresh" onclick="refreshPersistStatus()">🔄 إعادة فحص الاستمرارية</button>
      <button type="button" class="b-green" id="btn_ps_install" style="display:none" onclick="installPersistence()">✅ تثبيت التشغيل التلقائي</button>
      <button type="button" class="b-red" id="btn_ps_uninstall" style="display:none" onclick="uninstallPersistence()">🗑️ إزالة تثبيت DOCARA-Lite</button>
    </div>
    <div id="ps_autowake_box" style="display:none;margin-top:10px;padding:10px;border-radius:8px;background:#1e1b4b66;border:1px solid #6366f155">
      <div id="ps_autowake_desc" class="hint" style="margin:0 0 8px;color:#c7d2fe"></div>
      <div class="row-btns" style="justify-content:flex-start;flex-wrap:wrap;gap:8px">
        <a class="btn b-purple" href="/admin/api/persist/autowake?os=windows">⬇️ تحميل Auto-Wake لويندوز (.ps1 + DPAPI)</a>
        <a class="btn b-blue" href="/admin/api/persist/autowake?os=linux">⬇️ تحميل Auto-Wake للينكس / Termux (.sh)</a>
      </div>
    </div>
  </div>

  <div class="sec-box" id="topology_card">
    <h3 style="margin:0 0 6px;color:#38bdf8">🧭 مركز تبديل أوضاع الراوترات والربط الذكي (Adaptive Topology)</h3>
    <div class="hint" style="margin-bottom:10px">
      اختر وضع التشغيل بوضوح في خطوة واحدة، واحفظ إعدادات الـ <b class="ltr">PPPoE / VLAN / Bridge</b> مرة واحدة ليتم التبديل بين الراوترين بضغطة زر مع مطابقة <b class="ltr">SHA-256</b> وصمام أمان <b class="ltr">/healthz</b>.
    </div>

    <div class="form-grid" style="margin-bottom:10px">
      <div class="stat" style="margin:0"><div class="k">الوضع النشط حالياً</div><div class="v" id="topo_cur_mode" style="font-size:13px">-</div></div>
      <div class="stat" style="margin:0"><div class="k">الراوتر الحالي / المعمارية</div><div class="v ltr" id="topo_host_info" style="font-size:13px">-</div></div>
      <div class="stat" style="margin:0"><div class="k">أجهزة الشبكة / Telnet</div><div class="v" id="topo_counts" style="font-size:13px">-</div></div>
    </div>

    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;margin-bottom:12px">
      <div id="topo_qcard_dual" onclick="selectQuickTopologyMode('dual-router')" style="cursor:pointer;padding:10px;border-radius:10px;background:#0f172a;border:1px solid #334155">
        <div style="font-weight:700;color:#38bdf8;font-size:13px;margin-bottom:4px">⚡ 1. الوضع المزدوج (راوترين)</div>
        <div style="font-size:11.5px;color:#94a3b8;line-height:1.5">فودافون = البورتال الرئيسي + PPPoE، وراوتر WE = خزنة Vault + Bridge + Watchdog.</div>
      </div>
      <div id="topo_qcard_single" onclick="selectQuickTopologyMode('single-direct')" style="cursor:pointer;padding:10px;border-radius:10px;background:#0f172a;border:1px solid #334155">
        <div style="font-weight:700;color:#34d399;font-size:13px;margin-bottom:4px">🔀 2. راوتر واحد مباشر (Single)</div>
        <div style="font-size:11.5px;color:#94a3b8;line-height:1.5">تشغيل البورتال والإنترنت على راوتر واحد فقط (مثل WE بوضع 96MB المضغوط) وتحويل الآخر لـ AP.</div>
      </div>
      <div id="topo_qcard_down" onclick="selectQuickTopologyMode('downstream-router')" style="cursor:pointer;padding:10px;border-radius:10px;background:#0f172a;border:1px solid #334155">
        <div style="font-weight:700;color:#fbbf24;font-size:13px;margin-bottom:4px">🌐 3. راوتر خلفي (Downstream)</div>
        <div style="font-size:11.5px;color:#94a3b8;line-height:1.5">بوابة DOCARA خلف راوتر إنترنت علوي برينج مختلف (مثلاً 192.168.1.1 ← 10.0.0.1).</div>
      </div>
    </div>

    <div id="topo_mode_switcher_box" style="padding:12px;border-radius:10px;background:#0b1220;border:1px solid #38bdf855;margin-bottom:10px">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
        <div style="font-weight:700;font-size:13.5px;color:#e2e8f0">🛠️ إعداد التبديل المختار</div>
        <button type="button" class="b-gray" id="btn_topo_sw_fill" style="padding:4px 10px;font-size:11px" onclick="fillSwitchTargetFromProbe()">📋 تعبئة من آخر فحص</button>
      </div>

      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px;margin-bottom:10px">
        <div>
          <label for="topo_sw_mode" style="font-size:12px;color:#94a3b8">الوضع المطلوب</label>
          <select id="topo_sw_mode" onchange="updateTopologySwitchUI()">
            <option value="dual-router">الوضع المزدوج (راوترين: Portal + Vault)</option>
            <option value="single-direct">راوتر واحد مباشر (Single Direct)</option>
            <option value="downstream-router">راوتر خلفي (Downstream Router)</option>
          </select>
        </div>
        <div>
          <label for="topo_sw_scope" style="font-size:12px;color:#94a3b8">أين سيُنفَّذ البورتال؟</label>
          <select id="topo_sw_scope" onchange="updateTopologySwitchUI()">
            <option value="local">على الراوتر الحالي (تبديل موضعي)</option>
            <option value="remote_migrate">نقل إلى راوتر آخر (ترحيل عبر Telnet)</option>
          </select>
        </div>
        <div>
          <label for="topo_sw_mem" style="font-size:12px;color:#94a3b8">إدارة الذاكرة (RAM)</label>
          <select id="topo_sw_mem">
            <option value="auto">تلقائي ذكي حسب رام الراوتر (موصى به)</option>
            <option value="standard">قياسي كامل (رام 128MB فأكثر)</option>
            <option value="compact-96m">مضغوط للرام 96MB (مثل WE F670L)</option>
          </select>
        </div>
        <div>
          <label for="topo_sw_new_ip" style="font-size:12px;color:#94a3b8">عنوان IP للبورتال بعد التبديل</label>
          <input type="text" id="topo_sw_new_ip" class="ltr" placeholder="10.0.0.1 أو 10.0.0.2" autocomplete="off">
        </div>
      </div>

      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px;margin-bottom:10px">
        <div id="topo_sw_vault_wrap">
          <label for="topo_sw_vault_url" style="font-size:12px;color:#94a3b8">رابط خزنة Vault (للوضع المزدوج)</label>
          <input type="text" id="topo_sw_vault_url" class="ltr" placeholder="http://10.0.0.2:9090" autocomplete="off">
        </div>
        <div id="topo_sw_usb_wrap" style="display:none">
          <label for="topo_sw_usb" style="font-size:12px;color:#94a3b8">مسار فلاشة USB على الهدف</label>
          <input type="text" id="topo_sw_usb" class="ltr" value="/mnt/usb1_1_1" placeholder="/mnt/usb1_1_1" autocomplete="off">
        </div>
        <div id="topo_sw_upstream_wrap" style="display:none">
          <label for="topo_sw_upstream_ip" style="font-size:12px;color:#94a3b8">IP راوتر الإنترنت العلوي (لفحص التعارض)</label>
          <input type="text" id="topo_sw_upstream_ip" class="ltr" placeholder="مثال: 192.168.1.1" autocomplete="off">
        </div>
        <div id="topo_sw_remote_ip_wrap" style="display:none">
          <label for="topo_sw_target_ip" style="font-size:12px;color:#94a3b8">IP الراوتر المستهدف للنقل (Telnet)</label>
          <input type="text" id="topo_sw_target_ip" class="ltr" placeholder="مثال: 10.0.0.2" autocomplete="off">
        </div>
      </div>

      <div id="topo_sw_telnet_creds" style="display:none;padding:8px 10px;border-radius:8px;background:#1e293b88;border:1px solid #334155;margin-bottom:8px">
        <div class="hint" style="margin-bottom:6px">بيانات Telnet للراوتر الآخر (تُستخدم مؤقتاً في الذاكرة فقط بدون حفظ):</div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px">
          <div><label style="font-size:11px;color:#94a3b8">مستخدم Telnet</label><input type="text" id="topo_sw_user_mirror" class="ltr" value="admin" oninput="syncTopoTelnetFields(true)" autocomplete="off"></div>
          <div><label style="font-size:11px;color:#94a3b8">كلمة مرور Telnet</label><input type="password" id="topo_sw_pass_mirror" class="ltr" placeholder="كلمة مرور Telnet" oninput="syncTopoTelnetFields(true)" autocomplete="off"></div>
        </div>
      </div>

      <div id="topo_sw_remote_opts" style="display:none;padding:8px 10px;border-radius:8px;background:#1e293b66;border:1px solid #334155;margin-bottom:10px">
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:6px;font-size:12px;color:#e2e8f0">
          <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer"><input type="checkbox" id="topo_sw_demote_old" checked style="width:auto"> إيقاف وتنظيف البورتال القديم بعد نجاح <b class="ltr">/healthz</b></label>
          <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer"><input type="checkbox" id="topo_sw_disable_old_dhcp" checked style="width:auto"> تعطيل DHCP على الراوتر القديم (تحويله لـ AP)</label>
          <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;color:#fde68a"><input type="checkbox" id="topo_sw_stop_target_vault" checked style="width:auto"> إيقاف <b class="ltr">Vault + watchdog</b> مؤقتاً على الهدف</label>
          <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;color:#7dd3fc"><input type="checkbox" id="topo_sw_swap_ip" checked onchange="onTopoSwapIPToggle()" style="width:auto"> 🔄 تبادل عناوين IP تلقائياً (تثبيت البورتال على <b class="ltr">10.0.0.1</b> بدون تصادم)</label>
        </div>
      </div>

      <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#a7f3d0;font-size:12.5px;margin-bottom:10px;padding:7px 10px;border-radius:8px;background:#064e3b33;border:1px solid #10b98144">
        <input type="checkbox" id="topo_sw_apply_wan" onchange="updateTopologySwitchUI()" style="width:auto">
        <span>🌐 نقل إعدادات خط الإنترنت (<b class="ltr">PPPoE / VLAN / 802.1p / Bridge Port Binding</b>) المحفوظة تلقائياً مع التبديل</span>
      </label>

      <div class="row-btns" style="justify-content:flex-start;flex-wrap:wrap;gap:8px">
        <button type="button" class="b-blue" id="btn_topo_sw_preview" onclick="previewTopologySwitch()">🔎 معاينة خطة التبديل (خطوة 1 — آمن بدون تعديل)</button>
        <span id="topo_sw_status" class="hint" style="align-self:center;margin:0"></span>
      </div>
      <div id="topo_sw_plan_box" style="display:none;margin-top:10px;padding:10px;border-radius:8px;background:#020617;border:1px solid #475569"></div>
      <div id="topo_sw_verify_box" style="display:none;margin-top:10px;padding:10px;border-radius:8px;background:#052e1655;border:1px solid #22c55e66"></div>
    </div>

    <details id="topo_wan_details" style="margin-bottom:10px;padding:10px 12px;border-radius:10px;background:#0f172a;border:1px solid #334155">
      <summary style="cursor:pointer;font-weight:700;font-size:13px;color:#34d399;outline:none">🌐 إعدادات خط الإنترنت والـ Bridge المحفوظة للتبديل (PPPoE / VLAN / 802.1p / Port Binding)</summary>
      <div style="margin-top:10px">
        <div class="hint" style="margin-bottom:8px">
          احفظ بيانات <b class="ltr">PPPoE</b> والـ <b class="ltr">VLAN / 802.1p</b> وبورت الـ <b class="ltr">Bridge</b> هنا مرة واحدة (تُحفظ في <b class="ltr">config.json</b> وتُمسح تلقائياً عند تصدير <b class="ltr">config_clean.json</b>) لاستخدامها بضغطة زر عند التبديل بين WE وفودافون.
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px;margin-bottom:8px">
          <div>
            <label for="topo_wan_user" style="font-size:12px;color:#94a3b8">اسم مستخدم PPPoE</label>
            <input type="text" id="topo_wan_user" class="ltr" placeholder="12345678@isp.example" autocomplete="off">
          </div>
          <div>
            <label for="topo_wan_pass" style="font-size:12px;color:#94a3b8">كلمة مرور PPPoE</label>
            <div class="pw-row">
              <input type="password" id="topo_wan_pass" class="ltr" placeholder="اتركه فارغاً للإبقاء على المحفوظ" autocomplete="off">
              <button type="button" class="pw-btn" onclick="togglePw('topo_wan_pass',this)">👁️</button>
            </div>
          </div>
          <div>
            <label for="topo_wan_mtu" style="font-size:12px;color:#94a3b8">MTU</label>
            <input type="number" id="topo_wan_mtu" class="ltr" value="1492" min="576" max="1500">
          </div>
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;margin-bottom:8px;padding:8px;border-radius:8px;background:#1e293b66">
          <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;font-size:12px"><input type="checkbox" id="topo_wan_vlan_en" checked style="width:auto"> تفعيل VLAN للـ PPPoE</label>
          <div><label for="topo_wan_vlan_id" style="font-size:11px;color:#94a3b8">PPPoE VLAN ID</label><input type="number" id="topo_wan_vlan_id" class="ltr" value="10" min="1" max="4094"></div>
          <div>
            <label for="topo_wan_vlan_prio" style="font-size:11px;color:#94a3b8">PPPoE 802.1p</label>
            <select id="topo_wan_vlan_prio" class="ltr"><option value="0">0</option><option value="1">1</option><option value="2">2</option><option value="3">3</option><option value="4">4</option><option value="5">5</option><option value="6">6</option><option value="7">7</option></select>
          </div>
          <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;font-size:12px"><input type="checkbox" id="topo_wan_bind_all" checked style="width:auto"> ربط كل البورتات عند PPPoE</label>
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;margin-bottom:10px;padding:8px;border-radius:8px;background:#1e293b66">
          <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;font-size:12px"><input type="checkbox" id="topo_wan_br_vlan_en" checked style="width:auto"> تفعيل VLAN للـ Bridge</label>
          <div><label for="topo_wan_br_vlan_id" style="font-size:11px;color:#94a3b8">Bridge VLAN ID</label><input type="number" id="topo_wan_br_vlan_id" class="ltr" value="10" min="1" max="4094"></div>
          <div>
            <label for="topo_wan_br_vlan_prio" style="font-size:11px;color:#94a3b8">Bridge 802.1p</label>
            <select id="topo_wan_br_vlan_prio" class="ltr"><option value="0">0</option><option value="1">1</option><option value="2">2</option><option value="3">3</option><option value="4">4</option><option value="5">5</option><option value="6">6</option><option value="7">7</option></select>
          </div>
          <div>
            <label for="topo_wan_br_port" style="font-size:11px;color:#94a3b8">بورت Bridge على WE</label>
            <select id="topo_wan_br_port" class="ltr"><option value="1">LAN1 (BRPORT2)</option><option value="2">LAN2 (BRPORT3)</option><option value="3">LAN3 (BRPORT4)</option><option value="4">LAN4 (BRPORT5)</option></select>
          </div>
        </div>
        <div class="row-btns" style="justify-content:flex-start;flex-wrap:wrap;gap:8px">
          <button type="button" class="b-green" id="btn_topo_wan_save" onclick="saveTopologyWANProfile()">💾 حفظ إعدادات PPPoE / Bridge</button>
          <span id="topo_wan_pass_badge" class="hint" style="align-self:center;margin:0"></span>
        </div>
      </div>
    </details>

    <details id="topo_adv_details" style="padding:10px 12px;border-radius:10px;background:#0f172a;border:1px solid #334155">
      <summary style="cursor:pointer;font-weight:700;font-size:13px;color:#93c5fd;outline:none">🔬 أدوات متقدمة: رادار الشبكة (ARP)، الفحص العميق عبر Telnet، العُقد المربوطة، وتحويل AP نقي</summary>
      <div style="margin-top:10px">
        <div class="row-btns" style="justify-content:flex-start;flex-wrap:wrap;gap:8px;margin-bottom:10px">
          <button type="button" class="b-blue" id="btn_topo_scan" onclick="scanTopologyPeers()">📡 مسح الشبكة الآن (LAN Radar)</button>
          <button type="button" class="b-green" id="btn_topo_local" onclick="probeTopologyNode(true)">🔍 فحص الراوتر المحلي</button>
        </div>

        <div id="topo_peers_wrap" style="display:none;overflow-x:auto;margin-bottom:12px;border:1px solid #334155;border-radius:8px;background:#020617">
          <table style="width:100%;border-collapse:collapse;font-size:12px">
            <thead>
              <tr style="background:#1e293b;color:#94a3b8;text-align:right">
                <th style="padding:7px 8px">IP</th>
                <th style="padding:7px 8px">الجهاز / MAC</th>
                <th style="padding:7px 8px">الدور المكتشف</th>
                <th style="padding:7px 8px">المنافذ</th>
                <th style="padding:7px 8px">إجراء</th>
              </tr>
            </thead>
            <tbody id="topo_peers_body"></tbody>
          </table>
        </div>

        <div style="padding:10px;border-radius:8px;background:#020617;border:1px solid #334155;margin-bottom:10px">
          <div style="font-weight:700;font-size:12.5px;color:#e2e8f0;margin-bottom:8px">🔬 فحص عميق لراوتر عبر Telnet (قراءة فقط — لا تُحفظ كلمة المرور)</div>
          <div class="form-grid" style="margin-bottom:8px">
            <div><label for="topo_ip" style="font-size:12px;color:#94a3b8">عنوان IP الخاص</label><input type="text" id="topo_ip" class="ltr" value="10.0.0.2" placeholder="10.0.0.2" autocomplete="off"></div>
            <div><label for="topo_port" style="font-size:12px;color:#94a3b8">منفذ Telnet</label><input type="number" id="topo_port" class="ltr" value="23" min="1" max="65535"></div>
            <div><label for="topo_user" style="font-size:12px;color:#94a3b8">مستخدم Telnet</label><input type="text" id="topo_user" class="ltr" value="admin" oninput="syncTopoTelnetFields(false)" autocomplete="off"></div>
            <div><label for="topo_pass" style="font-size:12px;color:#94a3b8">كلمة مرور Telnet</label><input type="password" id="topo_pass" class="ltr" placeholder="تُستخدم مؤقتاً فقط" oninput="syncTopoTelnetFields(false)" autocomplete="off"></div>
          </div>
          <div class="row-btns" style="justify-content:flex-start;flex-wrap:wrap;gap:8px">
            <button type="button" class="b-purple" id="btn_topo_probe" onclick="probeTopologyNode(false)">🔬 بدء الفحص العميق (قراءة فقط)</button>
            <span id="topo_probe_status" class="hint" style="align-self:center;margin:0"></span>
          </div>
        </div>

        <div id="topo_report_box" style="display:none;padding:12px;border-radius:8px;background:#020617;border:1px solid #38bdf855;margin-bottom:10px">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
            <div id="topo_rep_title" style="font-weight:700;font-size:14px;color:#38bdf8">تقرير الفحص الهندسي</div>
            <div id="topo_rep_rec"></div>
          </div>
          <div class="form-grid" style="margin-bottom:10px">
            <div class="stat" style="margin:0"><div class="k">الشركة / الموديل / المعالج</div><div class="v" id="topo_rep_cpu" style="font-size:12px">-</div></div>
            <div class="stat" style="margin:0"><div class="k">المعمارية / الثنائي المطلوب</div><div class="v" id="topo_rep_arch" style="font-size:12px">-</div></div>
            <div class="stat" style="margin:0"><div class="k">الرام / بروفايل الذاكرة</div><div class="v" id="topo_rep_ram" style="font-size:12px">-</div></div>
            <div class="stat" style="margin:0"><div class="k">الصلاحيات / الاستمرارية</div><div class="v" id="topo_rep_persist" style="font-size:12px">-</div></div>
          </div>
          <div id="topo_rep_caps" style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px"></div>
          <div class="form-grid" style="margin-bottom:8px">
            <div class="stat" style="margin:0"><div class="k">بورتال رئيسي</div><div class="v" id="topo_rep_v_portal" style="font-size:12px">-</div></div>
            <div class="stat" style="margin:0"><div class="k">خزنة Vault + Watchdog</div><div class="v" id="topo_rep_v_vault" style="font-size:12px">-</div></div>
            <div class="stat" style="margin:0"><div class="k">Access Point نقي</div><div class="v" id="topo_rep_v_ap" style="font-size:12px">-</div></div>
          </div>
          <div id="topo_rep_blockers" class="hint" style="display:none;margin-top:8px;padding:8px 10px;border-radius:8px;background:#7f1d1d44;border:1px solid #ef444466;color:#fecaca"></div>
          <div id="topo_rep_warnings" class="hint" style="display:none;margin-top:8px;padding:8px 10px;border-radius:8px;background:#78350f33;border:1px solid #f59e0b55;color:#fde68a"></div>
          <div id="topo_rep_steps" class="hint" style="display:none;margin-top:8px;padding:8px 10px;border-radius:8px;background:#0f172a;border:1px solid #334155;color:#cbd5e1"></div>

          <div id="topo_stage2_actions" style="display:none;margin-top:12px;padding-top:10px;border-top:1px solid #1e293b">
            <div style="padding:10px;border-radius:8px;background:#0f172a;border:1px solid #334155;margin-bottom:10px">
              <div style="font-weight:700;font-size:13px;color:#34d399;margin-bottom:8px">🔗 ربط الراوتر بالنظام (Smart Pairing)</div>
              <div class="form-grid" style="margin-bottom:8px">
                <div><label for="topo_pair_name" style="font-size:12px;color:#94a3b8">الاسم التعريفي</label><input type="text" id="topo_pair_name" placeholder="مثال: WE Vault أو AP الدور الثاني" autocomplete="off"></div>
                <div>
                  <label for="topo_pair_role" style="font-size:12px;color:#94a3b8">الدور</label>
                  <select id="topo_pair_role">
                    <option value="managed_ap">Access Point مُدار (Managed AP)</option>
                    <option value="vault">خزنة Vault + Watchdog</option>
                    <option value="standby_portal">بورتال احتياطي (Standby Portal)</option>
                  </select>
                </div>
              </div>
              <button type="button" class="b-green" id="btn_topo_pair" onclick="pairProbedTopologyNode()">🔗 حفظ وربط الراوتر بالنظام</button>
            </div>

            <div style="padding:10px;border-radius:8px;background:#1c191788;border:1px solid #f59e0b55">
              <div style="font-weight:700;font-size:13px;color:#fbbf24;margin-bottom:6px">🛡️ تحويل إلى Access Point نقي (Pure AP Demotion)</div>
              <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:6px;margin-bottom:8px;font-size:12px;color:#e2e8f0">
                <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer"><input type="checkbox" id="topo_ap_stop_portal" checked style="width:auto"> إيقاف <b class="ltr">docara_portal</b></label>
                <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer"><input type="checkbox" id="topo_ap_clean_fw" checked style="width:auto"> تنظيف سلاسل <b class="ltr">DOCARA_*</b></label>
                <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer"><input type="checkbox" id="topo_ap_disable_dhcp" checked style="width:auto"> تعطيل DHCP المصنعي</label>
                <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer"><input type="checkbox" id="topo_ap_save_node" checked style="width:auto"> الحفظ كـ <b class="ltr">Managed AP</b></label>
                <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;color:#fde68a"><input type="checkbox" id="topo_ap_stop_vault" style="width:auto"> إيقاف <b class="ltr">docara_vault</b></label>
                <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;color:#fde68a"><input type="checkbox" id="topo_ap_clean_boot" style="width:auto"> إزالة خدمة إقلاع البورتال</label>
              </div>
              <div class="row-btns" style="justify-content:flex-start;flex-wrap:wrap;gap:8px">
                <button type="button" class="b-amber" id="btn_topo_ap_preview" onclick="previewAPDemotion()">🛡️ معاينة خطة التحويل (Dry-Run)</button>
                <span id="topo_ap_status" class="hint" style="align-self:center;margin:0"></span>
              </div>
              <div id="topo_ap_plan_box" style="display:none;margin-top:10px;padding:10px;border-radius:8px;background:#0f172a;border:1px solid #475569"></div>
              <div id="topo_ap_verify_box" style="display:none;margin-top:10px;padding:10px;border-radius:8px;background:#052e1655;border:1px solid #22c55e66"></div>
            </div>
          </div>
        </div>

        <div id="topo_paired_box" style="padding:10px;border-radius:8px;background:#020617;border:1px solid #334155">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
            <div style="font-weight:700;font-size:13px;color:#34d399">🔗 العُقد المربوطة بالنظام (Paired Nodes)</div>
            <button type="button" class="b-gray" id="btn_topo_nodes_refresh" style="padding:4px 10px;font-size:11px" onclick="loadPairedTopologyNodes(false)">🔄 تحديث العُقد المربوطة</button>
          </div>
          <div id="topo_paired_empty" class="hint" style="margin:0">لا توجد عُقد مربوطة حالياً.</div>
          <div id="topo_paired_table_wrap" style="display:none;overflow-x:auto;border:1px solid #1e293b;border-radius:8px">
            <table style="width:100%;border-collapse:collapse;font-size:12px">
              <thead>
                <tr style="background:#1e293b;color:#94a3b8;text-align:right">
                  <th style="padding:7px 8px">IP</th>
                  <th style="padding:7px 8px">الاسم / الموديل</th>
                  <th style="padding:7px 8px">الدور</th>
                  <th style="padding:7px 8px">المواصفات</th>
                  <th style="padding:7px 8px">الحالة</th>
                  <th style="padding:7px 8px">إجراء</th>
                </tr>
              </thead>
              <tbody id="topo_paired_body"></tbody>
            </table>
          </div>
        </div>
      </div>
    </details>
  </div>
  <div class="sec-box">
    <h3 style="margin:0 0 6px;color:#fbbf24">🔄 إعادة تشغيل الراوترين (Smart Reboot Control)</h3>
    <div class="hint" style="margin-bottom:10px">
      يحفظ البورتال تلقائياً جميع أرصدة واستهلاك المشتركين وقواعد البيانات قبل التنفيذ. عند اختيار <b>الراوترين معاً</b>، يتم تأكيد إعادة تشغيل راوتر <b>WE</b> أولاً ثم جدولة إعادة تشغيل <b>فودافون</b> بتسلسل آمن يمنع فقدان الأمر.
    </div>
    <div class="row-btns" style="justify-content:flex-start;flex-wrap:wrap;gap:8px">
      <button type="button" class="b-amber" onclick="smartReboot('vf')">🔄 إعادة تشغيل فودافون فقط (H1601P)</button>
      <button type="button" class="b-blue" onclick="smartReboot('we')">🔄 إعادة تشغيل WE فقط (F670L)</button>
      <button type="button" class="b-red" onclick="smartReboot('both')">🔁 إعادة تشغيل الراوترين معاً (WE ➔ فودافون)</button>
    </div>
  </div>

  <div class="sec-box">
    <h3 style="margin:0 0 6px;color:#38bdf8">تصدير نسخة نظيفة من config.json للنشر العام</h3>
    <div class="clean-box">
      <p class="hint" style="margin-top:0;color:#cbd5e1">
        يُنشئ ملف <strong class="ltr">config_clean.json</strong> خالٍ تماماً من بياناتك الشخصية: يحذف <strong>توكن التليجرام والـ Chat ID</strong>،
        يعيد كلمة سر الأدمن إلى <strong class="ltr">admin / admin123</strong>، ويُفرّغ <strong>الـ Bypass MACs</strong> و<strong>أسماء أجهزتك</strong> و<strong>جميع حسابات المشتركين</strong>.
      </p>
      <div class="form-grid" style="margin-bottom:8px">
        <div>
          <label>Router IP في النسخة النظيفة</label>
          <input id="exp_router_ip" type="text" value="10.0.0.1" placeholder="10.0.0.1" style="direction:ltr">
        </div>
      </div>
      <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#e2e8f0;margin-bottom:6px">
        <input id="exp_demo" type="checkbox" checked style="width:auto"> تضمين حسابين تجريبيين جاهزين (<span class="ltr">user1</span> + <span class="ltr">ps_user</span> بكلمة مرور <span class="ltr">123456</span>)
      </label>
      <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#e2e8f0;margin-bottom:12px">
        <input id="exp_def_domains" type="checkbox" checked style="width:auto"> استخدام قائمة دومينات VPN SNI الافتراضية للنسخة العامة
      </label>
      <div class="row-btns" style="justify-content:flex-start">
        <button type="button" class="b-blue" onclick="downloadCleanConfig()">تحميل config_clean.json</button>
        <button type="button" class="b-gray" onclick="previewCleanConfig()">معاينة النسخة النظيفة</button>
        <button type="button" class="b-amber" id="btn_copy_clean" style="display:none" onclick="copyCleanConfig()">نسخ المحتوى</button>
      </div>
      <div id="clean_preview_wrap" style="display:none;margin-top:10px">
        <label>معاينة config_clean.json (أعد تسميته إلى config.json عند النشر):</label>
        <textarea id="clean_preview" readonly style="min-height:220px"></textarea>
      </div>
    </div>
  </div>
</div>

<div class="foot">Powered by DOCARA-Lite {{.AppVersion}} • Created by Dr. Ahmed Reda Abdella (GPLv3)</div>
</div>

<!-- USER MODAL (WITH CALENDAR EXPIRY) -->
<div id="umodal" class="modal">
  <div class="mbox">
    <h3 id="um_title">إضافة حساب</h3>
    <label>اسم المستخدم</label><input id="um_name" style="direction:ltr">
    <label>كلمة المرور</label>
    <div class="pw-row">
      <input id="um_pass" type="password" style="direction:ltr">
      <button type="button" class="pw-btn" onclick="togglePw('um_pass',this)">👁️</button>
    </div>
    <div class="two-col">
      <div><label>إجمالي الباقة (GB)</label><input id="um_gb" type="number" step="0.01" style="direction:ltr"></div>
      <div><label>المستهلك الحالي (MB)</label><input id="um_used_mb" type="number" step="0.01" style="direction:ltr"></div>
    </div>
    <div class="two-col">
      <div><label>سرعة التحميل (Mbps — 0 مفتوحة)</label><input id="um_dl" type="number" step="0.1" min="0" style="direction:ltr"></div>
      <div><label>سرعة الرفع (Mbps — 0 مفتوحة)</label><input id="um_ul" type="number" step="0.1" min="0" style="direction:ltr"></div>
    </div>
    <div class="two-col">
      <div><label>مدة الصلاحية بالأيام (0 = مفتوحة)</label><input id="um_dur_days" type="number" min="0" step="1" value="0" style="direction:ltr"></div>
      <div><label>ساعات إضافية (اختياري)</label><input id="um_dur_hrs" type="number" min="0" max="23" step="1" value="0" style="direction:ltr"></div>
    </div>
    <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#7dd3fc;margin-top:8px">
      <input id="um_start_first" type="checkbox" style="width:auto"> بدء عدّاد المدة من أول تسجيل دخول (بدلاً من لحظة التفعيل فوراً)
    </label>
    <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#fcd34d;margin-top:6px">
      <input id="um_reset_exp" type="checkbox" style="width:auto"> إعادة حساب تاريخ الانتهاء من الآن (عند التعديل)
    </label>
    <label>أقصى عدد أجهزة متزامنة</label><input id="um_shared" type="number" min="1" value="5" style="direction:ltr">
    <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#c7d2fe;margin-top:10px">
      <input id="um_vpn" type="checkbox" style="width:auto"> قفل VPN (باقة PS/ألعاب فقط — يمنع النت عند فصل الـ VPN)
    </label>
    <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#fca5a5;margin-top:6px">
      <input id="um_dis" type="checkbox" style="width:auto"> تعطيل الحساب مؤقتاً (فصل الأجهزة ومنع الدخول مع حفظ الرصيد)
    </label>
    <div class="row-btns" style="margin-top:14px">
      <button class="b-green" style="flex:1" onclick="submitUserModal()">حفظ وتطبيق فوراً</button>
      <button class="b-gray" style="flex:1" onclick="closeUserModal()">إلغاء</button>
    </div>
  </div>
</div>

<!-- QUICK EXTEND / RENEW EXPIRY MODAL -->
<div id="extmodal" class="modal">
  <div class="mbox">
    <h3 id="ext_user_title">⏳ تمديد / تجديد الصلاحية</h3>
    <input type="hidden" id="ext_username">
    <div id="ext_cur_info" class="ok-box"></div>
    <div class="ka-presets">
      <span>ضبط سريع:</span>
      <button type="button" class="b-blue" onclick="setExtPreset(1,0)">+1 يوم</button>
      <button type="button" class="b-blue" onclick="setExtPreset(7,0)">+7 أيام</button>
      <button type="button" class="b-blue" onclick="setExtPreset(15,0)">+15 يوم</button>
      <button type="button" class="b-blue" onclick="setExtPreset(30,0)">+30 يوم</button>
    </div>
    <div class="two-col">
      <div><label>الأيام</label><input id="ext_days" type="number" value="30" step="1" style="direction:ltr"></div>
      <div><label>الساعات (اختياري)</label><input id="ext_hrs" type="number" value="0" step="1" style="direction:ltr"></div>
    </div>
    <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#fcd34d;margin-top:10px">
      <input id="ext_reset_usage" type="checkbox" style="width:auto"> تصفير استهلاك الجيجات أيضاً (عند الضغط على «تجديد اشتراك جديد»)
    </label>
    <div class="row-btns" style="margin-top:14px">
      <button class="b-green" style="flex:1" onclick="submitExtend('extend')">تمديد (+إضافة)</button>
      <button class="b-blue" style="flex:1" onclick="submitExtend('renew')">تجديد من الآن</button>
      <button class="b-amber" onclick="submitExtend('clear')">إلغاء المدة</button>
      <button class="b-gray" onclick="closeExtendModal()">إغلاق</button>
    </div>
  </div>
</div>

<!-- OTA LIVE UPGRADE OVERLAY MODAL -->
<div id="otamodal" class="modal">
  <div class="mbox" style="text-align:center;max-width:460px">
    <div class="ota-spin" id="ota_modal_spin"></div>
    <h3 id="ota_modal_title">🚀 جاري تطبيق تحديث النظام...</h3>
    <div id="ota_modal_msg" class="ok-box" style="text-align:right;margin-top:10px">جاري حفظ الأرصدة والإعدادات...</div>
    <div id="ota_modal_timer" class="hint ltr">Elapsed: 0s</div>
    <button type="button" class="b-gray" id="ota_modal_close" style="display:none;margin-top:8px" onclick="closeOTAOverlay()">إغلاق</button>
  </div>
</div>

<div id="rebootmodal" style="display:none;position:fixed;inset:0;background:rgba(2,6,23,.84);z-index:1300;align-items:center;justify-content:center;padding:16px">
  <div class="mbox" style="text-align:center;max-width:460px;width:100%">
    <div class="ota-spin" id="rb_modal_spin"></div>
    <h3 id="rb_modal_title">🔄 جاري إعادة التشغيل الآمن...</h3>
    <div id="rb_modal_msg" class="ok-box" style="text-align:right;margin-top:10px">جاري حفظ الأرصدة وتأكيد الإعدادات...</div>
    <div id="rb_modal_timer" class="hint ltr" style="margin-top:8px">Elapsed: 0s</div>
    <button type="button" class="b-gray" id="rb_modal_close" style="display:none;margin-top:10px" onclick="document.getElementById('rebootmodal').style.display='none'">إغلاق</button>
  </div>
</div>

<!-- PORT & INTERFACE CONFIGURATION MODAL (v7.4) -->
<div id="ifcfgmodal" class="modal">
  <div class="mbox" style="max-width:540px">
    <h3 id="ifm_title">⚙️ إعدادات البورت / الواجهة</h3>
    <div id="ifm_prot_warn" class="warn-box" style="display:none"></div>
    <input type="hidden" id="ifm_ifname">
    <input type="hidden" id="ifm_type">
    <input type="hidden" id="ifm_row" value="-1">

    <div class="two-col">
      <div>
        <label>اسم العرض المخصّص (Alias)</label>
        <input id="ifm_alias" type="text" maxlength="32" placeholder="مثال: لابتوب المكتب أو LAN1">
        <span class="set-desc">يمكنك كتابة اسم عربي أو إنجليزي لتسهيل تمييز البورت أو الواجهة داخل اللوحة.</span>
      </div>
      <div>
        <label>حجم الحزمة الأقصى (MTU)</label>
        <input id="ifm_mtu" type="number" min="576" max="9600" placeholder="1500" style="direction:ltr">
        <span class="set-desc">القيمة الافتراضية 1500 للإيثرنت والواي فاي (النطاق المقبول 576 إلى 9600).</span>
      </div>
    </div>

    <div id="ifm_mac_wrap" style="margin-top:10px">
      <label>عنوان MAC المخصّص (اختياري)</label>
      <div class="pw-row">
        <input id="ifm_mac" type="text" placeholder="XX:XX:XX:XX:XX:XX" style="direction:ltr;font-family:Consolas,monospace">
        <button type="button" class="pw-btn" onclick="genRandomUnicastMAC()">🎲 عشوائي</button>
      </div>
      <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#fcd34d;margin-top:6px;font-size:11.5px">
        <input id="ifm_reset_mac" type="checkbox" style="width:auto"> إلغاء تخصيص MAC والعودة للعنوان الأصلي للراوتر عند إعادة التشغيل
      </label>
      <span class="set-desc">يُشترط أن يكون عنوان Unicast صالحاً (الرقم الثاني في أول خانة زوجي مثل 02 أو 74). يُطبّق فوراً ويُحفظ للتطبيق التلقائي عند الإقلاع.</span>
    </div>

    <div id="ifm_en_wrap" class="tog-item" style="margin-top:10px">
      <label><input id="ifm_enable" type="checkbox"> <b>تفعيل البورت / الواجهة هاردويرياً (PHY ON)</b></label>
      <span class="set-desc">عند إزالة العلامة يتم فصل البورت فعلياً من شريحة السويتش وتنطفئ اللمبة الخاصة به ويظهر باللون الأسود.</span>
    </div>

    <div id="ifm_eth_wrap" style="margin-top:10px;border-top:1px solid rgba(56,189,248,.18);padding-top:10px">
      <div class="two-col">
        <div>
          <label>سرعة الربط (Link Speed)</label>
          <select id="ifm_speed" style="direction:ltr">
            <option value="0">Auto (تلقائي — مُوصى به)</option>
            <option value="3">1000 Mbps (Gigabit)</option>
            <option value="2">100 Mbps (Fast Ethernet)</option>
            <option value="1">10 Mbps</option>
          </select>
          <span class="set-desc">تحديد سرعة التفاوض الهاردويري للبورت مباشرة عبر <span class="bidi">switch_mgr</span>.</span>
        </div>
        <div>
          <label>وضع الإرسال (Duplex Mode)</label>
          <select id="ifm_duplex" style="direction:ltr">
            <option value="0">Auto (تلقائي)</option>
            <option value="2">Full Duplex (ثنائي الاتجاه)</option>
            <option value="1">Half Duplex (أحادي الاتجاه)</option>
          </select>
          <span class="set-desc">يُفضّل تركه Auto أو Full Duplex لأعلى سرعة واستقرار.</span>
        </div>
      </div>
      <div class="toggles-grid" style="margin-top:8px">
        <div class="tog-item">
          <label><input id="ifm_isolate" type="checkbox"> عزل البورت (<span class="bidi">Port Isolation</span>)</label>
          <span class="set-desc">يمنع الاتصال المباشر بين أجهزة هذا البورت وبقية بورتات LAN.</span>
        </div>
        <div class="tog-item">
          <label><input id="ifm_flow" type="checkbox"> التحكم في التدفق (<span class="bidi">Flow Control</span>)</label>
          <span class="set-desc">ينظّم تدفق الحزم لتقليل الفقد عند الضغط العالي.</span>
        </div>
        <div class="tog-item">
          <label><input id="ifm_eee" type="checkbox"> توفير الطاقة (<span class="bidi">EEE 802.3az</span>)</label>
          <span class="set-desc">يقلل استهلاك طاقة البورت عند الخمول (أغلقه إن لاحظت بطء استيقاظ).</span>
        </div>
      </div>
    </div>

    <div class="ok-box" style="margin-top:10px;margin-bottom:0;font-size:11.5px">
      💾 <b>الحفظ والتطبيق التلقائي عند التشغيل:</b> جميع التعديلات تُطبّق فوراً وتُحفظ في خزنة WE ليقوم النظام بتطبيقها أوتوماتيكياً بعد أي انقطاع كهرباء أو إعادة تشغيل.
    </div>

    <div class="row-btns" style="margin-top:14px">
      <button type="button" class="b-green" style="flex:1" onclick="submitIfaceCfg()">💾 تطبيق وحفظ فوري</button>
      <button type="button" class="b-gray" onclick="closeIfaceModal()">إغلاق</button>
    </div>
  </div>
</div>

<div id="toast" class="toast"></div>
`
