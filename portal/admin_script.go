// DOCARA-Lite — Lightweight Router Captive Portal, Quota Manager & Dual-Router Controller
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

package main

import "html/template"

var adminTpl = template.Must(template.New("admin").Parse(adminHTMLHeadAndBody + adminJSBlock))

const adminJSBlock = `<script>
window.DOCARA_VERSION = "{{.AppVersion}}";
var lastData = null;
var curTab = 't_users';
var curRouter = 'vf';
var curRSub = 'ports';
var allDBTables = [];
var settingsLoaded = false;
var vpnLoaded = false;
var modalIsEdit = false;
var modalOrigUsedMB = '';
var lastPONData = null;
var ponShowSecrets = false;
var lastLoadedDBTable = '';
var lastLoadedDBRows = null;
var lastOTAStatus = null;
var otaPollTimer = null;
var lastDHCPServerIP = '';
var overviewReqSeq = 0;
var overviewInFlight = false;
var routerStatusReqSeq = 0;
var routerStatusInFlight = false;
var ponReqSeq = 0;
var ledsCredsReqSeq = 0;
var dbViewReqSeq = 0;
var backupsReqSeq = 0;
var otaPollInFlight = false;

var ROUTER_CAPS = {
  vf: {
    allowedSubs: ['ports', 'interfaces', 'wifi', 'leds_creds', 'wan', 'db', 'backup'],
    hasPON: false,
    hasWAN: true,
    hasPortalCfg: true,
    hasMT7916: true,
    hasDualBandSync: true,
    wanLabel: 'PPPoE وخط DSL',
    ledsCredsLabel: 'اللمبات 💡 وحسابات فودافون',
    ledsTitle: '💡 حالة لمبات راوتر فودافون (H1601P V9 — قراءة هاردوير حية)',
    credsTitle: '🔐 إدارة كلمات مرور فودافون وأدمن البورتال (Anti-Lockout + اختبار حي)',
    credsWarn: '<strong>قواعد الأمان لراوتر فودافون (H1601P V9):</strong> يُمنع إدخال المسافات أو الرموز <span class="bidi">\' &quot; \\ &#96; ;</span>. عند تعديل حساب فودافون الرئيسي (<span class="bidi">DevAuthInfo Row 0</span>) يتم إجراء <b>اختبار Telnet فوري</b> عبر WE مع تراجع تلقائي عند الفشل، ومزامنة <span class="bidi">routers_auth.json</span> و<span class="bidi">vf_creds.env</span>.',
    dbRouterLabel: 'قاعدة بيانات راوتر فودافون (H1601P V9 — sendcmd DB)',
    backupInfo: '<strong>النسخ الاحتياطي لكونفيج فودافون (H1601P V9 — <span class="bidi">db_user_cfg.xml</span>):</strong> يحفظ نسخة طبق الأصل داخل <span class="bidi">apps/backups/</span> على الفلاشة بتوقيت القاهرة.',
    backupPrefix: 'vf_',
    backupTh: 'نسخ فودافون (H1601P V9) على الفلاشة'
  },
  we: {
    allowedSubs: ['ports', 'interfaces', 'wifi', 'pon', 'leds_creds', 'db', 'backup'],
    hasPON: true,
    hasWAN: false,
    hasPortalCfg: false,
    hasMT7916: false,
    hasDualBandSync: false,
    wanLabel: 'إعدادات WAN',
    ledsCredsLabel: 'اللمبات 💡 وحسابات WE',
    ledsTitle: '💡 حالة لمبات راوتر WE (F670L — قراءة هاردوير حية)',
    credsTitle: '🔐 إدارة كلمات مرور راوتر WE (F670L — ويب + Telnet)',
    credsWarn: '<strong>قواعد الأمان لراوتر WE (F670L):</strong> يُمنع إدخال المسافات أو الرموز <span class="bidi">\' &quot; \\ &#96; ;</span>. عند تحديث حساب <span class="bidi">TelnetCfg</span> يتم إجراء اختبار دخول فوري لمنع فقدان الاتصال.',
    dbRouterLabel: 'قاعدة بيانات راوتر WE (F670L — sendcmd DB)',
    backupInfo: '<strong>النسخ الاحتياطي لكونفيج WE (F670L — <span class="bidi">db_user_cfg.xml</span>):</strong> يحفظ نسخة طبق الأصل داخل <span class="bidi">apps/backups/</span> على الفلاشة بتوقيت القاهرة.',
    backupPrefix: 'we_',
    backupTh: 'نسخ WE (F670L) على الفلاشة'
  }
};

function getRouterCaps(target){
  return ROUTER_CAPS[target === 'we' ? 'we' : 'vf'];
}

function setElDisplay(id, show){
  var el = document.getElementById(id);
  if(el) el.style.display = show ? '' : 'none';
}

function applyRouterIsolation(target){
  var t = (target === 'we') ? 'we' : 'vf';
  var caps = getRouterCaps(t);
  var isVF = (t === 'vf');

  document.querySelectorAll('.subtab[data-rsub]').forEach(function(btn){
    var sid = btn.getAttribute('data-rsub');
    var allowed = caps.allowedSubs.indexOf(sid) >= 0;
    btn.style.display = allowed ? '' : 'none';
    if(sid === 'wan') btn.textContent = caps.wanLabel;
    if(sid === 'leds_creds') btn.textContent = caps.ledsCredsLabel;
  });

  if(caps.allowedSubs.indexOf(curRSub) < 0){
    curRSub = 'ports';
  }
  document.querySelectorAll('.rsub').forEach(function(p){ p.classList.remove('act'); });
  document.querySelectorAll('.subtab').forEach(function(b){ b.classList.remove('act'); });
  var activePanel = document.getElementById('rsub_' + curRSub);
  if(activePanel) activePanel.classList.add('act');
  var activeBtn = document.querySelector('.subtab[data-rsub="' + curRSub + '"]');
  if(activeBtn) activeBtn.classList.add('act');

  // Strict card/section isolation in rsub_leds_creds
  setElDisplay('led_card_vf', isVF);
  setElDisplay('led_card_we', !isVF);
  setElDisplay('cred_card_vf', isVF);
  setElDisplay('cred_card_portal', isVF);
  setElDisplay('cred_card_we', !isVF);
  var ledsTitle = document.getElementById('leds_card_title');
  if(ledsTitle) ledsTitle.textContent = caps.ledsTitle;
  var credsTitle = document.getElementById('creds_card_title');
  if(credsTitle) credsTitle.textContent = caps.credsTitle;
  var credsWarn = document.getElementById('creds_warn_box');
  if(credsWarn) credsWarn.innerHTML = caps.credsWarn;

  // Strict section isolation in rsub_wifi
  setElDisplay('r_mt7916_live', caps.hasMT7916);
  setElDisplay('r_dualband_wrap', caps.hasDualBandSync);
  if(!caps.hasMT7916){
    var mtEl = document.getElementById('r_mt7916_live');
    if(mtEl) mtEl.innerHTML = '';
  }
  if(!caps.hasDualBandSync){
    var dbEl = document.getElementById('r_dualband_wrap');
    if(dbEl) dbEl.innerHTML = '';
  }

  // Strict source isolation in rsub_db
  var dbRouterOpt = document.getElementById('db_opt_router');
  if(dbRouterOpt) dbRouterOpt.textContent = caps.dbRouterLabel;
  var dbPortalOpt = document.getElementById('db_opt_portal_cfg');
  var dbSrc = document.getElementById('db_source');
  if(dbPortalOpt){
    dbPortalOpt.style.display = caps.hasPortalCfg ? '' : 'none';
    dbPortalOpt.disabled = !caps.hasPortalCfg;
  }
  if(!caps.hasPortalCfg && dbSrc && dbSrc.value !== 'router'){
    dbSrc.value = 'router';
  }
  var showRouterDB = (!dbSrc || dbSrc.value === 'router');
  setElDisplay('db_filter_wrap', showRouterDB);
  setElDisplay('db_select_wrap', showRouterDB);

  // Strict trigger isolation in rsub_backup
  setElDisplay('btn_backup_vf', isVF);
  setElDisplay('btn_backup_we', !isVF);
  var bakInfo = document.getElementById('backup_info_box');
  if(bakInfo) bakInfo.innerHTML = caps.backupInfo;
  var bakTh = document.getElementById('th_backups_name');
  if(bakTh) bakTh.textContent = caps.backupTh;
}

function clearRouterPanels(){
  window.lastRouterPorts = [];
  window.lastRouterIfaces = [];
  var _hw = document.getElementById('r_hw_panel'); if(_hw){ _hw.style.display='none'; _hw.innerHTML=''; }
  var _rr = document.getElementById('r_ports_rear'); if(_rr){ _rr.style.display='none'; _rr.innerHTML=''; }
  var _it = document.getElementById('r_ifaces_tb'); if(_it){ _it.innerHTML=''; }
  var clearHtml = ['router_summary','r_ports_grid','r_clients_tb','r_mt7916_live','r_dualband_wrap','r_ssids_wrap','r_radios_wrap','r_wan_wrap','db_select','db_rows_wrap','creds_summary_wrap','tb_backups','pon_status_bar'];
  clearHtml.forEach(function(id){
    var el = document.getElementById(id);
    if(el) el.innerHTML = '';
  });
  var devBar = document.getElementById('r_devinfo_bar');
  if(devBar){ devBar.innerHTML = ''; devBar.style.display = 'none'; }
  var errBox = document.getElementById('router_err');
  if(errBox){ errBox.textContent = ''; errBox.style.display = 'none'; }
  var dbFilter = document.getElementById('db_filter');
  if(dbFilter) dbFilter.value = '';
  var expChk = document.getElementById('db_expert_chk');
  if(expChk) expChk.checked = false;
  var ponWrap = document.getElementById('pon_content_wrap');
  if(ponWrap) ponWrap.innerHTML = '<div class="hint">اضغط «تحديث قراءات الليزر والـ PON» لسحب بيانات الخط والليزر الآن.</div>';
  var ponBtn = document.getElementById('btn_pon_secrets');
  if(ponBtn) ponBtn.textContent = '👁️ إظهار القيم السرية';
  lastPONData = null;
  ponShowSecrets = false;
  allDBTables = [];
  lastLoadedDBTable = '';
  lastLoadedDBRows = null;
}

function getVaultIP(){
  try{
    if(lastData && lastData.vault_url){
      var u = new URL(lastData.vault_url);
      if(u.hostname) return u.hostname;
    }
  }catch(e){}
  if(lastData && lastData.vault_url){
    var m = String(lastData.vault_url).replace(/^https?:\/\//,'').split('/')[0].split(':')[0];
    if(m) return m;
  }
  return '';
}

function escHtml(s){
  return String(s == null ? '' : s)
    .replace(/&/g,'&amp;')
    .replace(/</g,'&lt;')
    .replace(/>/g,'&gt;')
    .replace(/"/g,'&quot;')
    .replace(/'/g,'&#39;');
}
function escJs(s){
  return String(s == null ? '' : s)
    .replace(/&/g,'&amp;')
    .replace(/\\/g,'\\\\')
    .replace(/'/g,"\\'")
    .replace(/"/g,'&quot;')
    .replace(/</g,'&lt;')
    .replace(/>/g,'&gt;')
    .replace(/\r/g,'\\r')
    .replace(/\n/g,'\\n')
    .replace(/\u2028/g,'\\u2028')
    .replace(/\u2029/g,'\\u2029');
}

function togglePw(id, btn){
  var el = document.getElementById(id);
  if(!el) return;
  if(el.type === 'password'){
    el.type = 'text';
    if(btn) btn.textContent = '🙈 إخفاء';
  } else {
    el.type = 'password';
    if(btn) btn.textContent = '👁️ إظهار';
  }
}

function copyText(txt, label){
  if(!txt){ toast('لا يوجد نص للنسخ', true); return; }
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(txt).then(function(){
      toast('تم النسخ بنجاح' + (label ? ': ' + label : ''), false);
    }).catch(function(){ fallbackCopy(txt, label); });
  } else {
    fallbackCopy(txt, label);
  }
}
function fallbackCopy(txt, label){
  var ta = document.createElement('textarea');
  ta.value = txt;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try{
    document.execCommand('copy');
    toast('تم النسخ بنجاح' + (label ? ': ' + label : ''), false);
  }catch(e){ toast('تعذر النسخ التلقائي', true); }
  document.body.removeChild(ta);
}
function copyField(id){
  var el = document.getElementById(id);
  if(!el || !el.value){ toast('الحقل فارغ لا يوجد نص للنسخ', true); return; }
  copyText(el.value, 'كلمة المرور');
}

function toast(msg, isErr){
  var t = document.getElementById('toast');
  t.textContent = msg;
  var cls = isErr === 'warn' ? ' warn' : (isErr ? ' err' : '');
  t.className = 'toast' + cls;
  t.style.display = 'block';
  clearTimeout(window._toastT);
  window._toastT = setTimeout(function(){ t.style.display = 'none'; }, isErr === 'warn' ? 6800 : 4200);
}

function showTab(id, btn){
  curTab = id;
  document.querySelectorAll('.panel').forEach(function(p){ p.classList.remove('act'); });
  document.querySelectorAll('.tab').forEach(function(b){ b.classList.remove('act'); });
  document.getElementById(id).classList.add('act');
  if(btn) btn.classList.add('act');
  if(id === 't_dhcp'){ loadDHCP(); }
  if(id === 't_vouchers'){ loadVouchers(); }
  if(id === 't_events'){ loadEvents(); }
  if(id === 't_ota'){ loadOTAStatus(); }
  if(id === 't_routers'){
    applyRouterIsolation(curRouter);
    loadRouterAuth();
    loadRouterStatus(curRouter);
    if(curRSub === 'backup'){ loadBackupsList(); }
    if(curRSub === 'pon' && getRouterCaps(curRouter).hasPON && !lastPONData){ loadPONVoIP(); }
    if(curRSub === 'leds_creds'){ loadLEDsAndCreds(); }
  }
}

function showRSub(id, btn){
  var caps = getRouterCaps(curRouter);
  if(caps.allowedSubs.indexOf(id) < 0){
    id = 'ports';
    btn = null;
  }
  curRSub = id;
  document.querySelectorAll('.rsub').forEach(function(p){ p.classList.remove('act'); });
  document.querySelectorAll('.subtab').forEach(function(b){ b.classList.remove('act'); });
  var panel = document.getElementById('rsub_' + id);
  if(panel) panel.classList.add('act');
  var targetBtn = btn || document.querySelector('.subtab[data-rsub="' + id + '"]');
  if(targetBtn) targetBtn.classList.add('act');
  if(id === 'backup'){ loadBackupsList(); }
  if(id === 'pon' && caps.hasPON && !lastPONData){ loadPONVoIP(); }
  if(id === 'leds_creds'){ loadLEDsAndCreds(); }
  if(id === 'db'){ onDBSourceChange(); }
}

function setKeepalivePreset(sec){
  document.getElementById('set_keepalive_sec').value = sec;
}

async function apiPost(url, payload, opts){
  try{
    var r = await fetch(url, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload||{})});
    if(r.status === 401){ window.location.href='/admin/login'; return null; }
    var d = await r.json();
    if(!r.ok || d.ok === false){ toast(d.error || 'حدث خطأ', true); return null; }
    var okMsg = (typeof d.ok === 'string' && d.ok) ? d.ok : (d.message || d.detail || '');
    if(okMsg) toast(okMsg, (d.pending_reboot || okMsg.indexOf('⚠️') === 0) ? 'warn' : false);
    if(!(opts && opts.skipOverview)) loadOverview(true);
    return d;
  }catch(e){ toast('فشل الاتصال بالراوتر', true); return null; }
}

function sigBadge(rssi, router, band, snr){
  if(!rssi) return '<span class="pill-off">سلكي / غير مرصود</span>';
  var tier = 4;
  if(rssi <= -79) tier = 0;
  else if(rssi <= -74) tier = 1;
  else if(rssi <= -68) tier = 2;
  else if(rssi <= -61) tier = 3;
  if(snr !== undefined && snr !== null && snr !== '' && !isNaN(Number(snr))){
    var sv = Number(snr);
    if(sv < 10) tier = Math.min(tier, 0);
    else if(sv < 15) tier = Math.min(tier, 1);
    else if(sv < 20) tier = Math.min(tier, 2);
    else if(sv < 25) tier = Math.min(tier, 3);
  }
  var map = [
    {cls:'pill-err',  lbl:'حرج'},
    {cls:'pill-weak', lbl:'ضعيف'},
    {cls:'pill-warn', lbl:'متوسط'},
    {cls:'pill-good', lbl:'جيد جداً'},
    {cls:'pill-on',   lbl:'ممتاز'}
  ];
  var st = map[tier] || map[2];
  var rTxt = router === 'we' ? 'WE' : (router === 'vf' ? 'VF' : '');
  var pfx = (rTxt ? rTxt + ' ' : '') + (band ? band + ' ' : '');
  return '<span class="' + st.cls + ' ltr" title="جودة الإشارة: ' + st.lbl + '">' + pfx + rssi + ' dBm • ' + st.lbl + '</span>';
}

function fmtDurationAr(sec){
  sec = Math.max(0, Math.floor(Number(sec) || 0));
  if(sec < 60) return sec + 'ث';
  var d = Math.floor(sec / 86400);
  var h = Math.floor((sec % 86400) / 3600);
  var m = Math.floor((sec % 3600) / 60);
  var s = sec % 60;
  if(d > 0) return d + 'ي ' + h + 'س ' + m + 'د';
  if(h > 0) return h + 'س ' + m + 'د';
  return m + 'د ' + s + 'ث';
}

function fmtBytesShort(b){
  b = Number(b) || 0;
  if(b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
  if(b >= 1048576) return (b / 1048576).toFixed(1) + ' MB';
  if(b >= 1024) return (b / 1024).toFixed(0) + ' KB';
  return b + ' B';
}

function renderCardSSIDs(elId, list, pillCls){
  var el = document.getElementById(elId);
  if(!el) return;
  if(!list || !list.length){
    el.innerHTML = '<span class="' + pillCls + '">اضغط لفتح البورتات والواي فاي والـ Config</span>';
    return;
  }
  el.innerHTML = list.map(function(s){
    return '<span class="' + pillCls + ' ltr">📶 ' + escHtml(s) + '</span>';
  }).join('');
}

async function loadOverview(force){
  if(!force && overviewInFlight) return;
  var seq = ++overviewReqSeq;
  overviewInFlight = true;
  try{
    var r = await fetch('/admin/api/overview', {cache:'no-store'});
    if(r.status === 401){ window.location.href='/admin/login'; return; }
    var d = await r.json();
    if(seq !== overviewReqSeq) return;
    lastData = d;

    var kaSec = (d.keepalive_timeout_sec !== undefined ? d.keepalive_timeout_sec : 60);
    if(d.version){ document.getElementById('app_ver').textContent = d.version; window.DOCARA_VERSION = d.version; }
    document.getElementById('hdr_clock').textContent = (d.time_synced ? '🕒 ' : '⚠️ ') + (d.cairo_time || '--:--:--');
    document.getElementById('saved_at').textContent = d.saved_at || '-';
    document.getElementById('mt_seq').textContent = d.mikrotik_seq;
    document.getElementById('ka_hdr').textContent = kaSec > 0 ? (kaSec + 's') : 'OFF';
    var qosEl = document.getElementById('qos_eng');
    qosEl.textContent = d.qos_engine || '-';
    if(d.hw_caps){
      renderAdaptiveCaps(d.hw_caps);
    renderPersistence(d.persistence);
      qosEl.title = (d.hw_caps.vendor || 'Linux') + ' (' + (d.hw_caps.arch || '-') + ') | LAN=' + (d.hw_caps.lan_iface || '-') + ' | WAN=' + (d.hw_caps.wan_iface || '-');
    }
    document.getElementById('pin_id').textContent = d.pin_msg_id || 0;
    document.getElementById('vpn_port').textContent = ':' + d.vpn_proxy_port;
    document.getElementById('st_users').textContent = (d.online_users || 0) + '/' + (d.total_users || (d.users||[]).length);
    document.getElementById('st_sess').textContent = (d.sessions || []).length + ' Dev';
    document.getElementById('st_wan').textContent = '↓ ' + d.wan_rx + ' | ↑ ' + d.wan_tx;
    document.getElementById('st_usr_spd').textContent = '↓ ' + d.speed_dn + ' | ↑ ' + d.speed_up;
    var hw = d.hw || {};
    var ramHtml = hw.ram_total_mb
      ? ('متاح <span class="bidi">' + hw.ram_avail_mb + '/' + hw.ram_total_mb + ' MB</span>')
      : ('متاح <span class="bidi">' + d.free_ram_mb + ' MB</span>');
    var tempHtml = hw.temp_valid ? (' • <span class="bidi">' + hw.temp_c + '°C</span>') : '';
    document.getElementById('st_sys').innerHTML = '<span class="bidi">CPU ' + d.cpu_percent + '%</span> • ' + ramHtml + tempHtml;
    var subEl = document.getElementById('st_sys_sub');
    if(subEl){
      var freqTxt = hw.cpu_freq_mhz ? (hw.cpu_freq_mhz + 'MHz') : (hw.cpu_est_mhz ? ('~' + hw.cpu_est_mhz + 'MHz') : '');
      var parts = [];
      if(hw.cpu_cores) parts.push('<span class="bidi">' + hw.cpu_cores + 'C' + (freqTxt ? ' ' + freqTxt : '') + '</span>');
      if(hw.ram_total_mb) parts.push('مستخدم <span class="bidi">' + hw.ram_used_mb + 'MB (' + hw.ram_used_pct + '%)</span>');
      if(d.sys_uptime) parts.push('<span class="bidi">' + escHtml(d.sys_uptime) + '</span>');
      subEl.innerHTML = parts.join(' • ');
    }
    var pingDisp = (d.telegram_ping_enabled === false) ? 'معطّل' : (d.ping_str || '...');
    document.getElementById('st_ping').textContent = pingDisp + ' • ' + (d.usb_status || '-');
    document.getElementById('st_time').textContent = (d.time_synced ? 'Cairo ✓' : 'Waiting NTP') + ' • Logs: ' + (d.events_count || 0);

    renderCardSSIDs('card_vf_ssids', d.vf_ssids, 'pill-pri');
    renderCardSSIDs('card_we_ssids', d.we_ssids, 'pill-pur');

    var hasVault = !!(d.vault_url && d.vault_url.length > 0);
    document.getElementById('btn_heal_hdr').style.display = hasVault ? '' : 'none';
    document.getElementById('btn_heal_mt').style.display = hasVault ? '' : 'none';
    document.getElementById('mt_dir').textContent = hasVault ? ('Vault: ' + d.vault_url) : d.mikrotik_dir;
    document.getElementById('usb_a').textContent = d.usb_a_ok ? ('SEQ=' + d.usb_a_seq) : 'غير موجود';
    document.getElementById('usb_b').textContent = d.usb_b_ok ? ('SEQ=' + d.usb_b_seq) : 'غير موجود';
    document.getElementById('mt_preview').value = d.mikrotik_preview || '';

    var tgPingBadge = document.getElementById('tg_ping_badge');
    if(tgPingBadge){
      if(d.telegram_ping_enabled === false){
        tgPingBadge.textContent = 'البينج: معطّل';
        tgPingBadge.className = 'pill-off';
      } else {
        tgPingBadge.textContent = 'البينج: مفعّل ✓';
        tgPingBadge.className = 'pill-on';
      }
    }
    var tgBadge = document.getElementById('tg_status_badge');
    var tgHint = document.getElementById('tg_tok_hint');
    if(d.telegram_enabled){
      tgBadge.textContent = 'مفعّل ✓';
      tgBadge.className = 'pill-on';
      tgHint.textContent = 'التوكن المحفوظ: ' + (d.telegram_token_masked || 'محفوظ') + ' • اترك خانة التوكن فارغة للإبقاء عليه.';
    } else if(d.telegram_token_set){
      tgBadge.textContent = 'ينقص Chat ID';
      tgBadge.className = 'pill-off';
      tgHint.textContent = 'التوكن المحفوظ: ' + (d.telegram_token_masked || 'محفوظ') + ' • أدخل الـ Chat ID لتفعيل البوت.';
    } else {
      tgBadge.textContent = 'معطّل';
      tgBadge.className = 'pill-off';
      tgHint.textContent = 'لم يتم ضبط توكن بوت التليجرام بعد — أدخل التوكن والـ Chat ID للتفعيل الفوري.';
    }

    var vCntEl = document.getElementById('tab_v_cnt');
    if(vCntEl && d.vouchers_count !== undefined){ vCntEl.textContent = d.vouchers_count; }
    if(!settingsLoaded){
      var bEl = document.getElementById('set_brand');
      if(bEl) bEl.value = d.brand_subtitle || 'HOME WI-FI';
      document.getElementById('set_user').value = d.admin_user || 'admin';
      document.getElementById('cred_adm_user').value = d.admin_user || 'admin';
      document.getElementById('set_autosync').checked = !!d.auto_sync;
      document.getElementById('set_pin_sec').value = d.pin_interval_sec || 60;
      document.getElementById('set_keepalive_sec').value = kaSec;
      var evMaxEl = document.getElementById('set_ev_max_ram');
      if(evMaxEl) evMaxEl.value = d.event_log_max_ram || 400;
      document.getElementById('set_tg_chat_id').value = d.telegram_chat_id || '';
      var pChk = document.getElementById('set_tg_ping');
      if(pChk) pChk.checked = (d.telegram_ping_enabled !== false);
      document.getElementById('exp_router_ip').value = d.router_ip || '10.0.0.1';
      settingsLoaded = true;
    }
    if(!vpnLoaded){
      document.getElementById('vpn_domains').value = (d.vpn_sni_domains || []).join('\n');
      document.getElementById('vpn_allow_http').checked = !!d.vpn_allow_http_host;
      vpnLoaded = true;
    }

    document.getElementById('users_tb').innerHTML = (d.users || []).map(function(u){
      var cls = u.percent >= 100 ? 'full' : (u.percent >= 85 ? 'warn' : '');
      var st = '';
      if(u.disabled){
        st = '<span class="pill-err">⏸️ معطّل</span>';
      } else if(u.expired){
        st = '<span class="pill-err">⌛ منتهي</span>';
      } else if(u.online > 0){
        st = '<span class="pill-on">متصل ('+u.online+')</span>';
      } else if(u.quota_bytes > 0 && u.used_bytes >= u.quota_bytes){
        st = '<span class="pill-warn">نفدت الباقة</span>';
      } else {
        st = '<span class="pill-off">أوفلاين</span>';
      }

      var expCell = '<span class="pill-off">مفتوحة</span>';
      if(u.expired){
        expCell = '<span class="pill-err">⌛ منتهية</span>' + (u.expiry_date_str ? '<div style="font-size:10px;color:#fca5a5" class="ltr">'+escHtml(u.expiry_date_str)+'</div>' : '');
      } else if(u.expiry_pending){
        expCell = '<span class="pill-pri">⏳ عند أول دخول</span><div style="font-size:10px;color:#94a3b8" class="ltr">'+escHtml(u.expiry_rem_str)+'</div>';
      } else if(u.expires_at > 0){
        var eCls = (u.expiry_rem_sec > 0 && u.expiry_rem_sec <= 86400) ? 'pill-err' : ((u.expiry_rem_sec > 0 && u.expiry_rem_sec <= 3*86400) ? 'pill-warn' : 'pill-on');
        expCell = '<span class="'+eCls+' ltr">⏳ '+escHtml(u.expiry_rem_str)+'</span>' + (u.expiry_date_str ? '<div style="font-size:10px;color:#94a3b8" class="ltr">'+escHtml(u.expiry_date_str)+'</div>' : '');
      } else if(u.duration_sec > 0){
        expCell = '<span class="pill-warn">بانتظار الساعة</span>';
      }

      var vtag = u.vpn_lock ? '<span class="vtag">VPN</span>' : '';
      var uHtml = escHtml(u.username);
      var uJs = escJs(u.username);
      var togBtn = u.disabled
        ? '<button class="b-green" onclick="toggleUser(\''+uJs+'\',false)">تشغيل</button>'
        : '<button class="b-amber" onclick="toggleUser(\''+uJs+'\',true)">تعطيل</button>';
      return '<tr>' +
        '<td><strong class="ltr">'+uHtml+'</strong>'+vtag+'<div style="font-size:10px;color:#94a3b8" class="ltr">'+u.percent+'%</div><div class="bar"><div class="fill '+cls+'" style="width:'+u.percent+'%"></div></div></td>' +
        '<td>'+st+'</td>' +
        '<td>'+expCell+'</td>' +
        '<td><span class="stag ltr">'+escHtml(u.speed_limit_str)+'</span></td>' +
        '<td class="ltr">'+escHtml(u.used_exact)+'</td>' +
        '<td class="ltr" style="color:'+(u.rem_bytes > 0 ? '#00f2fe' : '#fca5a5')+';font-weight:700">'+escHtml(u.rem_exact)+'</td>' +
        '<td class="ltr">'+escHtml(u.total_exact)+'</td>' +
        '<td class="ltr">'+u.online+' / '+u.shared_users+'</td>' +
        '<td><div class="row-btns">' +
          togBtn +
          '<button class="b-purple" onclick="openExtendModal(\''+uJs+'\')">⏳ مدة</button>' +
          '<button class="b-green" onclick="deltaGB(\''+uJs+'\')">± GB</button>' +
          '<button class="b-blue" onclick="editUser(\''+uJs+'\')">تعديل</button>' +
          '<button class="b-amber" onclick="resetUser(\''+uJs+'\')">تصفير</button>' +
          (u.online > 0 ? '<button class="b-gray" onclick="kickUser(\''+uJs+'\')">فصل</button>' : '') +
          '<button class="b-red" onclick="delUser(\''+uJs+'\')">حذف</button>' +
        '</div></td></tr>';
    }).join('');

    var blockedSet = {};
    var blockedArr = d.blocked_macs || [];
    blockedArr.forEach(function(m){ blockedSet[String(m||'').toUpperCase()] = true; });
    var devNameByMAC = {};
    (d.known_devices || []).forEach(function(dv){ devNameByMAC[String(dv.mac||'').toUpperCase()] = dv.name; });

    var stb = document.getElementById('sess_tb');
    if(!d.sessions || d.sessions.length === 0){
      stb.innerHTML = '<tr><td colspan="10" style="color:#64748b;padding:16px">لا توجد أجهزة متصلة حالياً</td></tr>';
    } else {
      stb.innerHTML = d.sessions.map(function(s){
        var vcol = s.vpn_lock
          ? '<span class="vtag">VPN LOCK</span> <span class="ltr">'+escHtml(s.last_sni || '-')+'</span> <span style="color:#94a3b8;font-size:10px">(T:'+s.active_tunnels+' B:'+s.blocked_count+')</span>'
          : '<span class="pill-on" style="font-size:11px">Main Quota</span>';
        var vTag = s.is_voucher ? '<div><span class="pill-pur" style="font-size:10px">🎟️ Voucher</span></div>' : '';
        var idleColor = '#94a3b8';
        if((s.idle_sec || 0) < 5){ idleColor = '#34d399'; }
        else if(kaSec > 0 && s.idle_sec >= Math.floor(kaSec * 0.6)){ idleColor = '#f59e0b'; }
        var isBlk = !!blockedSet[String(s.mac||'').toUpperCase()];
        var blkBtn = isBlk
          ? '<button class="b-green" onclick="blockMACAction(\'del\',\''+escJs(s.mac)+'\',\''+escJs(s.device_name)+'\')">✅ فك الحظر</button>'
          : '<button class="b-red" onclick="blockMACAction(\'add\',\''+escJs(s.mac)+'\',\''+escJs(s.device_name)+'\')">🚫 حظر</button>';
        return '<tr>' +
          '<td class="ltr"><strong>'+escHtml(s.username)+'</strong>'+vTag+'</td>' +
          '<td class="ltr" style="color:#38bdf8;font-weight:700">'+escHtml(s.device_name)+'</td>' +
          '<td class="ltr">'+escHtml(s.ip)+'<div style="font-size:10px;color:#94a3b8">'+escHtml(s.mac)+'</div></td>' +
          '<td>'+sigBadge(s.wifi_rssi, s.wifi_router, s.wifi_band)+'</td>' +
          '<td>'+vcol+'</td>' +
          '<td class="ltr">'+escHtml(s.sess_tot)+'</td>' +
          '<td class="ltr">↓ '+escHtml(s.speed_dn)+' | ↑ '+escHtml(s.speed_up)+'</td>' +
          '<td class="ltr">'+escHtml(s.uptime)+'</td>' +
          '<td class="ltr" style="color:'+idleColor+';font-weight:700">'+escHtml(s.idle_str || 'نشط')+'</td>' +
          '<td class="row-btns"><button class="b-amber" onclick="kickIP(\''+escJs(s.ip)+'\')">فصل</button>'+blkBtn+'</td></tr>';
      }).join('');
    }

    var wtb = document.getElementById('wifi_all_tb');
    var wlist = d.wifi_clients || [];
    if(!wlist.length){
      wtb.innerHTML = '<tr><td colspan="8" style="color:#64748b;padding:14px">جاري رصد أجهزة الواي فاي من الراوترين...</td></tr>';
    } else {
      wtb.innerHTML = wlist.map(function(c){
        var rb = c.router === 'we' ? '<span class="pill-pur">WE (F670L)</span>' : '<span class="pill-pri">VF (H1601P)</span>';
        var rate = c.tx_rate_kbps ? Math.round(c.tx_rate_kbps / 1000) + ' Mbps' : '-';
        var mUp = String(c.mac||'').toUpperCase();
        var isBlk = !!blockedSet[mUp];
        var blkCell = isBlk
          ? '<span class="pill-err" style="margin-left:4px">محظور</span><button class="b-green" onclick="blockMACAction(\'del\',\''+escJs(c.mac)+'\',\''+escJs(c.device_name||c.mac)+'\')">✅ فك الحظر</button>'
          : '<button class="b-red" onclick="blockMACAction(\'add\',\''+escJs(c.mac)+'\',\''+escJs(c.device_name||c.mac)+'\')">🚫 حظر</button>';
        return '<tr><td>'+rb+'</td><td style="font-weight:700;color:#38bdf8">'+escHtml(c.device_name||'-')+'</td>' +
          '<td class="ltr">'+escHtml(c.ip||'-')+'<div style="font-size:10px;color:#94a3b8">'+escHtml(c.mac)+'</div></td>' +
          '<td class="ltr">'+escHtml(c.band)+'</td>' +
          '<td>'+sigBadge(c.rssi,'','',c.snr)+' <small class="ltr" style="color:#94a3b8">SNR '+c.snr+'dB</small></td>' +
          '<td class="ltr">'+rate+' ('+escHtml(c.mode||'-')+')</td>' +
          '<td>'+(c.beamforming ? '<span class="pill-on">مفعّل</span>' : '<span class="pill-off">-</span>')+'</td>' +
          '<td class="row-btns">'+blkCell+'</td></tr>';
      }).join('');
    }

    var blkListEl = document.getElementById('blocked_mac_list');
    if(blkListEl){
      blkListEl.innerHTML = blockedArr.map(function(m){
        var mUp = String(m||'').toUpperCase();
        var dn = devNameByMAC[mUp] ? (escHtml(devNameByMAC[mUp]) + ' • ') : '';
        return '<span style="background:#2a0f18;border:1px solid #ef4444;padding:6px 10px;border-radius:8px;font-size:12px" class="ltr">🚫 ' + dn + escHtml(mUp) +
          ' <button class="b-green" style="padding:2px 8px;margin-left:6px" onclick="blockMACAction(\'del\',\''+escJs(mUp)+'\')">فك الحظر</button></span>';
      }).join('') || '<span style="color:#64748b;font-size:12px">لا توجد أجهزة محظورة حالياً</span>';
    }

    document.getElementById('devs_tb').innerHTML = (d.known_devices || []).map(function(dv){
      var em = escJs(dv.mac), en = escJs(dv.name);
      return '<tr><td class="ltr"><strong>'+escHtml(dv.name)+'</strong></td><td class="ltr">'+escHtml(dv.mac)+'</td>' +
        '<td><div class="row-btns">' +
          '<button class="b-blue" onclick="fillDev(\''+em+'\',\''+en+'\')">تعديل</button>' +
          '<button class="b-red" onclick="delDev(\''+em+'\')">حذف</button>' +
        '</div></td></tr>';
    }).join('');

    document.getElementById('mac_list').innerHTML = (d.bypass_macs || []).map(function(m){
      return '<span style="background:#091124;border:1px solid #334155;padding:6px 10px;border-radius:8px;font-size:12px" class="ltr">'+escHtml(m)+
        ' <button class="b-red" style="padding:2px 6px;margin-left:6px" onclick="bypassAction(\'del\',\''+escJs(m)+'\')">×</button></span>';
    }).join('') || '<span style="color:#64748b;font-size:12px">لا توجد أجهزة مستثناة</span>';
  }catch(e){}
  finally{
    if(seq === overviewReqSeq) overviewInFlight = false;
  }
}

// --- User & Calendar Expiry Modals ---
function openUserModal(u){
  document.getElementById('umodal').classList.add('open');
  var nm = document.getElementById('um_name');
  var pw = document.getElementById('um_pass');
  pw.type = 'password';
  if(u){
    modalIsEdit = true;
    modalOrigUsedMB = String(u.used_mb);
    document.getElementById('um_title').textContent = 'تعديل حساب: ' + u.username;
    nm.value = u.username; nm.readOnly = true;
    pw.value = u.password || '';
    document.getElementById('um_gb').value = u.quota_gb;
    document.getElementById('um_used_mb').value = modalOrigUsedMB;
    document.getElementById('um_dl').value = u.down_mbps || 0;
    document.getElementById('um_ul').value = u.up_mbps || 0;
    var dur = Number(u.duration_sec || 0);
    document.getElementById('um_dur_days').value = Math.floor(dur / 86400);
    document.getElementById('um_dur_hrs').value = Math.floor((dur % 86400) / 3600);
    document.getElementById('um_start_first').checked = !!u.start_on_first_login;
    document.getElementById('um_reset_exp').checked = false;
    document.getElementById('um_shared').value = u.shared_users || 5;
    document.getElementById('um_vpn').checked = !!u.vpn_lock;
    document.getElementById('um_dis').checked = !!u.disabled;
  } else {
    modalIsEdit = false;
    modalOrigUsedMB = '';
    document.getElementById('um_title').textContent = 'إضافة حساب جديد';
    nm.value = ''; nm.readOnly = false;
    pw.value = '';
    document.getElementById('um_gb').value = 30;
    document.getElementById('um_used_mb').value = '0';
    document.getElementById('um_dl').value = 0;
    document.getElementById('um_ul').value = 0;
    document.getElementById('um_dur_days').value = 0;
    document.getElementById('um_dur_hrs').value = 0;
    document.getElementById('um_start_first').checked = false;
    document.getElementById('um_reset_exp').checked = false;
    document.getElementById('um_shared').value = 5;
    document.getElementById('um_vpn').checked = false;
    document.getElementById('um_dis').checked = false;
  }
}
function closeUserModal(){ document.getElementById('umodal').classList.remove('open'); }
function editUser(name){
  if(!lastData) return;
  var u = (lastData.users || []).find(function(x){ return x.username === name; });
  if(u) openUserModal(u);
}
async function submitUserModal(){
  var payload = {
    mode: modalIsEdit ? 'edit' : 'create',
    username: document.getElementById('um_name').value.trim(),
    password: document.getElementById('um_pass').value,
    quota_gb: parseFloat(document.getElementById('um_gb').value) || 0,
    down_mbps: parseFloat(document.getElementById('um_dl').value) || 0,
    up_mbps: parseFloat(document.getElementById('um_ul').value) || 0,
    duration_days: parseFloat(document.getElementById('um_dur_days').value) || 0,
    duration_hours: parseFloat(document.getElementById('um_dur_hrs').value) || 0,
    start_on_first_login: document.getElementById('um_start_first').checked,
    reset_expiry: document.getElementById('um_reset_exp').checked,
    shared_users: parseInt(document.getElementById('um_shared').value, 10) || 1,
    vpn_lock: document.getElementById('um_vpn').checked,
    disabled: document.getElementById('um_dis').checked
  };
  var usedRaw = document.getElementById('um_used_mb').value.trim();
  if(!modalIsEdit || usedRaw !== modalOrigUsedMB){
    var parsedUsed = parseFloat(usedRaw);
    if(!isNaN(parsedUsed) && parsedUsed >= 0){
      payload.used_mb = parsedUsed;
    }
  }
  var ok = await apiPost('/admin/api/user/save', payload);
  if(ok) closeUserModal();
}

function openExtendModal(name){
  if(!lastData) return;
  var u = (lastData.users || []).find(function(x){ return x.username === name; });
  if(!u) return;
  document.getElementById('ext_username').value = u.username;
  document.getElementById('ext_user_title').textContent = '⏳ الصلاحية الزمنية للحساب: ' + u.username;
  var info = 'الحالة الحالية: <b>' + escHtml(u.expiry_rem_str || 'مفتوحة') + '</b>';
  if(u.expiry_date_str){ info += '<br>تاريخ الانتهاء: <span class="bidi">' + escHtml(u.expiry_date_str) + '</span> (القاهرة)'; }
  document.getElementById('ext_cur_info').innerHTML = info;
  document.getElementById('ext_days').value = 30;
  document.getElementById('ext_hrs').value = 0;
  document.getElementById('ext_reset_usage').checked = false;
  document.getElementById('extmodal').classList.add('open');
}
function closeExtendModal(){ document.getElementById('extmodal').classList.remove('open'); }
function setExtPreset(d, h){
  document.getElementById('ext_days').value = d;
  document.getElementById('ext_hrs').value = h;
}
async function submitExtend(mode){
  var u = document.getElementById('ext_username').value;
  if(mode === 'clear' && !confirm('إلغاء الحد الزمني للحساب ' + u + ' وجعله مفتوح المدة؟')) return;
  var ok = await apiPost('/admin/api/user/extend', {
    username: u,
    mode: mode,
    add_days: parseFloat(document.getElementById('ext_days').value) || 0,
    add_hours: parseFloat(document.getElementById('ext_hrs').value) || 0,
    reset_usage: document.getElementById('ext_reset_usage').checked
  });
  if(ok) closeExtendModal();
}

function toggleUser(name, dis){
  if(dis && !confirm('تأكيد تعطيل الحساب ' + name + ' وفصل أجهزته النشطة الآن مع الاحتفاظ بالرصيد؟')) return;
  apiPost('/admin/api/user/toggle', {username: name, disabled: dis});
}
function deltaGB(name){
  var v = prompt('أدخل عدد الجيجات لإضافتها (أو بالسالب للخصم، مثال: 10 أو -5) للحساب ' + name + ':');
  if(v === null || v.trim() === '') return;
  var n = parseFloat(v);
  if(isNaN(n)){ toast('رقم غير صالح', true); return; }
  apiPost('/admin/api/user/delta', {username: name, delta_gb: n});
}
function resetUser(name){ if(confirm('تأكيد تصفير استهلاك الحساب ' + name + ' إلى 0؟')) apiPost('/admin/api/user/reset', {username: name}); }
function resetAll(){ if(confirm('تأكيد تصفير استهلاك جميع الحسابات إلى 0؟')) apiPost('/admin/api/user/reset', {all: true}); }
function delUser(name){ if(confirm('تأكيد حذف الحساب ' + name + ' نهائياً؟')) apiPost('/admin/api/user/delete', {username: name}); }
function kickUser(name){ apiPost('/admin/api/kick', {username: name}); }
function kickIP(ip){ apiPost('/admin/api/kick', {ip: ip}); }
function bypassAction(act, mac){
  apiPost('/admin/api/bypass', {action: act, mac: mac}).then(function(ok){
    if(ok && act === 'add') document.getElementById('new_mac').value = '';
  });
}
function fillDev(mac, name){
  document.getElementById('dev_mac').value = mac;
  document.getElementById('dev_name').value = name;
}
function saveDevName(){
  var m = document.getElementById('dev_mac').value.trim();
  var n = document.getElementById('dev_name').value.trim();
  if(!m || !n){ toast('أدخل الـ MAC والاسم', true); return; }
  apiPost('/admin/api/device', {mac: m, name: n}).then(function(ok){
    if(ok){ document.getElementById('dev_mac').value=''; document.getElementById('dev_name').value=''; }
  });
}
function delDev(mac){ if(confirm('حذف اسم الجهاز ' + mac + '؟')) apiPost('/admin/api/device', {mac: mac, delete: true}); }
function saveVPNSettings(resetDef){
  var lines = document.getElementById('vpn_domains').value.split(/\r?\n/).map(function(s){ return s.trim(); }).filter(Boolean);
  apiPost('/admin/api/vpn', {
    domains: lines,
    allow_http_host: document.getElementById('vpn_allow_http').checked,
    reset_default: !!resetDef
  }).then(function(ok){ if(ok){ vpnLoaded = false; loadOverview(); } });
}
function syncMT(){ apiPost('/admin/api/mikrotik/sync', {}); }
function healVault(){
  toast('جارٍ فحص وإصلاح الفلاشة عبر الخزنة...', false);
  apiPost('/admin/api/vault/heal', {});
}
function forcePin(){ apiPost('/admin/api/pin', {}); }
function importMT(src){ if(confirm('تأكيد استيراد الأرصدة من ملف الميكروتيك؟')) apiPost('/admin/api/mikrotik/import', {source: src}); }
function importMTText(){
  var txt = document.getElementById('mt_paste').value.trim();
  if(!txt){ toast('الصق محتوى الملف أولاً', true); return; }
  apiPost('/admin/api/mikrotik/import', {source: 'text', content: txt});
}
function saveSettings(){
  var rawKa = document.getElementById('set_keepalive_sec').value.trim();
  var kaVal = parseInt(rawKa, 10);
  if(isNaN(kaVal) || kaVal < 0 || (kaVal > 0 && kaVal < 5) || kaVal > 86400){
    toast('مهلة Keepalive يجب أن تكون 0 (تعطيل) أو بين 5 و 86400 ثانية', true);
    return;
  }
  var evMaxEl = document.getElementById('set_ev_max_ram');
  var evMaxVal = evMaxEl ? parseInt(evMaxEl.value, 10) : 400;
  if(isNaN(evMaxVal) || evMaxVal < 10 || evMaxVal > 2000){
    toast('الحد الأقصى لسجل الأحداث في الرام يجب أن يكون بين 10 و 2000', true);
    return;
  }
  apiPost('/admin/api/settings', {
    brand_subtitle: (document.getElementById('set_brand') ? document.getElementById('set_brand').value.trim() : ''),
    admin_user: document.getElementById('set_user').value.trim(),
    admin_pass: document.getElementById('set_pass').value,
    auto_sync: document.getElementById('set_autosync').checked,
    pin_interval_sec: parseInt(document.getElementById('set_pin_sec').value, 10) || 60,
    keepalive_timeout_sec: kaVal,
    event_log_max_ram: evMaxVal,
    telegram_ping_enabled: document.getElementById('set_tg_ping').checked,
    telegram_token: document.getElementById('set_tg_token').value.trim(),
    telegram_chat_id: document.getElementById('set_tg_chat_id').value.trim(),
    clear_telegram: false
  }).then(function(ok){
    if(ok){
      document.getElementById('set_pass').value = '';
      document.getElementById('set_tg_token').value = '';
      settingsLoaded = false;
      loadOverview();
    }
  });
}
function testTelegram(){
  toast('جارٍ اختبار الاتصال ببوت التليجرام...', false);
  apiPost('/admin/api/telegram/test', {
    telegram_token: document.getElementById('set_tg_token').value.trim(),
    telegram_chat_id: document.getElementById('set_tg_chat_id').value.trim()
  });
}
function clearTelegram(){
  if(!confirm('تأكيد تعطيل التليجرام ومسح التوكن والـ Chat ID من config.json؟')) return;
  apiPost('/admin/api/settings', {clear_telegram: true}).then(function(ok){
    if(ok){
      document.getElementById('set_tg_token').value = '';
      document.getElementById('set_tg_chat_id').value = '';
      settingsLoaded = false;
      loadOverview();
    }
  });
}
function buildCleanExportURL(isPreview){
  var demo = document.getElementById('exp_demo').checked ? '1' : '0';
  var defDom = document.getElementById('exp_def_domains').checked ? '1' : '0';
  var rip = document.getElementById('exp_router_ip').value.trim();
  var q = '?demo=' + demo + '&default_domains=' + defDom;
  if(rip) q += '&router_ip=' + encodeURIComponent(rip);
  if(isPreview) q += '&preview=1';
  return '/admin/api/config/export-clean' + q;
}
function downloadCleanConfig(){ window.location.href = buildCleanExportURL(false); }
async function previewCleanConfig(){
  try{
    var r = await fetch(buildCleanExportURL(true), {cache:'no-store'});
    if(r.status === 401){ window.location.href='/admin/login'; return; }
    var txt = await r.text();
    if(!r.ok){
      try{ var j = JSON.parse(txt); toast(j.error || 'فشل إنشاء المعاينة', true); }catch(e){ toast('فشل إنشاء المعاينة', true); }
      return;
    }
    document.getElementById('clean_preview').value = txt;
    document.getElementById('clean_preview_wrap').style.display = 'block';
    document.getElementById('btn_copy_clean').style.display = 'inline-flex';
    toast('تم تجهيز معاينة النسخة النظيفة بنجاح', false);
  }catch(e){ toast('فشل الاتصال بالراوتر', true); }
}
function copyCleanConfig(){
  copyText(document.getElementById('clean_preview').value, 'config_clean.json');
}

// --- Auto-Static DHCP ---
async function loadDHCP(){
  var badge = document.getElementById('dhcp_badge');
  var tb = document.getElementById('dhcp_tb');
  try{
    var r = await fetch('/admin/api/dhcp', {cache:'no-store'});
    if(r.status === 401){ window.location.href='/admin/login'; return; }
    var d = await r.json();
    if(!r.ok){
      badge.textContent = 'غير متاح';
      badge.className = 'pill-off';
      tb.innerHTML = '<tr><td colspan="4" style="color:#f59e0b;padding:14px">'+escHtml(d.error || 'حدث خطأ')+'</td></tr>';
      return;
    }
    badge.textContent = d.running ? 'شغال ✓ (Auto-Static)' : 'متوقف';
    badge.className = d.running ? 'pill-on' : 'pill-off';
    var c = d.config || {};
    lastDHCPServerIP = c.server_ip || '';
    document.getElementById('dhcp_enabled').checked = !!c.enabled;
    document.getElementById('dhcp_start').value = c.pool_start || '10.0.0.50';
    document.getElementById('dhcp_end').value = c.pool_end || '10.0.0.220';
    document.getElementById('dhcp_gw').value = c.gateway || '10.0.0.1';
    document.getElementById('dhcp_dns').value = (c.dns && c.dns.length) ? c.dns.join(', ') : '10.0.0.1';
    document.getElementById('dhcp_lease').value = c.lease_sec || 86400;

    var list = d.leases || [];
    if(list.length === 0){
      tb.innerHTML = '<tr><td colspan="4" style="color:#64748b;padding:16px">لا توجد عناوين IP مثبتة بعد — اضغط «استيراد الأجهزة المتصلة الآن»</td></tr>';
      return;
    }
    tb.innerHTML = list.map(function(l){
      var label = l.known_name || l.hostname || '-';
      if(l.known_name && l.hostname && l.known_name !== l.hostname) label = l.known_name + ' (' + l.hostname + ')';
      var em = escJs(l.mac), eip = escJs(l.ip), eh = escJs(l.hostname || l.known_name || '');
      return '<tr><td class="ltr" style="color:#38bdf8;font-weight:700">'+escHtml(l.ip)+'</td>' +
        '<td class="ltr">'+escHtml(l.mac)+'</td>' +
        '<td class="ltr">'+escHtml(label)+'</td>' +
        '<td><div class="row-btns">' +
          '<button class="b-blue" onclick="fillDHCPLease(\''+em+'\',\''+eip+'\',\''+eh+'\')">تعديل</button>' +
          '<button class="b-red" onclick="delDHCPLease(\''+em+'\')">حذف</button>' +
        '</div></td></tr>';
    }).join('');
  }catch(e){ badge.textContent = 'خطأ اتصال'; badge.className = 'pill-off'; }
}
function renderAdaptiveCaps(c){ // adaptive-ui
  if(!c) return;
  var elV = document.getElementById('cap_vendor');
  if(!elV) return;
  elV.textContent = (c.vendor || 'Generic-Linux') + ' (' + (c.arch || '-') + ')';
  document.getElementById('cap_ifaces').textContent = 'LAN: ' + (c.lan_iface || 'br0') + '  |  WAN: ' + (c.wan_iface || 'auto');
  var offList = (c.offload_handlers && c.offload_handlers.length) ? c.offload_handlers.join(' + ') : 'None (Pure Linux)';
  document.getElementById('cap_offload').textContent = offList + ((c.offload_handlers && c.offload_handlers.length) ? (c.offload_disabled ? ' ✓' : ' !') : '');
  document.getElementById('cap_qos').textContent = c.qos_mode || '-';
  var modBox = document.getElementById('cap_modules');
  if(modBox){
    var pill = function(name, ok, extra){
      var cls = ok ? 'pill-on' : 'pill-off';
      var mark = ok ? '✓' : '✕';
      return '<span class="' + cls + ' ltr">' + escHtml(name + (extra ? ' (' + extra + ')' : '') + ' ' + mark) + '</span>';
    };
    var items = [
      pill('nat REDIRECT', !!c.ipt_redirect_ok),
      pill('xt_mac', !!c.ipt_mac_ok),
      pill('xt_REJECT', !!c.ipt_reject_ok),
      pill('xt_hashlimit', !!c.ipt_hashlimit_mode, c.ipt_hashlimit_mode || 'off'),
      pill('IPv6 Guard', !!c.ipv6_guard_active, c.ipv6_global_active ? 'dual-stack' : 'v4-only'),
      pill('sendcmd', !!c.sendcmd_found),
      pill('tc', !!c.tc_bin_found)
    ];
    if(c.switch_tool) items.push('<span class="pill-pri ltr">Switch: ' + escHtml(c.switch_tool) + '</span>');
    if(c.wifi_tool) items.push('<span class="pill-pur ltr">Wi-Fi: ' + escHtml(c.wifi_tool) + '</span>');
    modBox.innerHTML = items.join('');
  }
  var warnBox = document.getElementById('cap_warnings');
  if(warnBox){
    if(c.warnings && c.warnings.length){
      warnBox.style.display = '';
      warnBox.innerHTML = '⚠️ <b>تنبيهات التوافق:</b> ' + c.warnings.map(escHtml).join(' • ');
    } else {
      warnBox.style.display = 'none';
      warnBox.textContent = '';
    }
  }
}
var lastPersistData = null;
var persistBusy = false;
function renderPersistence(ps){ // persist-ui
  if(!ps) return;
  var elTier = document.getElementById('ps_tier');
  if(!elTier) return;
  lastPersistData = ps;
  elTier.textContent = ps.tier_label || ('Tier ' + (ps.tier || 4) + ' (' + (ps.mode || '-') + ')');
  var elState = document.getElementById('ps_state');
  if(elState){
    if(ps.installed){
      var lbl = ps.managed_by_vault ? 'مفعّل عبر Vault ✓' : (ps.managed_by_docara ? 'مفعّل (DOCARA) ✓' : 'مفعّل (Hook) ✓');
      elState.innerHTML = '<span class="pill-on">' + escHtml(lbl) + '</span>';
    } else if(ps.can_auto_install){
      elState.innerHTML = '<span class="pill-warn">جاهز للتثبيت التلقائي</span>';
    } else if(ps.requires_rootfs_optin){
      elState.innerHTML = '<span class="pill-warn">متاح بموافقة rootfs</span>';
    } else {
      elState.innerHTML = '<span class="pill-off">غير مفعّل (رام مؤقتة)</span>';
    }
  }
  var elEnv = document.getElementById('ps_env');
  if(elEnv){
    var fsStr = ps.root_fs ? (ps.root_fs + (ps.root_ro ? ' ro' : ' rw')) : '-';
    var freeStr = (ps.root_free_kb !== undefined) ? (ps.root_free_kb + ' KB') : '-';
    elEnv.textContent = 'uid=' + (ps.euid !== undefined ? ps.euid : '-') + ' | /=' + fsStr + ' | free=' + freeStr;
  }
  var elTarget = document.getElementById('ps_target');
  if(elTarget){
    var tgt = ps.target_path || ps.launcher_path || (ps.managed_by_vault ? 'Vault Watchdog' : 'Volatile RAM');
    if(ps.target_path && ps.launcher_path && ps.target_path !== ps.launcher_path){
      tgt = ps.target_path + ' -> ' + ps.launcher_path;
    }
    elTarget.textContent = tgt;
  }
  var elSum = document.getElementById('ps_summary');
  if(elSum){ elSum.textContent = ps.summary || '-'; }
  var wBox = document.getElementById('ps_warnings');
  if(wBox){
    if(ps.warnings && ps.warnings.length){
      wBox.style.display = '';
      wBox.innerHTML = '⚠️ <b>ملاحظات الأمان:</b> ' + ps.warnings.map(escHtml).join(' • ');
    } else {
      wBox.style.display = 'none';
      wBox.textContent = '';
    }
  }
  var optWrap = document.getElementById('ps_rootfs_optin_wrap');
  if(optWrap){ optWrap.style.display = ps.requires_rootfs_optin ? '' : 'none'; }
  var btnInst = document.getElementById('btn_ps_install');
  if(btnInst){
    var allowTier3 = !!ps.requires_rootfs_optin && (ps.root_free_kb >= 512);
    var showInst = !ps.installed && (!!ps.can_auto_install || allowTier3);
    btnInst.style.display = showInst ? '' : 'none';
  }
  var btnUn = document.getElementById('btn_ps_uninstall');
  if(btnUn){ btnUn.style.display = (ps.installed && ps.managed_by_docara) ? '' : 'none'; }
  var awBox = document.getElementById('ps_autowake_box');
  var awDesc = document.getElementById('ps_autowake_desc');
  if(awBox && awDesc){
    if(ps.autowake_recommended || ps.tier === 4){
      awBox.style.display = '';
      awDesc.textContent = ps.managed_by_vault
        ? 'الوضع المزدوج (Vault) يعيد تشغيل البورتال تلقائياً بعد أي ريستارت ✓ — ويمكنك أيضاً تنزيل سكربت Auto-Wake كوسيلة إيقاظ احتياطية (بدون كلمات سر نصية):'
        : 'هذا الراوتر يعمل في الرام المؤقتة (Tier 4). حمّل سكربت المُوقِظ التلقائي (Auto-Wake) على جهاز ويندوز أو لينكس/Termux لإعادة التشغيل فور أي ريستارت (يُشفّر بيانات الدخول عبر DPAPI/chmod 600):';
    } else {
      awBox.style.display = 'none';
    }
  }
}
async function refreshPersistStatus(){
  if(persistBusy) return;
  persistBusy = true;
  try{
    var r = await fetch('/admin/api/persist/status', {cache:'no-store'});
    if(r.status === 401){ window.location.href='/admin/login'; return; }
    var d = await r.json();
    if(d && d.ok && d.persistence){
      renderPersistence(d.persistence);
      toast('تم تحديث حالة الاستمرارية ✓', false);
    } else {
      toast((d && d.error) || 'تعذّر فحص الاستمرارية', true);
    }
  }catch(e){ toast('فشل الاتصال بالراوتر', true); }
  finally{ persistBusy = false; }
}
async function installPersistence(){
  if(persistBusy) return;
  var ps = lastPersistData || {};
  var allowRootfs = false;
  if(ps.requires_rootfs_optin){
    var chk = document.getElementById('ps_allow_rootfs');
    allowRootfs = !!(chk && chk.checked);
    if(!allowRootfs){ toast('يجب تفعيل خانة الموافقة الصريحة على تعديل rootfs أولاً.', true); return; }
  }
  var msg = 'تأكيد تثبيت التشغيل التلقائي بعد الريستارت؟\nالوضع: ' + (ps.mode || '-') + '\nالهدف: ' + (ps.target_path || '-');
  if(!confirm(msg)) return;
  persistBusy = true;
  try{
    var d = await apiPost('/admin/api/persist/install', {allow_rootfs: allowRootfs});
    if(d && d.persistence) renderPersistence(d.persistence);
  } finally { persistBusy = false; }
}
async function uninstallPersistence(){
  if(persistBusy) return;
  var ps = lastPersistData || {};
  var allowRootfs = false;
  if(ps.requires_rootfs_optin){
    var chk = document.getElementById('ps_allow_rootfs');
    allowRootfs = !!(chk && chk.checked);
    if(!allowRootfs){ toast('يجب تفعيل خانة الموافقة الصريحة على تعديل rootfs لإزالة خطاف /etc/init.d/rcS.', true); return; }
  }
  if(!confirm('تأكيد إزالة تثبيت الاستمرارية المُدار بواسطة DOCARA-Lite من ' + (ps.target_path || '-') + '؟')) return;
  persistBusy = true;
  try{
    var d = await apiPost('/admin/api/persist/uninstall', {allow_rootfs: allowRootfs});
    if(d && d.persistence) renderPersistence(d.persistence);
  } finally { persistBusy = false; }
}
async function saveDHCPConfig(){
  var dnsList = document.getElementById('dhcp_dns').value.split(',').map(function(x){ return x.trim(); }).filter(Boolean);
  var srvIP = lastDHCPServerIP || getVaultIP();
  var payload = {
    enabled: document.getElementById('dhcp_enabled').checked,
    iface: (lastData && lastData.lan_iface) || 'br0',
    gateway: document.getElementById('dhcp_gw').value.trim() || '10.0.0.1',
    dns: dnsList.length ? dnsList : ['10.0.0.1'],
    subnet_mask: '255.255.255.0',
    pool_start: document.getElementById('dhcp_start').value.trim() || '10.0.0.50',
    pool_end: document.getElementById('dhcp_end').value.trim() || '10.0.0.220',
    lease_sec: parseInt(document.getElementById('dhcp_lease').value, 10) || 86400
  };
  if(srvIP) payload.server_ip = srvIP;
  var ok = await apiPost('/admin/api/dhcp/config', payload);
  if(ok) loadDHCP();
}
async function importARPToDHCP(){ var ok = await apiPost('/admin/api/dhcp/lease', {action:'import_arp'}); if(ok) loadDHCP(); }
function fillDHCPLease(mac, ip, host){
  document.getElementById('dhcp_mac').value = mac;
  document.getElementById('dhcp_ip').value = ip;
  document.getElementById('dhcp_host').value = host;
}
async function saveDHCPLease(){
  var m = document.getElementById('dhcp_mac').value.trim();
  var ip = document.getElementById('dhcp_ip').value.trim();
  var h = document.getElementById('dhcp_host').value.trim();
  if(!m || !ip){ toast('أدخل عنوان MAC وعنوان IP', true); return; }
  var ok = await apiPost('/admin/api/dhcp/lease', {action:'set', mac:m, ip:ip, hostname:h});
  if(ok){
    document.getElementById('dhcp_mac').value=''; document.getElementById('dhcp_ip').value=''; document.getElementById('dhcp_host').value='';
    loadDHCP();
  }
}
async function delDHCPLease(mac){
  if(!confirm('حذف تثبيت الـ IP للجهاز ' + mac + '؟')) return;
  var ok = await apiPost('/admin/api/dhcp/lease', {action:'delete', mac:mac});
  if(ok) loadDHCP();
}

// --- Events & Cairo Time ---
async function loadEvents(){
  var fr = document.getElementById('ev_f_router').value;
  var fc = document.getElementById('ev_f_cat').value;
  try{
    var r = await fetch('/admin/api/events?router=' + encodeURIComponent(fr) + '&category=' + encodeURIComponent(fc) + '&limit=500', {cache:'no-store'});
    if(r.status === 401){ window.location.href='/admin/login'; return; }
    var d = await r.json();
    if(!d.ok) return;
    document.getElementById('ev_save_en').checked = !!d.save_enabled;
    document.getElementById('ev_save_min').value = d.save_min || 15;
    var evMaxInp = document.getElementById('ev_max_ram');
    if(evMaxInp) evMaxInp.value = d.max_ram || 400;
    var setEvMax = document.getElementById('set_ev_max_ram');
    if(setEvMax && d.max_ram) setEvMax.value = d.max_ram;
    document.getElementById('ev_time_banner').innerHTML =
      '🕒 توقيت القاهرة الآن: <b class="ltr">' + escHtml(d.cairo_time) + '</b> | ' +
      'المزامنة: <b>' + (d.time_synced ? ('✓ ' + escHtml(d.time_source)) : 'بانتظار الإنترنت') + '</b> | ' +
      'ساعة راوتر WE: <b>' + (d.we_time_synced ? '✓ متزامنة' : 'قيد المزامنة') + '</b> | ' +
      'أحداث الرام: <b>' + d.total_ram + ' / ' + (d.max_ram || 400) + '</b>' + (d.dirty ? ' (غير محفوظة على الفلاشة بعد)' : ' (محفوظة ✓)');
    var list = d.events || [];
    document.getElementById('events_tb').innerHTML = list.map(function(e){
      var rCls = e.router === 'we' ? 'pill-pur' : (e.router === 'vf' ? 'pill-pri' : 'pill-off');
      var lCls = e.level === 'error' ? 'pill-err' : (e.level === 'warn' ? 'pill-warn' : (e.level === 'ok' ? 'pill-on' : 'pill-off'));
      var bf = e.backfilled ? ' <span class="pill-pri" title="تم تصحيح التوقيت بأثر رجعي بعد ضبط الساعة">مصحح</span>' : '';
      return '<tr>' +
        '<td class="ltr">' + escHtml(e.time) + bf + '</td>' +
        '<td><span class="' + rCls + '">' + escHtml((e.router||'sys').toUpperCase()) + '</span></td>' +
        '<td><span class="' + lCls + '">' + escHtml(e.category) + '</span></td>' +
        '<td style="text-align:right;font-weight:700">' + escHtml(e.message) + '</td>' +
        '<td class="ltr" style="color:#94a3b8;white-space:normal;text-align:left;min-width:210px">' + escHtml(e.detail || '') + '</td></tr>';
    }).join('') || '<tr><td colspan="5" style="color:#64748b;padding:16px">لا توجد أحداث مطابقة للفلتر</td></tr>';
  }catch(e){}
}
async function eventAction(act){
  var ok = await apiPost('/admin/api/events/action', {action: act});
  if(ok) loadEvents();
}
async function saveEventLogCfg(){
  var evMaxInp = document.getElementById('ev_max_ram');
  var maxRam = evMaxInp ? parseInt(evMaxInp.value, 10) : 400;
  if(isNaN(maxRam) || maxRam < 10 || maxRam > 2000){
    toast('الحد الأقصى لسجل الأحداث في الرام يجب أن يكون بين 10 و 2000', true);
    return;
  }
  var ok = await apiPost('/admin/api/events/action', {
    action: 'set_save_cfg',
    enabled: document.getElementById('ev_save_en').checked,
    interval_min: parseInt(document.getElementById('ev_save_min').value, 10) || 15,
    max_ram: maxRam
  });
  if(ok){
    var sEl = document.getElementById('set_ev_max_ram');
    if(sEl) sEl.value = maxRam;
    loadEvents();
  }
}

// --- Verified Wi-Fi Value Maps (Zero Guessing — Directly from ZTE H1601P V9 & F670L Firmware) ---
function buildSelectOptions(items, curVal){
  var cur = String(curVal == null ? '' : curVal);
  var found = false;
  var html = items.map(function(it){
    var sel = (String(it.v) === cur);
    if(sel) found = true;
    return '<option value="' + escHtml(it.v) + '"' + (sel ? ' selected' : '') + '>' + escHtml(it.l) + '</option>';
  }).join('');
  if(!found && cur !== ''){
    html = '<option value="' + escHtml(cur) + '" selected>القيمة الحالية (' + escHtml(cur) + ')</option>' + html;
  }
  return html;
}

function getBandwidthOptions(router, band){
  if(band === '2.4GHz'){
    return [
      {v:'0', l:'20MHz (0) — أعلى ثبات وأقل تداخل'},
      {v:'1', l:'40MHz (1) — سرعة أعلى'},
      {v:'2', l:'Auto 20/40MHz (2) — تلقائي'}
    ];
  }
  var list5 = [
    {v:'0', l:'20MHz (0)'},
    {v:'1', l:'40MHz (1)'},
    {v:'2', l:'Auto (2) — تلقائي'},
    {v:'3', l:'80MHz (3) — سريع ومتوازن'}
  ];
  if(router === 'vf'){
    list5.push({v:'4', l:'160MHz (4) — أقصى سرعة Wi-Fi 6 (MT7916)'});
  }
  return list5;
}

var TXPOWER_OPTIONS = [
  {v:'1', l:'100% (1) — أقصى مدى وتغطية'},
  {v:'2', l:'80% (2) — قوي ومتوازن'},
  {v:'3', l:'60% (3) — متوسط (تقليل التداخل)'},
  {v:'4', l:'40% (4) — منخفض'},
  {v:'5', l:'20% (5) — أدنى طاقة'}
];

function getChannelOptions(band){
  if(band === '2.4GHz'){
    return [1,2,3,4,5,6,7,8,9,10,11,12,13].map(function(c){
      var note = (c===1||c===6||c===11) ? ' ★ موصى به' : '';
      return {v:String(c), l:'Channel ' + c + note};
    });
  }
  return [36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,149,153,157,161,165].map(function(c){
    var note = (c===36||c===40||c===44||c===48) ? ' ★ بدون DFS' : (c>=52&&c<=144 ? ' (DFS)' : '');
    return {v:String(c), l:'Channel ' + c + note};
  });
}

var WIFI6_META = {
  SUBeamform: {
    t: 'Beamforming (توجيه الإشارة الذكي)',
    d: 'يركّز موجة الواي فاي مباشرة تجاه مكان كل جهاز متصل بدل بثها عشوائياً في كل الاتجاهات، مما يقوّي الإشارة والمدى.'
  },
  DownLinkOFDMA: {
    t: 'Downlink OFDMA (Wi-Fi 6 — التحميل المتوازي)',
    d: 'يقسّم القناة اللاسلكية لخدمة عدة موبايلات في نفس اللحظة أثناء التحميل لتقليل البنج واللاج وقت الازدحام.'
  },
  UPLinkOFDMA: {
    t: 'Uplink OFDMA (Wi-Fi 6 — الرفع المتوازي)',
    d: 'يسمح لعدة أجهزة بإرسال البيانات للراوتر معاً في نفس الوقت لتقليل التقطيع في المكالمات والألعاب.'
  },
  DownLinkMUMIMO: {
    t: 'Downlink MU-MIMO (تعدد المسارات للتحميل)',
    d: 'يرسل حزم بيانات منفصلة لعدة أجهزة بالتوازي لرفع السعة الإجمالية للشبكة.'
  },
  UPLinkMUMIMO: {
    t: 'Uplink MU-MIMO (تعدد المسارات للرفع)',
    d: 'يستقبل البيانات من أكثر من جهاز في نفس اللحظة لتحسين سرعة الرفع وتقليل الانتظار.'
  },
  TWTSupport: {
    t: 'TWT — Target Wake Time (توفير البطارية)',
    d: 'ميزة Wi-Fi 6 تجدول استيقاظ شريحة الواي فاي في الموبايلات الحديثة فقط وقت وجود بيانات لتوفير البطارية.'
  },
  SpatialReuse: {
    t: 'Spatial Reuse / BSS Coloring (مقاومة تداخل الجيران)',
    d: 'يميز شبكتك بلون رقمي خاص لتجاهل الإشارات الضعيفة من شبكات الجيران على نفس القناة.'
  },
  MUMIMO: {
    t: 'MU-MIMO (توزيع متعدد الأجهزة)',
    d: 'يتواصل مع أكثر من جهاز في آنٍ واحد بدل التناوب لتحسين السرعة مع تعدد الأجهزة.'
  },
  VHTSubfer: {
    t: 'VHT Beamformer (توجيه الإشارة لـ Wi-Fi 5)',
    d: 'يعزز قوة وثبات إشارة تردد 5GHz على راوتر WE لأجهزة 802.11ac.'
  }
};

// --- Smart Config Explorer Dictionary (5-Point Verified Cards + 3-Level Safety) ---
var CONFIG_DICT = {
  'BandWidth': {
    lvl:'yellow', what:'عرض نطاق القناة اللاسلكية في جدول WLANBase.',
    vals:'2.4GHz: 0=20MHz | 1=40MHz | 2=Auto. وعلى 5GHz: 0=20MHz | 1=40MHz | 2=Auto | 3=80MHz | 4=160MHz (فودافون H1601P فقط؛ WE أقصاه 3).',
    effect:'يحدد السرعة القصوى مقابل الثبات ومقاومة تداخل الجيران. تغييره يفصل الواي فاي لثوانٍ.',
    tip:'20MHz (0) على 2.4GHz لأعلى ثبات، و 80MHz (3) على 5GHz لأفضل توازن وسرعة متوافقة مع كل الموبايلات.'
  },
  'Channel': {
    lvl:'yellow', what:'رقم القناة اللاسلكية المستخدمة لبث الواي فاي.',
    vals:'2.4GHz: 1 إلى 13 | 5GHz: 36, 40, 44, 48 (بدون DFS) أو 52..165.',
    effect:'اختيار قناة هادئة يقلل التداخل والبنج ويمنع تقطيع المكالمات. يفصل الواي فاي لحظياً عند التطبيق.',
    tip:'استخدم 1 أو 6 أو 11 على 2.4GHz (قناة مختلفة لكل راوتر)، و 36 أو 44 على 5GHz.'
  },
  'AutoChannelEnabled': {
    lvl:'yellow', what:'التبديل التلقائي للقناة اللاسلكية.',
    vals:'0 = يدوي (قناة ثابتة) | 1 = تلقائي.',
    effect:'التبديل التلقائي قد يغير القناة فجأة ويسبب تقطيعاً لحظياً في الألعاب.',
    tip:'يُنصح بـ 0 (يدوي) مع تثبيت قناة مختلفة بين راوتر فودافون وراوتر WE.'
  },
  'TxPower': {
    lvl:'green', what:'نسبة قوة إرسال هوائيات الواي فاي.',
    vals:'1 = 100% | 2 = 80% | 3 = 60% | 4 = 40% | 5 = 20%.',
    effect:'تخفيض القوة في الشقة القريبة يمنع تداخل الراوترين ويساعد الموبايل ينتقل (Roaming) للأقرب.',
    tip:'1 (100%) لأقصى تغطية، أو 2 (80%) لو الراوترين قريبين من بعض.'
  },
  'RadioStatus': {
    lvl:'yellow', what:'المفتاح الرئيسي لتشغيل أو إطفاء كارت الواي فاي (2.4GHz أو 5GHz).',
    vals:'1 = شغال | 0 = مطفي بالكامل.',
    effect:'إيقافه يفصل كل الأجهزة المتصلة بهذا التردد فوراً.',
    tip:'أبقه 1 للترددات التي تستخدمها فقط.'
  },
  'PowerEnhance': {
    lvl:'green', what:'تعزيز مضخم الإشارة اللاسلكية.',
    vals:'1 = مفعّل | 0 = معطّل.',
    effect:'يحسن اختراق الجدران والوصول للغرف البعيدة.',
    tip:'يُنصح بإبقائه 1.'
  },
  'SGIEnabled': {
    lvl:'green', what:'Short Guard Interval — تقليص الفاصل الزمني بين إطارات الواي فاي.',
    vals:'1 = مفعّل | 0 = معطّل.',
    effect:'يرفع سرعة النقل الفعلية بنحو 10% عندما تكون الإشارة جيدة.',
    tip:'يُنصح بـ 1.'
  },
  'BeaconInterval': {
    lvl:'yellow', what:'الفاصل الزمني بالملي ثانية بين إشارات التعريف (Beacons) للواي فاي.',
    vals:'20 إلى 1000 ms (الافتراضي القياسي 100).',
    effect:'تقليله يزيد استهلاك بطارية الموبايلات والازدحام؛ زيادته تبطّئ العثور على الشبكة.',
    tip:'اتركه على القيمة القياسية 100.'
  },
  'DTIM': {
    lvl:'green', what:'مضاعف إرسال حزم البث الجماعي للأجهزة النائمة.',
    vals:'1 إلى 255 (الافتراضي 1؛ القيم 1 إلى 3 قياسية).',
    effect:'1 يعطي أسرع استجابة للإشعارات، و 3 يوفر بطارية أكثر قليلاً.',
    tip:'اتركه 1 أو 2.'
  },
  'Standard': {
    lvl:'yellow', what:'معيار أجيال الواي فاي المسموح بها على الراديو.',
    vals:'على فودافون: 13=b/g/n/ax (2.4G) و 14=a/n/ac/ax (5G). على WE: 7=b/g/n و 9=a/n/ac.',
    effect:'تغيير القيمة لرقم غير مدعوم قد يعطل الراديو أو يمنع الأجهزة الأقدم من الاتصال.',
    tip:'اتركه على القيمة الافتراضية لكل راوتر (13/14 لفودافون، 7/9 لـ WE).'
  },
  'EnableLEDCfg': {
    lvl:'yellow', what:'إعداد إضاءة لمبات راوتر فودافون (جدول LEDCfg — غير محفوظ في الفلاش isSave="0").',
    vals:'0 = اللمبات مطفية | 1 = اللمبات منوّرة.',
    effect:'إعداد مؤقت في الرام لا يُحفظ بعد انقطاع الكهرباء؛ لا يعيد البورتال تطبيقه تلقائياً (يُكتفى بالقراءة الحية فقط في قسم «اللمبات وكلمات المرور» لأن /dev/ledkey_m محمي بصلاحية root).',
    tip:'استخدم الزرار الفعلي على جسم الراوتر للتحكم الآمن في اللمبات.'
  },
  'Tr069Enable': {
    lvl:'red', what:'مفتاح بروتوكول الإدارة عن بُعد من شركة الإنترنت (CWMP / ACS).',
    vals:'0 = معطّل (آمن) | 1 = مفعّل (يسمح للشركة بتحديث الراوتر عن بُعد).',
    effect:'تفعيله على راوتر WE قد يعيد قفل الروت أو يغير إعدادات البريدج تلقائياً.',
    tip:'أبقه دائماً 0 للحفاظ على استقرار الروت وإعداداتك.'
  },
  'PeriodicInformEnable': {
    lvl:'red', what:'الإبلاغ الدوري التلقائي لسيرفر شركة الإنترنت (TR-069).',
    vals:'0 = معطّل (آمن) | 1 = مفعّل.',
    effect:'تفعيله يرسل تقارير دورية لـ ACS الشركة.',
    tip:'أبقه 0 مع Tr069Enable=0.'
  },
  'TS_Enable': {
    lvl:'red', what:'تفعيل خدمة Telnet على الراوتر.',
    vals:'1 = مفعّل | 0 = معطّل (ممنوع لحماية Anti-Lockout).',
    effect:'تعطيله يقطع قدرة watchdog والبورتال على الإقلاع التلقائي بعد انقطاع الكهرباء.',
    tip:'يجب أن يظل 1 دائماً مع Lan_Enable=1 و Wan_Enable=0.'
  },
  'Wan_Enable': {
    lvl:'red', what:'فتح Telnet من الإنترنت الخارجي (WAN).',
    vals:'0 = مغلق (آمن) | 1 = مفتوح للإنترنت (خطر أمني).',
    effect:'فتحه يعرّض الراوتر لمحاولات اختراق من الخارج.',
    tip:'أبقه 0 دائماً.'
  },
  'DualBandSync': {
    lvl:'yellow', what:'دمج تردد 2.4GHz و 5GHz في اسم وكلمة سر واحدة (WLAN Basic Sync).',
    vals:'0 = شبكتين منفصلتين | 1 = شبكة موحدة.',
    effect:'يتكامل مع EnBandSteer لدمج الشبكتين وتوجيه الأجهزة تلقائياً.',
    tip:'فصلهما (0) يمنحك تحكماً أدق لتوصيل الأجهزة السريعة على 5GHz يدوياً.'
  },
  'EnBandSteer': {
    lvl:'yellow', what:'التحكم الرسمي في ميزة Band Steering داخل خدمة multiapd وصفحة WLAN Band Steering على فودافون.',
    vals:'0 = موقوف (Off) | 1 = مفعّل (On).',
    effect:'يُحدَّث تلقائياً مع DualBandSync لتطابق 100% بين البورتال وصفحة الراوتر الرسمية.',
    tip:'اضبطه من قسم توحيد الترددات لضمان تزامن الجدولين معاً.'
  },
  'ESSIDHideEnable': {
    lvl:'yellow', what:'إخفاء اسم شبكة الواي فاي من قوائم البحث.',
    vals:'0 = ظاهرة | 1 = مخفية.',
    effect:'يتطلب إضافة الشبكة يدوياً على كل موبايل جديد.',
    tip:'اتركه 0 للراحة مع كلمة مرور WPA2 قوية.'
  },
  'VapIsolationEnable': {
    lvl:'yellow', what:'عزل الأجهزة المتصلة بنفس شبكة الواي فاي (Client Isolation).',
    vals:'0 = الأجهزة ترى بعضها | 1 = عزل تام بين الأجهزة.',
    effect:'تفعيله يمنع الطباعة المحلية والشير بين الموبايلات واللابتوب.',
    tip:'0 للشبكة المنزلية، و 1 لشبكة الضيوف فقط.'
  },
  'router_ip': { lvl:'red', what:'عنوان IP الرئيسي لراوتر فودافون (بوابة الشبكة والبورتال).', vals:'10.0.0.1', effect:'تغييره يوقف تحويل البورتال وكل إعدادات DHCP.', tip:'ثابت على 10.0.0.1.' },
  'listen_port': { lvl:'red', what:'بورت خادم الويب للبورتال ولوحة الأدمن.', vals:'8080', effect:'تغييره يتطلب تحديث watchdog.sh.', tip:'اتركه 8080.' },
  'vpn_proxy_port': { lvl:'red', what:'بورت بوابة فحص SNI لحسابات البلايستيشن (و +1 لمحدد السرعة).', vals:'8443 (والسرعة 8444)', effect:'تغييره يعيد بناء سلاسل NAT.', tip:'اتركه 8443.' },
  'vpn_allow_http_host': { lvl:'green', what:'السماح بكونفجات HTTP Payload غير المشفرة بجانب SSL/TLS SNI.', vals:'true = مسموح | false = SSL/TLS SNI فقط', effect:'تفعيله ضروري لو بعض كونفجات HTTP Injector تستخدم Host/X-Online-Host.', tip:'فعّله (true) إذا كنت تستخدم HTTP Payload وإلا أغلقه لأقصى أمان.' },
  'auto_sync_mikrotik': { lvl:'green', what:'المزامنة التلقائية لملفات docara_a.txt و docara_b.txt على الفلاشة.', vals:'true | false', effect:'يحفظ نسخة متوافقة مع الميكروتيك عند تغير الاستهلاك (Dirty-Flag).', tip:'يُنصح بـ true دائماً.' },
  'pin_interval_sec': { lvl:'green', what:'الفاصل بالثواني بين تحديثات الرسالة المثبتة على تليجرام.', vals:'15 إلى 3600 ثانية', effect:'تحديث دوري تلقائي للرسالة المثبتة لتقليل استهلاك API.', tip:'60 إلى 600 ثانية ممتازة.' },
  'keepalive_timeout_sec': { lvl:'yellow', what:'مهلة فصل الجلسة تلقائياً عند اختفاء الجهاز من الشبكة (ARP Probe).', vals:'0 (معطّل) أو 5 إلى 86400 ثانية', effect:'فصل سريع يوقف الأجهزة الغائبة من احتلال خانة جهاز نشط.', tip:'60 إلى 600 ثانية.' },
  'telegram_ping_enabled': { lvl:'green', what:'تشغيل أو إيقاف قياس وإظهار البينج في رسائل التليجرام.', vals:'true = مفعّل (وسيط 4 عينات دقيقة) | false = معطّل بالكامل', effect:'عند false يتوقف إرسال باكيتات البينج في الخلفية ويختفي سطر البينج من رسائل التليجرام.', tip:'فعّله true لو تتابع استقرار الخط من تليجرام، أو أغلقه لتوفير أي باكيتات خلفية.' }
};

var CRITICAL_TABLES = {'portbinding':1,'gponcfg':1,'vlan':1,'ethvlan':1,'mgtserver':1,'tr069info':1,'dhcp4sserver':1,'bridge':1};

function getDictEntry(tbl, key){
  if(CONFIG_DICT[key]) return CONFIG_DICT[key];
  var tl = (tbl || '').toLowerCase();
  if(CRITICAL_TABLES[tl]){
    return {
      lvl:'red',
      what:'إعداد حرج داخل جدول ' + tbl + ' (مرتبط بالبريدج أو الفايبر أو TR-069 أو DHCP).',
      vals:'قيم نظامية حساسة من المصنع.',
      effect:'أي تعديل خاطئ هنا قد يفصل الإنترنت أو يسبب Network Loop بين الراوترين.',
      tip:'للقراءة فقط — لا تعدّله إلا في وضع الخبير وعن معرفة تامة.'
    };
  }
  return {
    lvl:'yellow',
    what:'إعداد داخلي للمصنع (' + (tbl ? tbl + '.' : '') + key + ').',
    vals:'غير موثّق للعامة في واجهة ZTE.',
    effect:'قد يؤثر على سلوك داخلي للراوتر عند تغييره.',
    tip:'إعداد داخلي للمصنع — يُنصح بعدم تعديله بدون داعٍ.'
  };
}

function lvlBadgeHtml(lvl){
  if(lvl === 'green') return '<span class="pill-on">🟢 آمن</span>';
  if(lvl === 'red') return '<span class="pill-err">🔴 حرج/محمي</span>';
  return '<span class="pill-warn">🟡 يفصل لحظياً</span>';
}

// --- Dual-Router Control Center ---
function toggleAuthBox(){
  var el = document.getElementById('vf_auth_box');
  el.style.display = (el.style.display === 'none') ? 'block' : 'none';
}
async function loadRouterAuth(){
  try{
    var r = await fetch('/admin/api/router/auth', {cache:'no-store'});
    if(!r.ok) return;
    var d = await r.json();
    if(!d.ok) return;
    document.getElementById('ra_host').value = d.vf_host || '10.0.0.1';
    document.getElementById('ra_user').value = d.vf_user || 'admin';
    var b = document.getElementById('vf_auth_badge');
    b.textContent = d.vf_pass_set ? 'فودافون: محلي فوري + Watchdog متزامن ✓' : 'فودافون: تحكم محلي فوري ✓';
    b.className = 'pill-on';
  }catch(e){}
}
async function saveRouterAuth(){
  toast('جارٍ حفظ ومزامنة watchdog واختبار الاتصال بـ فودافون...', false);
  var ok = await apiPost('/admin/api/router/auth', {
    vf_host: document.getElementById('ra_host').value.trim(),
    vf_user: document.getElementById('ra_user').value.trim(),
    vf_pass: document.getElementById('ra_pass').value,
    test: true
  });
  if(ok){
    document.getElementById('ra_pass').value = '';
    document.getElementById('vf_auth_box').style.display = 'none';
    loadRouterAuth();
  }
}
function selectRouter(t){
  t = (t === 'we') ? 'we' : 'vf';
  curRouter = t;
  document.getElementById('rcard_vf').classList.toggle('sel', t === 'vf');
  document.getElementById('rcard_we').classList.toggle('sel', t === 'we');
  ++ponReqSeq;
  ++ledsCredsReqSeq;
  ++dbViewReqSeq;
  ++backupsReqSeq;
  clearRouterPanels();
  applyRouterIsolation(t);
  loadRouterStatus(t);
  if(curRSub === 'backup'){ loadBackupsList(); }
  if(curRSub === 'leds_creds'){ loadLEDsAndCreds(); }
  if(curRSub === 'pon' && getRouterCaps(t).hasPON){ loadPONVoIP(); }
}
function fmtBps(v){
  if(!v) return '0 bps';
  if(v >= 1000000) return (v/1000000).toFixed(2) + ' Mbps';
  if(v >= 1000) return (v/1000).toFixed(0) + ' Kbps';
  return v + ' bps';
}

async function loadRouterStatus(target, silent){
  if(silent && routerStatusInFlight) return;
  var seq = ++routerStatusReqSeq;
  routerStatusInFlight = true;
  var errBox = document.getElementById('router_err');
  errBox.style.display = 'none';
  if(!silent){
    document.getElementById('router_summary').innerHTML = '<div class="stat" style="grid-column:1/-1;color:#94a3b8">جارٍ سحب الحالة الحية من ' + (target === 'we' ? 'راوتر WE (F670L)' : 'راوتر فودافون (H1601P V9)') + '...</div>';
    document.getElementById('r_ports_grid').innerHTML = '<div style="color:#94a3b8;padding:12px">جارٍ سحب الحالة الحية من الراوتر...</div>';
  }
  try{
    var r = await fetch('/admin/api/router/status?target=' + encodeURIComponent(target), {cache:'no-store'});
    if(r.status === 401){ window.location.href='/admin/login'; return; }
    var d = await r.json();
    if(seq !== routerStatusReqSeq || target !== curRouter) return;
    if(!d.ok){
      errBox.textContent = d.error || 'تعذر قراءة بيانات الراوتر';
      errBox.style.display = 'block';
      document.getElementById('router_summary').innerHTML = '';
      document.getElementById('r_ports_grid').innerHTML = '';
      return;
    }

    var activeSSIDs = (d.ssids || []).filter(function(s){ return s.enable && s.essid; }).map(function(s){ return s.band + ': ' + s.essid; });
    if(activeSSIDs.length){
      renderCardSSIDs(target === 'vf' ? 'card_vf_ssids' : 'card_we_ssids', activeSSIDs, target === 'vf' ? 'pill-pri' : 'pill-pur');
    }

    var devBar = document.getElementById('r_devinfo_bar');
    if(d.dev_info){
      var di = d.dev_info;
      devBar.style.display = 'flex';
      devBar.innerHTML =
        '<span><b>الموديل:</b> <span class="bidi">' + escHtml(di.model || d.model) + '</span></span>' +
        '<span>• <b>السيريال:</b> <span class="bidi">' + escHtml(di.serial || '-') + '</span></span>' +
        '<span>• <b>HW:</b> <span class="bidi">' + escHtml(di.hw_ver || '-') + '</span></span>' +
        '<span>• <b>SW:</b> <span class="bidi">' + escHtml(di.sw_ver || '-') + '</span></span>' +
        '<span>• <b>اللمبات:</b> ' + (d.led_on === false ? '<span class="pill-off">مطفية (0/' + (d.led_total_count||11) + ')</span>' : '<span class="pill-on">منوّرة (' + (d.led_active_count||0) + '/' + (d.led_total_count||11) + ')</span>') + '</span>';
    } else {
      devBar.style.display = 'none';
    }

    var hw = d.hw || {};
    var ramSum = hw.ram_total_mb
      ? ('متاح <span class="bidi">' + hw.ram_avail_mb + '/' + hw.ram_total_mb + ' MB</span>')
      : ('متاح <span class="bidi">' + d.free_ram_mb + ' MB</span>');
    var tempSum = hw.temp_valid ? (' • 🌡️ <span class="bidi">' + hw.temp_c + '°C</span>') : '';
    document.getElementById('router_summary').innerHTML =
      '<div class="stat"><div class="k">الموديل</div><div class="v ltr">' + escHtml(d.model) + '</div></div>' +
      '<div class="stat"><div class="k">العنوان / MAC</div><div class="v ltr">' + escHtml(d.ip) + ' • ' + escHtml(d.mac||'-') + '</div></div>' +
      '<div class="stat"><div class="k">مدة التشغيل / الرام / الحرارة</div><div class="v"><span class="bidi">' + escHtml(d.uptime) + '</span> • ' + ramSum + tempSum + '</div></div>' +
      '<div class="stat"><div class="k">ساعة الراوتر / اللمبات</div><div class="v ltr">' + escHtml(d.system_time) + ' • ' + (target === 'we' ? 'HW Only' : (d.led_on === false ? 'LED OFF' : ('LED ON (' + (d.led_active_count||0) + ')'))) + '</div></div>';

    // Detailed Hardware Telemetry Panel (CPU, Cores, Frequency/BogoMIPS, RAM Breakdown, Real Thermal Sensor, Wattage Disclosure)
    var hwEl = document.getElementById('r_hw_panel');
    if(hwEl && (hw.soc || hw.ram_total_mb || hw.temp_valid)){
      var cpuPct = hw.cpu_percent || 0;
      var cpuBarCls = cpuPct >= 85 ? 'crit' : (cpuPct >= 60 ? 'warn' : '');
      var freqStr = hw.cpu_freq_mhz ? (hw.cpu_freq_mhz + ' MHz') : (hw.cpu_est_mhz ? ('~' + hw.cpu_est_mhz + ' MHz (تقديري من BogoMIPS)') : 'غير متاح');
      var ramPct = hw.ram_used_pct || 0;
      var ramBarCls = ramPct >= 85 ? 'crit' : (ramPct >= 70 ? 'warn' : '');
      var tempCls = !hw.temp_valid ? 'pill-off' : (hw.temp_c >= 85 ? 'pill-err' : (hw.temp_c >= 70 ? 'pill-warn' : 'pill-on'));
      var tempState = !hw.temp_valid ? 'غير متاح' : (hw.temp_c >= 85 ? 'مرتفعة — راقب التهوية' : (hw.temp_c >= 70 ? 'دافئة' : 'طبيعية وممتازة'));
      var tempLim = (hw.temp_warn_c && hw.temp_crit_c) ? ('حدود الحماية: تحذير ' + hw.temp_warn_c + '°C / حرج ' + hw.temp_crit_c + '°C') : 'حساس حراري داخلي مدمج في الشريحة';
      var coreHtml = (hw.cpu_per_core && hw.cpu_per_core.length)
        ? ('<br>توزيع الأنوية: <span class="bidi">' + hw.cpu_per_core.map(function(v, idx){ return 'CPU' + idx + ': ' + v + '%'; }).join(' • ') + '</span>')
        : '';
      var wfTempParts = [];
      if(hw.wifi_temp_2g) wfTempParts.push('2.4G: ' + hw.wifi_temp_2g + '°C');
      if(hw.wifi_temp_5g) wfTempParts.push('5G: ' + hw.wifi_temp_5g + '°C');
      var wfTempHtml = wfTempParts.length ? ('<br>شرائح الواي فاي: <span class="bidi">' + wfTempParts.join(' • ') + '</span>') : '';
      var bootLabel = hw.boot_reason === 'power_down' ? 'انقطاع كهرباء (Power Down)' : (hw.boot_reason === 'reset' ? 'إعادة تشغيل (Reset)' : (hw.boot_reason || 'غير متاح'));
      var bootPillCls = hw.boot_reason === 'power_down' ? 'pill-warn' : (hw.boot_reason === 'reset' ? 'pill-on' : 'pill-off');
      var pwrNote = target === 'we'
        ? 'لا يوجد حساس وات (PMIC) على ZX279128S — يمكنك متابعة جهد وحرارة وحدة الفايبر من تبويب PON.'
        : 'لا يوجد حساس وات (PMIC) على ZX279128S — يتم عرض القراءات الحقيقية الموثّقة فقط.';
      hwEl.style.display = 'grid';
      hwEl.innerHTML =
        '<div class="hw-card">' +
          '<div class="hk">🧠 المعالج والأنوية والتردد (CPU)</div>' +
          '<div class="hv ltr">' + escHtml(hw.soc || 'ZTE SoC') + ' • ' + cpuPct + '%</div>' +
          '<div class="hw-bar"><i class="' + cpuBarCls + '" style="width:' + Math.min(100, Math.max(3, cpuPct)) + '%"></i></div>' +
          '<div class="hs">المعمارية: <span class="bidi">' + escHtml(hw.cpu_arch || hw.cpu_model || '-') + '</span><br>الأنوية: <b>' + (hw.cpu_cores || 1) + ' نواة</b> • التردد: <span class="bidi">' + escHtml(freqStr) + '</span>' + coreHtml + (hw.cpu_bogomips ? ('<br>قوة الحساب: <span class="bidi">' + hw.cpu_bogomips + ' BogoMIPS</span> لكل نواة') : '') + '</div>' +
        '</div>' +
        '<div class="hw-card">' +
          '<div class="hk">💾 تفصيل الذاكرة العشوائية (RAM)</div>' +
          '<div class="hv ltr">متاح ' + (hw.ram_avail_mb || d.free_ram_mb || 0) + ' MB <small style="color:#94a3b8;font-weight:600">/ ' + (hw.ram_total_mb || '-') + ' MB</small></div>' +
          '<div class="hw-bar"><i class="' + ramBarCls + '" style="width:' + Math.min(100, Math.max(3, ramPct)) + '%"></i></div>' +
          '<div class="hs">المستخدم فعلياً: <b>' + (hw.ram_used_mb || 0) + ' MB (' + ramPct + '%)</b><br>المتاح الحر (<span class="bidi">MemAvailable</span>): <b style="color:#4ade80">' + (hw.ram_avail_mb || d.free_ram_mb || 0) + ' MB</b> من إجمالي <b>' + (hw.ram_total_mb || 0) + ' MB</b>.</div>' +
        '</div>' +
        '<div class="hw-card">' +
          '<div class="hk">🌡️ درجة حرارة الشريحة والواي فاي</div>' +
          '<div class="hv ltr">' + (hw.temp_valid ? (hw.temp_c + '°C ') : '- ') + '<span class="' + tempCls + '">' + tempState + '</span></div>' +
          '<div class="hs">المصدر: <span class="bidi">' + escHtml(hw.temp_source || '/proc/tempsensor') + '</span>' + wfTempHtml + '<br>' + escHtml(tempLim) + '</div>' +
        '</div>' +
        '<div class="hw-card">' +
          '<div class="hk">🔌 سبب آخر إقلاع (BootRecord)</div>' +
          '<div class="hv"><span class="' + bootPillCls + '">' + escHtml(bootLabel) + '</span></div>' +
          '<div class="hs">' + escHtml(pwrNote) + '</div>' +
        '</div>';
} else if(hwEl) {
hwEl.style.display = 'none';
}
renderRouterServicesPanel(d.services || null);

    // 1) LAN Ports with 3-State Hardware Colors (Green=Connected, Red=Unplugged, Black=PHY Disabled) + Rear Strip
    var ports = d.ports || [];
    window.lastRouterPorts = ports;
    window.lastRouterIfaces = d.interfaces || [];
    var rearEl = document.getElementById('r_ports_rear');
    if(rearEl){
      if(ports.length){
        rearEl.style.display = 'flex';
        rearEl.innerHTML =
          '<div style="font-size:12px;color:#cbd5e1;font-weight:700">🔌 لوحة البورتات الخلفية الحية (' + (target === 'we' ? 'WE F670L — 10.0.0.2' : 'Vodafone H1601P — 10.0.0.1') + '):</div>' +
          '<div class="port-rear-slots">' + ports.map(function(pt){
            var cls = !pt.admin_enabled ? 'disabled' : (pt.link_up ? 'up' : 'down');
            var sub = !pt.admin_enabled ? 'معطّل' : (pt.link_up ? ((pt.speed_label && pt.speed_label !== '-') ? pt.speed_label.replace(' Mbps','M') : 'متصل') : 'مفصول');
            return '<div class="rear-rj ' + cls + '" onclick="openIfaceModal(\'' + escJs(pt.ifname) + '\')" title="اضغط لفتح إعدادات ' + escHtml(pt.alias) + '">' +
              '<div>' + escHtml(pt.alias) + '</div><div class="ltr" style="font-size:9.5px;opacity:.9">' + escHtml(sub) + '</div></div>';
          }).join('') + '</div>' +
          '<button type="button" class="b-purple" onclick="applySeqMACs()" title="تثبيت الماك الأصلي على أول بورت وتوزيع ماكات متسلسلة على باقي البورتات لمنع MAC Flapping">✨ توزيع ماكات متسلسلة</button>';
      } else {
        rearEl.style.display = 'none';
      }
    }

    document.getElementById('r_ports_grid').innerHTML = ports.map(function(pt){
      var cls = !pt.admin_enabled ? 'disabled' : (pt.link_up ? 'up' : 'down');
      var stTxt = !pt.admin_enabled ? 'معطّل هاردويرياً (PHY Off)' : (pt.link_up ? 'متصل وشغّال ✓' : 'مفعّل — غير متصل (لا يوجد كابل)');
      var linkLine = (pt.admin_enabled && pt.link_up && pt.speed_label && pt.speed_label !== '-')
        ? (pt.speed_label + (pt.duplex_label && pt.duplex_label !== '-' ? (' ' + pt.duplex_label) : ''))
        : (!pt.admin_enabled ? 'مغلق من السويتش' : 'بانتظار الكابل');
      var spdTxt = (pt.rx_bps || pt.tx_bps) ? ('↓ ' + fmtBps(pt.rx_bps) + ' | ↑ ' + fmtBps(pt.tx_bps)) : '↓ 0 bps | ↑ 0 bps';
      var shield = '';
      var roleDesc = 'بورت LAN لتوصيل أجهزة الكمبيوتر أو السويتش أو الأكسس بوينت بالكابل.';
      var isCritPort = !!(pt.is_bridge_link || pt.is_peer_link);
      if(pt.is_bridge_link){
        shield = '<div style="margin-bottom:6px"><span class="pill-err">🔗 بورت البريدج / WAN</span></div>';
        roleDesc = 'خط البريدج المعزول للإنترنت (WE LAN1 ➔ VF WAN) — التحكم مفتوح بالكامل مع تأكيد مزدوج قبل الإيقاف.';
      } else if(pt.is_peer_link){
        shield = '<div style="margin-bottom:6px"><span class="pill-warn">🔗 كابل الربط بين الراوترين</span></div>';
        roleDesc = 'كابل الربط الداخلي بين فودافون وWE — التحكم مفتوح بالكامل مع تأكيد مزدوج قبل الإيقاف.';
      }
      var customTag = pt.custom_saved ? ' <span class="pill-pri" style="font-size:9.5px;padding:1px 6px">⭐ تلقائي</span>' : '';
      var toggleBtn = pt.admin_enabled
        ? '<button class="b-red" onclick="togglePort(' + pt.row + ',\'' + escJs(pt.ifname) + '\',false,' + (isCritPort ? 'true' : 'false') + ')">إيقاف البورت</button>'
        : '<button class="b-green" onclick="togglePort(' + pt.row + ',\'' + escJs(pt.ifname) + '\',true,' + (isCritPort ? 'true' : 'false') + ')">تشغيل البورت</button>';
      var cfgBtn = '<button class="b-blue" onclick="openIfaceModal(\'' + escJs(pt.ifname) + '\')">⚙️ إعدادات</button>';
      return '<div class="port-box ' + cls + '">' +
        '<div class="rj">RJ45</div>' +
        '<div class="pname">' + escHtml(pt.alias) + ' <small style="color:#94a3b8">(' + escHtml(pt.ifname) + ')</small>' + customTag + '</div>' +
        '<div class="pmeta">' +
          '<div>' + stTxt + '</div>' +
          '<div class="ltr" style="color:#7dd3fc;font-weight:700;margin-top:2px">' + escHtml(linkLine) + '</div>' +
          '<div class="ltr" style="margin-top:2px">' + escHtml(spdTxt) + '</div>' +
          (pt.mac ? ('<div class="ltr" style="font-size:10px;color:#64748b;margin-top:2px">MAC: ' + escHtml(pt.mac) + '</div>') : '') +
        '</div>' +
        shield +
        '<div class="row-btns">' + toggleBtn + cfgBtn + '</div>' +
        '<span class="set-desc" style="margin-top:8px">' + roleDesc + '</span>' +
      '</div>';
    }).join('') || '<div style="color:#94a3b8">لم يتم رصد بورتات</div>';

    // 1.5) MikroTik-Style Interfaces Table
    renderInterfacesTable();

    // 2) Wi-Fi Clients (Accurate RSSI+SNR badge + readable Arabic connection duration)
    var cl = d.clients || [];
    document.getElementById('r_clients_tb').innerHTML = cl.map(function(c){
      return '<tr><td style="font-weight:700;color:#38bdf8">' + escHtml(c.device_name || '-') + '</td>' +
        '<td class="ltr">' + escHtml(c.ip||'-') + '<div style="font-size:10px;color:#94a3b8">' + escHtml(c.mac) + '</div></td>' +
        '<td class="ltr">' + escHtml(c.band) + '</td>' +
        '<td>' + sigBadge(c.rssi,'','',c.snr) + ' <small class="ltr" style="color:#94a3b8">SNR ' + c.snr + 'dB</small></td>' +
        '<td class="ltr">' + Math.round((c.tx_rate_kbps||0)/1000) + ' Mbps (' + escHtml(c.mode||'-') + ')</td>' +
        '<td class="ltr" title="' + (c.link_time_sec||0) + ' ثانية">' + fmtDurationAr(c.link_time_sec||0) + '</td></tr>';
    }).join('') || '<tr><td colspan="6" style="color:#64748b;padding:14px">لا توجد أجهزة متصلة بالواي فاي حالياً على هذا الراوتر</td></tr>';

    var caps = getRouterCaps(target);
    // 2.5) MT7916 Live Driver Banner (VF only)
    var mtBox = document.getElementById('r_mt7916_live');
    if(caps.hasMT7916 && d.mt7916_live){
      var b0 = d.mt7916_live['2.4GHz'] || {};
      var b1 = d.mt7916_live['5GHz'] || {};
      mtBox.innerHTML = '<div class="ok-box"><strong>القراءة الفعلية الحية من درايفر شريحة <span class="bidi">MT7916</span>:</strong> ' +
        'تردد <span class="bidi">2.4GHz</span>: قناة <b class="bidi">' + escHtml(b0.Channel||'-') + '</b> • عرض موجة فعلي <b class="bidi">' + escHtml(b0.ActiveBWLabel||'-') + '</b> | ' +
        'تردد <span class="bidi">5GHz</span>: قناة <b class="bidi">' + escHtml(b1.Channel||'-') + '</b> • عرض موجة فعلي <b class="bidi">' + escHtml(b1.ActiveBWLabel||'-') + '</b> • طاقة <b class="bidi">' + escHtml(b1.TxPower||'-') + '%</b></div>';
    } else {
      mtBox.innerHTML = '';
    }

    // 3) DualBandSync + Band Steering (VF only — full 2-way sync with WLANSetting + MultiAPMaster)
    var dbWrap = document.getElementById('r_dualband_wrap');
    window._vfDualBandSync = (curRouter === 'vf' && !!d.dual_band_sync);
    window._vfPskRowByRow = {};
    (d.ssids || []).forEach(function(s){ window._vfPskRowByRow[s.row] = s.psk_row; });
    if(caps.hasDualBandSync && d.dual_band_sync !== undefined && d.dual_band_sync !== null){
      var bsBadge = d.band_steer_mismatch
        ? ' <span class="pill-warn">⚠️ عدم تطابق بين DualBandSync و Band Steering — اضغط «تطبيق وتأكيد» للمزامنة</span>'
        : (d.dual_band_sync ? ' <span class="pill-on">مفعّل وموحّد</span>' : ' <span class="pill-off">موقوف — شبكتان منفصلتان</span>');
      dbWrap.innerHTML = '<div class="opt-card">' +
        '<div class="opt-hdr"><h4>توحيد الترددات (DualBandSync / Band Steering)' + bsBadge + '</h4>' +
        '<button class="b-green" onclick="applyDualBandSync()">تطبيق وتأكيد</button></div>' +
        '<div class="tog-item"><label><input type="checkbox" id="wf_dbsync" ' + (d.dual_band_sync ? 'checked' : '') + '> تفعيل دمج تردد 2.4GHz و 5GHz في اسم وكلمة مرور واحدة</label>' +
        '<span class="set-desc">عند التفعيل يوحّد البورتال <span class="bidi">DualBandSync</span> و <span class="bidi">Band Steering</span> معاً في صفحة الراوتر الرسمية، ويوجّه الأجهزة القريبة تلقائياً لتردد <span class="bidi">5GHz</span> والبعيدة لـ <span class="bidi">2.4GHz</span>.</span></div>' +
      '</div>';
    } else {
      dbWrap.innerHTML = '';
    }

    // 4) SSIDs
    var ssids = d.ssids || [];
    document.getElementById('r_ssids_wrap').innerHTML = ssids.map(function(ss){
      var pwPlaceholder = ss.pass_masked ? 'مخفية من الراوتر — اكتبها هنا للحفظ أو التغيير' : 'أدخل كلمة مرور الواي فاي';
      var cacheBtn = ss.pass_masked
        ? '<button type="button" class="b-gray" onclick="cacheSSIDPass(' + ss.row + ',' + ss.psk_row + ')" title="يحفظ كلمة المرور الحالية للعرض بـ 👁️ والتطبيق الفوري لتغيير اسم شبكة WE 2.4GHz دون تعديل الراوتر">حفظ للعرض فقط</button>'
        : '';
      var pwHint = ss.pass_masked
        ? 'سياسة أمان ZTE تخفي كلمة المرور القديمة بـ *** عند القراءة الأولية؛ بمجرد حفظها أو تعديلها من هنا ستظهر دائماً بضغطة زر 👁️ إظهار.'
        : 'كلمة مرور الاتصال بهذه الشبكة اللاسلكية (لا تقل عن 8 أحرف). اضغط 👁️ لإظهارها أو 📋 لنسخها.';
      var titleSSID = ss.essid ? ('📶 ' + escHtml(ss.essid)) : escHtml(ss.alias);
      var rebootBadge = ss.pending_reboot
        ? ' <span class="pill-warn">⏳ يُطبَّق بعد إعادة التشغيل (البث الحالي: <span class="ltr">' + escHtml(ss.live_essid || '-') + '</span>)</span>'
        : '';
      var bsLinkBadge = (curRouter === 'vf' && window._vfDualBandSync && ss.row === 4)
        ? ' <span class="pill-pri">🔗 موحّدة مع 2.4GHz (Band Steering)</span>'
        : '';
      return '<div class="opt-card">' +
        '<div class="opt-hdr">' +
          '<h4>' + titleSSID + ' <span class="pill-pri ltr">' + escHtml(ss.band) + ' • ' + escHtml(ss.ifname) + '</span> ' + (ss.enable ? '<span class="pill-on">مفعّلة</span>' : '<span class="pill-off">موقوفة</span>') + bsLinkBadge + rebootBadge + '</h4>' +
          '<div class="row-btns">' + cacheBtn + '<button class="b-green" onclick="applySSID(' + ss.row + ',' + ss.psk_row + ')">تطبيق وتأكيد الشبكة</button></div>' +
        '</div>' +
        '<div class="form-grid">' +
          '<div><label>اسم شبكة الواي فاي (SSID)</label><input id="ss_name_' + ss.row + '" value="' + escHtml(ss.essid) + '" style="direction:ltr">' +
          '<span class="set-desc">الاسم الظاهر للمستخدمين عند البحث عن شبكات الواي فاي.</span></div>' +
          '<div><label>كلمة مرور الواي فاي (Wi-Fi Password)</label>' +
            '<div class="pw-row">' +
              '<input id="ss_pass_' + ss.row + '" type="password" value="' + escHtml(ss.password) + '" placeholder="' + pwPlaceholder + '" style="direction:ltr">' +
              '<button type="button" class="pw-btn" onclick="togglePw(\'ss_pass_' + ss.row + '\',this)">👁️ إظهار</button>' +
              '<button type="button" class="pw-btn" onclick="copyField(\'ss_pass_' + ss.row + '\')" title="نسخ">📋</button>' +
            '</div>' +
            '<span class="set-desc">' + pwHint + '</span></div>' +
          '<div><label>أقصى عدد أجهزة متصلة (Max Users)</label><input id="ss_max_' + ss.row + '" type="number" value="' + escHtml(ss.max_users) + '" style="direction:ltr">' +
          '<span class="set-desc">الحد الأقصى للأجهزة المتصلة بهذه الشبكة في وقت واحد.</span></div>' +
        '</div>' +
        '<div class="toggles-grid">' +
          '<div class="tog-item"><label><input type="checkbox" id="ss_en_' + ss.row + '" ' + (ss.enable?'checked':'') + '> تشغيل بث الشبكة (Enable SSID)</label>' +
          '<span class="set-desc">تفعيل أو إيقاف بث هذه الشبكة اللاسلكية مؤقتاً دون مسح إعداداتها.</span></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="ss_hid_' + ss.row + '" ' + (ss.hidden?'checked':'') + '> إخفاء اسم الشبكة (Hidden SSID)</label>' +
          '<span class="set-desc">يمنع ظهور اسم الشبكة في قوائم البحث.</span></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="ss_iso_' + ss.row + '" ' + (ss.vap_isolation?'checked':'') + '> عزل الأجهزة (AP / Client Isolation)</label>' +
          '<span class="set-desc">يمنع الأجهزة المتصلة بنفس الشبكة من رؤية بعضها محلياً.</span></div>' +
        '</div>' +
      '</div>';
    }).join('') || '<div class="hint">لم يتم رصد شبكات واي فاي</div>';

    // 5) Radios with VERIFIED Dropdowns & Clean BiDi Explanations
    var radios = d.radios || [];
    document.getElementById('r_radios_wrap').innerHTML = radios.map(function(rd){
      var w6Html = '';
      if(rd.wifi6_fields){
        Object.keys(rd.wifi6_fields).forEach(function(fk){
          var fv = rd.wifi6_fields[fk] === '1';
          var meta = WIFI6_META[fk] || {t: fk, d: 'خيار متقدم لتحسين أداء وإشارة شريحة الواي فاي.'};
          w6Html += '<div class="tog-item"><label><input type="checkbox" data-w6row="' + rd.row + '" data-w6key="' + escHtml(fk) + '" ' + (fv?'checked':'') + '> ' + escHtml(meta.t) + '</label>' +
            '<span class="set-desc">' + escHtml(meta.d) + '</span></div>';
        });
      }
      var chHint = rd.band === '5GHz'
        ? 'القنوات <span class="bidi">36 / 40 / 44 / 48</span> هي الأعلى توافقاً مع كل الموبايلات بدون تأخير <span class="bidi">DFS</span>.'
        : 'القنوات <span class="bidi">1</span> أو <span class="bidi">6</span> أو <span class="bidi">11</span> هي الوحيدة غير المتداخلة على <span class="bidi">2.4GHz</span>.';
      var bwHint = rd.band === '5GHz'
        ? (target === 'vf'
            ? 'قائمة موثّقة لراوتر فودافون (<span class="bidi">MT7916 Wi-Fi 6</span>): <span class="bidi">0=20MHz</span> • <span class="bidi">1=40MHz</span> • <span class="bidi">2=Auto</span> • <span class="bidi">3=80MHz</span> • <span class="bidi">4=160MHz</span>.'
            : 'قائمة موثّقة لراوتر WE (<span class="bidi">F670L Wi-Fi 5</span>): <span class="bidi">0=20MHz</span> • <span class="bidi">1=40MHz</span> • <span class="bidi">2=Auto</span> • <span class="bidi">3=80MHz</span> (لا يدعم <span class="bidi">160MHz</span>).')
        : 'قائمة موثّقة لتردد <span class="bidi">2.4GHz</span>: <span class="bidi">0=20MHz</span> (أعلى ثبات) • <span class="bidi">1=40MHz</span> • <span class="bidi">2=Auto</span>.';
      return '<div class="opt-card">' +
        '<div class="opt-hdr"><h4>راديو <span class="bidi">' + escHtml(rd.band) + '</span>' + (rd.model ? (' • <span class="bidi">' + escHtml(rd.model) + '</span>') : '') + (rd.supports_wifi6 ? ' <span class="pill-pri">Wi-Fi 6</span>' : ' <span class="pill-pur">Wi-Fi 5</span>') + '</h4>' +
        '<button class="b-green" onclick="applyRadio(' + rd.row + ')">تطبيق وتأكيد إعدادات الراديو</button></div>' +
        '<div class="form-grid">' +
          '<div><label>القناة اللاسلكية (Channel)</label><select id="rd_ch_' + rd.row + '" style="direction:ltr">' + buildSelectOptions(getChannelOptions(rd.band), rd.channel) + '</select><span class="set-desc">' + chHint + '</span></div>' +
          '<div><label>عرض القناة (BandWidth)</label><select id="rd_bw_' + rd.row + '" style="direction:ltr">' + buildSelectOptions(getBandwidthOptions(target, rd.band), rd.bandwidth) + '</select><span class="set-desc">' + bwHint + '</span></div>' +
          '<div><label>قوة الإرسال (TxPower)</label><select id="rd_tx_' + rd.row + '" style="direction:ltr">' + buildSelectOptions(TXPOWER_OPTIONS, rd.tx_power) + '</select><span class="set-desc">قوة البث الموثّقة: <span class="bidi">1=100%</span> • <span class="bidi">2=80%</span> • <span class="bidi">3=60%</span> • <span class="bidi">4=40%</span> • <span class="bidi">5=20%</span>.</span></div>' +
        '</div>' +
        '<div class="toggles-grid">' +
          '<div class="tog-item"><label><input type="checkbox" id="rd_on_' + rd.row + '" ' + (rd.radio_status?'checked':'') + '> تشغيل راديو ' + escHtml(rd.band) + ' (RadioStatus)</label>' +
          '<span class="set-desc">المفتاح الرئيسي لتشغيل أو إطفاء هوائيات تردد <span class="bidi">' + escHtml(rd.band) + '</span> بالكامل.</span></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="rd_auto_' + rd.row + '" ' + (rd.auto_channel?'checked':'') + '> اختيار القناة تلقائياً (Auto Channel)</label>' +
          '<span class="set-desc">يفحص الجو المحيط ويختار قناة تلقائياً؛ إغلاقه يمنع التبديل المفاجئ أثناء اللعب.</span></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="rd_pe_' + rd.row + '" ' + (rd.power_enhance?'checked':'') + '> تعزيز قوة الإشارة (PowerEnhance)</label>' +
          '<span class="set-desc">يرفع قدرة مضخم الإشارة لتحسين اختراق الجدران.</span></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="rd_sgi_' + rd.row + '" ' + (rd.sgi_enabled?'checked':'') + '> Short Guard Interval (SGI)</label>' +
          '<span class="set-desc">يقلل الفاصل الزمني بين الحزم لزيادة سرعة النقل الفعلية بنحو <span class="bidi">10%</span>.</span></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="rd_iso_' + rd.row + '" ' + (rd.ssid_isolation?'checked':'') + '> عزل الشبكات المتعددة (SSID Isolation)</label>' +
          '<span class="set-desc">يمنع تواصل الأجهزة بين شبكات الـ SSID المختلفة على نفس الراديو.</span></div>' +
          w6Html +
        '</div>' +
      '</div>';
    }).join('');

    // 6) PPPoE & DSL (strictly isolated by router capability)
    var wh = '';
    if(caps.hasWAN){
      if(d.wan_full){
        wh += renderVFWANFull(d.wan_full);
      } else if(d.pppoe){
        var pp = d.pppoe;
        wh += '<div class="opt-card">' +
          '<div class="opt-hdr"><h4>إعدادات اتصال الإنترنت (PPPoE • ' + escHtml(pp.name || pp.view_name) + ')</h4>' +
'<div style="display:flex;gap:8px;flex-wrap:wrap">' +
'<button class="b-blue" onclick="livePPPReconnect(\'DEV.PPP.IF1\')">🔄 إعادة ربط PPPoE حي</button>' +
'<button class="b-green" onclick="applyPPPoE(' + pp.row + ')">تطبيق وتأكيد PPPoE</button></div></div>' +
          '<div class="form-grid">' +
            '<div><label>اسم مستخدم الخط (PPPoE Username)</label><input id="pp_u" value="' + escHtml(pp.username) + '" style="direction:ltr">' +
            '<span class="set-desc">اسم مستخدم خط الإنترنت المقدم من الشركة.</span></div>' +
            '<div><label>كلمة مرور الخط (PPPoE Password)</label>' +
              '<div class="pw-row">' +
                '<input id="pp_p" type="password" value="' + escHtml(pp.password) + '" style="direction:ltr">' +
                '<button type="button" class="pw-btn" onclick="togglePw(\'pp_p\',this)">👁️ إظهار</button>' +
              '</div>' +
              '<span class="set-desc">اتركها بدون تعديل لو ظاهرة كنجوم حتى لا يتغير الاشتراك.</span></div>' +
            '<div><label>حجم الحزمة (MTU / MaxMRUSize)</label><input id="pp_mru" type="number" value="' + escHtml(pp.max_mru) + '" style="direction:ltr">' +
            '<span class="set-desc">القيمة القياسية هي <span class="bidi">1492</span>.</span></div>' +
          '</div>' +
          '<div class="tog-item"><label><input type="checkbox" id="pp_en" ' + (pp.enable?'checked':'') + '> تفعيل اتصال PPPoE الرئيسي</label>' +
          '<span class="set-desc">المسؤول عن سحب الـ IP الخارجي وتوصيل الإنترنت للراوتر بالكامل.</span></div>' +
        '</div>';
      }
      if(d.dsl){
        var ds = d.dsl;
        wh += '<div class="opt-card">' +
          '<div class="opt-hdr"><h4>إعدادات خط التليفون الأرضي (VDSL2 / ADSL Line)</h4>' +
          '<button class="b-green" onclick="applyDSL(' + ds.row + ')">تطبيق وتأكيد DSL</button></div>' +
          '<div class="toggles-grid">' +
            '<div class="tog-item"><label><input type="checkbox" id="ds_en" ' + (ds.enable?'checked':'') + '> تفعيل خط الـ DSL</label></div>' +
            '<div class="tog-item"><label><input type="checkbox" id="ds_bs" ' + (ds.bitswap?'checked':'') + '> BitSwap</label></div>' +
            '<div class="tog-item"><label><input type="checkbox" id="ds_sra" ' + (ds.sra?'checked':'') + '> SRA</label></div>' +
            '<div class="tog-item"><label><input type="checkbox" id="ds_gds" ' + (ds.ginp_ds?'checked':'') + '> G.INP Downstream</label></div>' +
            '<div class="tog-item"><label><input type="checkbox" id="ds_gus" ' + (ds.ginp_us?'checked':'') + '> G.INP Upstream</label></div>' +
            '<div class="tog-item"><label><input type="checkbox" id="ds_vec" ' + (ds.vectoring?'checked':'') + '> Vectoring</label></div>' +
          '</div>' +
        '</div>';
      }
      document.getElementById('r_wan_wrap').innerHTML = wh || '<div class="hint">لم يتم رصد بيانات PPPoE أو DSL حالياً على راوتر فودافون.</div>';
    } else {
      document.getElementById('r_wan_wrap').innerHTML = '';
    }

    allDBTables = d.tables || [];
    filterDBTables();
    if(curRSub === 'db'){
      var dbSrcEl = document.getElementById('db_source');
      var dbSelEl = document.getElementById('db_select');
      if((!dbSrcEl || dbSrcEl.value === 'router') && dbSelEl && dbSelEl.value){
        loadSmartConfigView();
      }
    }
  }catch(e){
    if(seq !== routerStatusReqSeq || target !== curRouter) return;
    errBox.textContent = 'خطأ في الاتصال بوحدة التحكم: ' + e;
    errBox.style.display = 'block';
    document.getElementById('router_summary').innerHTML = '';
  }finally{
    if(seq === routerStatusReqSeq) routerStatusInFlight = false;
  }
}

// --- WE PON / Optical / VoIP / VLAN / TR-069 Center ---
async function loadPONVoIP(){
  var target = curRouter;
  if(!getRouterCaps(target).hasPON) return;
  var seq = ++ponReqSeq;
  var wrap = document.getElementById('pon_content_wrap');
  var vHost = getVaultIP() || 'Vault';
  wrap.innerHTML = '<div style="color:#94a3b8;padding:12px">جارٍ قراءة شريحة الليزر وبيانات setmac والـ VoIP من راوتر WE (' + escHtml(vHost) + ')...</div>';
  try{
    var r = await fetch('/admin/api/router/pon_voip', {cache:'no-store'});
    if(r.status === 401){ window.location.href='/admin/login'; return; }
    var d = await r.json();
    if(seq !== ponReqSeq || target !== curRouter || !getRouterCaps(curRouter).hasPON) return;
    if(!d.ok){
      wrap.innerHTML = '<div class="err-box">' + escHtml(d.error || 'تعذر قراءة بيانات الفايبر من WE') + '</div>';
      return;
    }
    lastPONData = d;
    renderPONVoIP();
  }catch(e){
    if(seq !== ponReqSeq || target !== curRouter || !getRouterCaps(curRouter).hasPON) return;
    wrap.innerHTML = '<div class="err-box">خطأ اتصال بـ WE Vault: ' + escHtml(e) + '</div>';
  }
}

function togglePONSecrets(btn){
  ponShowSecrets = !ponShowSecrets;
  if(btn) btn.textContent = ponShowSecrets ? '🙈 إخفاء القيم السرية' : '👁️ إظهار القيم السرية';
  if(lastPONData) renderPONVoIP();
}

function maskSecretVal(val){
  if(!val) return '-';
  if(ponShowSecrets) return val;
  return '••••••••••••';
}

function kvCard(label, val, secret, sub){
  var disp = secret ? maskSecretVal(val) : (val || '-');
  var cpBtn = val ? '<button type="button" class="pw-btn" style="padding:2px 6px;font-size:11px" onclick="copyText(\'' + escJs(val) + '\',\'' + escJs(label) + '\')">📋</button>' : '';
  return '<div class="kv-item"><div class="kv-k"><span>' + escHtml(label) + '</span>' + cpBtn + '</div>' +
    '<div class="kv-v bidi">' + escHtml(disp) + '</div>' +
    (sub ? '<div class="set-desc" style="margin-top:3px">' + sub + '</div>' : '') + '</div>';
}

function renderPONVoIP(){
  var d = lastPONData;
  if(!d) return;
  var op = d.optical || {};
  var pon = d.pon || {};
  var vp = d.voip || {};
  var tr = d.tr069 || {};

  var rxCls = op.rx_status === 'good' ? 'good' : (op.rx_status === 'warn' || op.rx_status === 'high' ? 'warn' : 'crit');
  var txCls = (op.tx_valid && op.tx_power_dbm >= 0.5 && op.tx_power_dbm <= 5.5) ? 'good' : 'warn';
  var tmpCls = (op.temp_c > 0 && op.temp_c <= 65) ? 'good' : 'warn';

  document.getElementById('pon_status_bar').innerHTML =
    '<div class="' + (tr.disabled_safe ? 'ok-box' : 'err-box') + '" style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px">' +
      '<span><b>حالة TR-069 على WE:</b> ' + (tr.disabled_safe ? '🛡️ مغلق وآمن بالكامل (<span class="bidi">Tr069Enable=0 • Periodic=0</span>)' : '⚠️ مفعّل! راجع جدول MgtServer') + '</span>' +
      '<span><b>إشارة الفايبر:</b> ' + escHtml(op.rx_status_label || '-') + '</span>' +
      '<span><b>التليفون الأرضي (VoIP):</b> ' + (vp.registered ? '<span class="pill-on">مسجّل ✓ (200 OK)</span>' : '<span class="pill-err">غير مسجّل</span>') + '</span>' +
    '</div>';

  var h = '';
  // 1) Optical Live Diagnostics (SFF-8472)
  h += '<div class="opt-card"><div class="opt-hdr"><h4>📡 تشخيص الليزر والـ Optical الحي (معادلات SFF-8472 الدقيقة)</h4><span class="pill-pri ltr">' + escHtml(op.vendor_name || 'GPON') + ' • ' + escHtml(op.vendor_pn || '') + '</span></div>';
  h += '<div class="optic-grid">' +
    '<div class="optic-card ' + rxCls + '"><div class="ok-lbl">قوة الاستقبال (RX Power)</div><div class="ok-val ltr">' + (op.rx_valid ? (op.rx_power_dbm.toFixed(2) + ' dBm') : 'LOS') + '</div><div class="ok-sub ltr">Raw: ' + (op.raw_rx_power||0) + '</div></div>' +
    '<div class="optic-card ' + txCls + '"><div class="ok-lbl">قوة الإرسال (TX Power)</div><div class="ok-val ltr">' + (op.tx_valid ? ((op.tx_power_dbm >= 0 ? '+' : '') + op.tx_power_dbm.toFixed(2) + ' dBm') : '-') + '</div><div class="ok-sub ltr">Raw: ' + (op.raw_tx_power||0) + '</div></div>' +
    '<div class="optic-card ' + tmpCls + '"><div class="ok-lbl">حرارة الليزر (Temp)</div><div class="ok-val ltr">' + (op.temp_c ? op.temp_c.toFixed(2) + ' °C' : '-') + '</div><div class="ok-sub ltr">Raw: ' + (op.raw_temp||0) + '</div></div>' +
    '<div class="optic-card good"><div class="ok-lbl">جهد التغذية (Voltage)</div><div class="ok-val ltr">' + (op.voltage_v ? op.voltage_v.toFixed(2) + ' V' : '-') + '</div><div class="ok-sub ltr">3.3V ± 5%</div></div>' +
    '<div class="optic-card good"><div class="ok-lbl">تيار الانحياز (TX Bias)</div><div class="ok-val ltr">' + (op.bias_ma ? op.bias_ma.toFixed(2) + ' mA' : '-') + '</div><div class="ok-sub ltr">Raw: ' + (op.raw_bias||0) + '</div></div>' +
  '</div>';
  h += '<div class="kv-grid">' +
    kvCard('Transceiver Vendor', op.vendor_name, false) +
    kvCard('Part Number / Rev', (op.vendor_pn||'-') + ' (Rev ' + (op.vendor_rev||'-') + ')', false) +
    kvCard('Transceiver S/N', op.vendor_sn, true) +
    kvCard('تاريخ التصنيع (DateCode)', op.date_code, false) +
  '</div></div>';

  // 2) PON Identity (Decoded setmac show)
  h += '<div class="opt-card"><div class="opt-hdr"><h4>🧬 هوية خط الفايبر (GPON / setmac — مفكوكة بدون نجوم)</h4><span class="pill-warn">للقراءة فقط</span></div>';
  h += '<div class="kv-grid">' +
    kvCard('GPON Serial (ASCII)', pon.gpon_sn, true, 'السيريال الكامل المسجل لدى سنترال WE.') +
    kvCard('GPON Serial (HEX)', pon.gpon_sn_hex, true, 'الصيغة الست عشرية (12 بايت) عند استبدال ONT.') +
    kvCard('VENDORID', (pon.vendor_id||'-') + (pon.vendor_hex ? ' ('+pon.vendor_hex+')' : ''), false) +
    kvCard('GPON Password (PLOAM)', pon.gpon_pwd, true, pon.gpon_pwd_hex ? ('HEX: <span class="bidi">' + escHtml(maskSecretVal(pon.gpon_pwd_hex)) + '</span>') : '') +
    kvCard('OUI', pon.oui, false) +
    kvCard('LOID / RegID', (pon.loid || '-') + ' / ' + (pon.reg_id || '-'), true) +
  '</div>';
  if(pon.macs && pon.macs.length){
    h += '<div style="margin-top:10px;display:flex;gap:6px;flex-wrap:wrap">' + pon.macs.map(function(m){
      return '<span class="pill-pri ltr">' + escHtml(m.name) + ': ' + escHtml(m.value) + '</span>';
    }).join('') + '</div>';
  }
  h += '</div>';

  // 3) VoIP / SIP / IMS
  h += '<div class="opt-card"><div class="opt-hdr"><h4>☎️ بيانات التليفون الأرضي (VoIP / SIP / vIMS)</h4>' + (vp.registered ? '<span class="pill-on">RegStatus: ' + escHtml(vp.reg_status||'200') + ' ' + escHtml(vp.reg_reason||'OK') + '</span>' : '<span class="pill-err">Offline</span>') + '</div>';
  h += '<div class="kv-grid">' +
    kvCard('المنطقة (CountryRegion)', vp.region, false) +
    kvCard('Proxy Server 1', (vp.proxy1||'-') + ':' + (vp.proxy1_port||'5060') + ' (' + (vp.proxy1_proto||'UDP') + ')', false) +
    kvCard('Registrar Server 1', (vp.registrar1||'-') + ':' + (vp.registrar1_port||'5060') + ' (' + (vp.registrar1_proto||'UDP') + ')', false) +
    kvCard('حالة التسجيل (VoIPRegStatus)', 'Status=' + (vp.vp_reg_status||'-') + ' • Online=' + (vp.is_online?'Yes':'No') + ' • LED=' + (vp.led_status?'ON':'OFF'), false) +
  '</div></div>';

  // 4) WAN, VLANs & Bridge Binding
  h += '<div class="opt-card"><div class="opt-hdr"><h4>🌐 قنوات الـ VLAN وبروفايلات WAN والبريدج المعزول</h4><span class="pill-err">🛡️ محمي ضد التعديل</span></div>';
  h += '<div style="margin-bottom:10px;display:flex;gap:6px;flex-wrap:wrap;align-items:center"><b>قنوات VLAN النشطة على الخط:</b> ' +
    (d.vlan_ids || []).map(function(v){
      var tag = v === '10' ? ' (Bridge الإنترنت)' : (v === '943' ? ' (EthVlan / VoIP)' : (v === '301' ? ' (خدمة إضافية)' : ''));
      return '<span class="pill-pur ltr">VLAN ' + escHtml(v) + tag + '</span>';
    }).join('') + '</div>';
  h += '<div class="kv-grid">';
  (d.port_bindings || []).forEach(function(pb){
    h += kvCard('PortBinding (' + pb.view + ')', pb.lan + ' ⇄ ' + pb.wan, false, 'ربط بورت البريدج المعزول (LAN1 ➔ Vodafone WAN).');
  });
  (d.eth_vlans || []).forEach(function(ev){
    h += kvCard('EthVlan (' + ev.alias + ')', 'VLAN ' + ev.vlan_id + ' • Prio ' + ev.priority + ' • En=' + ev.enable, false);
  });
  (d.wan_profiles || []).forEach(function(wp){
    h += kvCard(wp.type + ' (' + wp.name + ')', wp.view + (wp.eth_vlan ? ' • ' + wp.eth_vlan : ''), false);
  });
  h += '</div></div>';

  document.getElementById('pon_content_wrap').innerHTML = h;
}

function exportPONBackup(fmt){
  if(!lastPONData){ toast('اضغط «تحديث قراءات الليزر والـ PON» أولاً', true); return; }
  var d = lastPONData;
  var stamp = (d.captured_at || '').replace(/[^0-9]/g,'').slice(0,14) || 'backup';
  var content = '';
  var mime = 'text/plain;charset=utf-8';
  var ext = 'txt';
  if(fmt === 'json'){
    content = JSON.stringify(d, null, 2);
    mime = 'application/json;charset=utf-8';
    ext = 'json';
  } else {
    var p = d.pon || {}, o = d.optical || {}, v = d.voip || {}, t = d.tr069 || {};
    var ver = window.DOCARA_VERSION || (document.getElementById('app_ver') ? document.getElementById('app_ver').textContent.trim() : '');
    content = [
      '=== DOCARA-Lite ' + ver + ' — WE F670L Fiber & VoIP Backup ===',
      'Captured At: ' + (d.captured_at || ''),
      '',
      '[GPON IDENTITY]',
      'GPON SN (ASCII): ' + (p.gpon_sn || ''),
      'GPON SN (HEX):   ' + (p.gpon_sn_hex || ''),
      'VENDORID:        ' + (p.vendor_id || '') + ' (' + (p.vendor_hex || '') + ')',
      'GPON PWD:        ' + (p.gpon_pwd || '') + ' (HEX: ' + (p.gpon_pwd_hex || '') + ')',
      'OUI:             ' + (p.oui || ''),
      'MACs:            ' + (p.macs || []).map(function(m){ return m.name + '=' + m.value; }).join(', '),
      '',
      '[OPTICAL SFF-8472]',
      'RX Power:        ' + (o.rx_valid ? o.rx_power_dbm + ' dBm' : 'LOS') + ' (raw=' + o.raw_rx_power + ')',
      'TX Power:        ' + (o.tx_valid ? o.tx_power_dbm + ' dBm' : '-') + ' (raw=' + o.raw_tx_power + ')',
      'Temp:            ' + o.temp_c + ' C',
      'Voltage:         ' + o.voltage_v + ' V',
      'TX Bias:         ' + o.bias_ma + ' mA',
      'Transceiver:     ' + (o.vendor_name||'') + ' / ' + (o.vendor_pn||'') + ' / SN=' + (o.vendor_sn||''),
      '',
      '[VOIP / SIP / IMS]',
      'Region:          ' + (v.region || ''),
      'Proxy 1:         ' + (v.proxy1 || '') + ':' + (v.proxy1_port || '') + ' (' + (v.proxy1_proto || '') + ')',
      'Registrar 1:     ' + (v.registrar1 || '') + ':' + (v.registrar1_port || '') + ' (' + (v.registrar1_proto || '') + ')',
      'RegStatus:       ' + (v.reg_status || '') + ' ' + (v.reg_reason || ''),
      '',
      '[VLAN & BRIDGE]',
      'Active VLAN IDs: ' + (d.vlan_ids || []).join(', '),
      'PortBindings:    ' + (d.port_bindings || []).map(function(x){ return x.lan + '<->' + x.wan; }).join(' | '),
      'TR-069 Safe Off: ' + (t.disabled_safe ? 'YES (Disabled)' : 'NO (Enabled!)')
    ].join('\n');
  }
  var blob = new Blob([content], {type: mime});
  var a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'we_f670l_pon_voip_' + stamp + '.' + ext;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  toast('تم تنزيل نسخة احتياطية كاملة لبيانات الفايبر (' + ext.toUpperCase() + ')', false);
}

// --- Live Hardware LED Monitor & Credentials Manager ---
async function loadLEDsAndCreds(){
  var target = curRouter;
  var seq = ++ledsCredsReqSeq;
  try{
    var r1 = await fetch('/admin/api/router/leds', {cache:'no-store'});
    if(seq !== ledsCredsReqSeq || target !== curRouter) return;
    if(r1.ok){
      var ld = await r1.json();
      if(seq !== ledsCredsReqSeq || target !== curRouter) return;
      if(ld.ok){
        if(target === 'vf'){
          var vfSt = document.getElementById('led_vf_state');
          var act = ld.vf_active_count || 0;
          var tot = ld.vf_total_count || 11;
          vfSt.textContent = ld.vf_led_on ? ('منوّرة الآن (' + act + ' / ' + tot + ' لمبة)') : ('مطفية بالكامل (0 / ' + tot + ')');
          vfSt.className = ld.vf_led_on ? 'pill-on' : 'pill-off';
          if(ld.vf_hw_note) document.getElementById('led_vf_persist').textContent = ld.vf_hw_note;
        } else {
          var weSt = document.getElementById('led_we_state');
          weSt.textContent = 'غير مدعوم برمجياً بأمان';
          weSt.className = 'pill-warn';
          if(ld.we_hw_note) document.getElementById('led_we_persist').textContent = ld.we_hw_note;
        }
      }
    }
    var r2 = await fetch('/admin/api/router/creds', {cache:'no-store'});
    if(seq !== ledsCredsReqSeq || target !== curRouter) return;
    if(r2.ok){
      var cd = await r2.json();
      if(seq !== ledsCredsReqSeq || target !== curRouter) return;
      if(cd.ok){
        if(target === 'vf'){
          document.getElementById('cred_adm_user').value = cd.admin_user || 'admin';
          document.getElementById('cred_vf_user').value = cd.vf_user || 'admin';
          var vfCnt = (cd.vf_accounts || []).filter(function(a){ return a.enable; }).length;
          document.getElementById('creds_summary_wrap').innerHTML =
            'الحسابات المفعّلة لراوتر فودافون: <b>' + vfCnt + ' حساب في DevAuthInfo</b> • ' +
            'تزامن Watchdog: ' + (cd.vf_pass_set ? '<span class="pill-on">متزامن ✓</span>' : '<span class="pill-warn">غير مضبوط بعد</span>');
        } else {
          var weCnt = (cd.we_accounts || []).filter(function(a){ return a.enable; }).length;
          document.getElementById('creds_summary_wrap').innerHTML =
            'الحسابات المفعّلة لراوتر WE: <b>' + weCnt + ' حساب ويب</b> • <b>Telnet Port ' + escHtml((cd.we_telnet&&cd.we_telnet.ts_port)||'23') + '</b>';
        }
      }
    }
  }catch(e){}
}

// --- OTA Firmware Upgrade & Auto-Rollback Engine (v7.1) ---
function fmtSizeMB(sz){
  if(!sz) return '-';
  if(sz >= 1048576) return (sz / 1048576).toFixed(2) + ' MB';
  return (sz / 1024).toFixed(1) + ' KB';
}
function shortHash(h){
  if(!h) return '-';
  return h.length > 16 ? (h.slice(0, 16) + '…') : h;
}

async function loadOTAStatus(){
  var errBox = document.getElementById('ota_err_box');
  errBox.style.display = 'none';
  try{
    var r = await fetch('/admin/api/ota/status', {cache:'no-store'});
    if(r.status === 401){ window.location.href='/admin/login'; return; }
    var d = await r.json();
    if(!r.ok || !d.ok){
      errBox.textContent = d.error || 'تعذر قراءة حالة التحديثات من الخزنة';
      errBox.style.display = 'block';
      return;
    }
    lastOTAStatus = d;
    document.getElementById('ota_ver_badges').textContent = 'Portal: ' + (d.portal_version||'-') + ' | Vault: ' + (d.vault_version||'-');

    var cur = d.current || {};
    var stg = d.staged || {};
    var bak = d.backups || {};
    var rowsDef = [
      {k:'portal', label:'البورتال (docara_portal)', ver: d.portal_version || '-'},
      {k:'vault', label:'الخزنة (docara_vault)', ver: d.vault_version || '-'},
      {k:'watchdog', label:'المراقبة (/userconfig/watchdog.sh)', ver: 'Shell Script'}
    ];
    document.getElementById('ota_cur_tb').innerHTML = rowsDef.map(function(it){
      var c = cur[it.k] || {};
      var b = bak[it.k] || {};
      return '<tr>' +
        '<td style="font-weight:700">' + escHtml(it.label) + '</td>' +
        '<td>' + (c.exists ? ('<span class="pill-on">' + escHtml(it.ver) + ' ✓</span>') : '<span class="pill-err">غير موجود</span>') + '</td>' +
        '<td class="ltr">' + fmtSizeMB(c.size) + '</td>' +
        '<td class="ltr" style="font-family:Consolas,monospace;font-size:11px">' + escHtml(shortHash(c.sha256)) + '</td>' +
        '<td>' + (b.exists ? ('<span class="pill-warn ltr">' + fmtSizeMB(b.size) + ' ✓</span>') : '<span class="pill-off">لا توجد</span>') + '</td></tr>';
    }).join('');

    var readyNames = [];
    ['portal','vault','watchdog'].forEach(function(k){
      var s = stg[k] || {};
      var card = document.getElementById('ota_card_' + k);
      var badge = document.getElementById('ota_st_' + k);
      var clr = document.getElementById('ota_clr_' + k);
      var info = document.getElementById('ota_info_' + k);
      if(s.exists){
        readyNames.push(s.name || k);
        card.classList.add('ready');
        badge.textContent = 'جاهز ومفحوص ✓';
        badge.className = 'pill-on';
        clr.style.display = '';
        info.textContent = 'Size: ' + fmtSizeMB(s.size) + ' | SHA256: ' + shortHash(s.sha256);
      } else {
        card.classList.remove('ready');
        badge.textContent = 'غير محدد';
        badge.className = 'pill-off';
        clr.style.display = 'none';
        info.textContent = '';
      }
    });

    var applyBtn = document.getElementById('btn_ota_apply');
    var sumEl = document.getElementById('ota_ready_summary');
    if(readyNames.length > 0){
      applyBtn.disabled = false;
      sumEl.innerHTML = 'جاهز للتحديث الآن: <b class="bidi" style="color:#34d399">' + escHtml(readyNames.join(' + ')) + '</b>';
    } else {
      applyBtn.disabled = true;
      sumEl.textContent = 'اختر ملفاً واحداً على الأقل بالأعلى ليتم تفعيل زر التحديث.';
    }

    var rbWrap = document.getElementById('ota_rollback_btns');
    var rbHtml = '';
    var hasAnyBak = false;
    if(bak.portal && bak.portal.exists){ hasAnyBak = true; rbHtml += '<button class="b-amber" onclick="startOTARollback([\'portal\'])">↩️ استرجاع Portal</button>'; }
    if(bak.vault && bak.vault.exists){ hasAnyBak = true; rbHtml += '<button class="b-amber" onclick="startOTARollback([\'vault\'])">↩️ استرجاع Vault</button>'; }
    if(bak.watchdog && bak.watchdog.exists){ hasAnyBak = true; rbHtml += '<button class="b-amber" onclick="startOTARollback([\'watchdog\'])">↩️ استرجاع Watchdog</button>'; }
    if(hasAnyBak){
      rbHtml += '<button class="b-red" onclick="startOTARollback([])">↩️ استرجاع الكل</button>';
    } else {
      rbHtml = '<span class="pill-off">تتكون تلقائياً بعد أول تحديث OTA</span>';
    }
    rbWrap.innerHTML = rbHtml;

    document.getElementById('ota_last_log').value = d.last_log || '';
  }catch(e){
    errBox.textContent = 'خطأ اتصال بوحدة التحديث: ' + e;
    errBox.style.display = 'block';
  }
}

function uploadOTAFile(target, inputEl){
  var file = inputEl && inputEl.files && inputEl.files[0];
  if(!file) return;
  var progWrap = document.getElementById('ota_prog_' + target);
  var fill = document.getElementById('ota_fill_' + target);
  var badge = document.getElementById('ota_st_' + target);
  var info = document.getElementById('ota_info_' + target);

  progWrap.style.display = 'block';
  fill.style.width = '2%';
  badge.textContent = 'جاري الرفع 0%...';
  badge.className = 'pill-pri';
  info.textContent = 'Uploading ' + file.name + ' (' + fmtSizeMB(file.size) + ')...';

  var xhr = new XMLHttpRequest();
  xhr.open('POST', '/admin/api/ota/upload?target=' + encodeURIComponent(target), true);
  xhr.setRequestHeader('Content-Type', 'application/octet-stream');
  xhr.upload.onprogress = function(ev){
    if(ev.lengthComputable && ev.total > 0){
      var pct = Math.min(99, Math.round((ev.loaded / ev.total) * 100));
      fill.style.width = pct + '%';
      badge.textContent = pct < 99 ? ('جاري الرفع ' + pct + '%...') : 'جاري الفحص والتحقق...';
    }
  };
  xhr.onload = function(){
    inputEl.value = '';
    progWrap.style.display = 'none';
    fill.style.width = '0%';
    if(xhr.status === 401){ window.location.href='/admin/login'; return; }
    var d = {};
    try{ d = JSON.parse(xhr.responseText || '{}'); }catch(e){}
    if(xhr.status >= 200 && xhr.status < 300 && d.ok){
      toast(d.message || 'تم رفع وفحص الملف بنجاح ✓', false);
      loadOTAStatus();
    } else {
      badge.textContent = 'مرفوض ✗';
      badge.className = 'pill-err';
      info.textContent = d.error || ('HTTP ' + xhr.status);
      toast(d.error || 'فشل رفع أو فحص الملف', true);
    }
  };
  xhr.onerror = function(){
    inputEl.value = '';
    progWrap.style.display = 'none';
    badge.textContent = 'فشل الاتصال';
    badge.className = 'pill-err';
    toast('انقطع الاتصال أثناء رفع الملف', true);
  };
  xhr.send(file);
}

async function clearOTAStage(target){
  var ok = await apiPost('/admin/api/ota/clear', {target: target || 'all'});
  if(ok) loadOTAStatus();
}

function closeOTAOverlay(){
  if(otaPollTimer){ clearInterval(otaPollTimer); otaPollTimer = null; }
  document.getElementById('otamodal').classList.remove('open');
}

function openOTAOverlay(title, restartPortal, restartVault, applying){
  var modal = document.getElementById('otamodal');
  var msgEl = document.getElementById('ota_modal_msg');
  var tmrEl = document.getElementById('ota_modal_timer');
  var clsBtn = document.getElementById('ota_modal_close');
  var spinEl = document.getElementById('ota_modal_spin');

  document.getElementById('ota_modal_title').textContent = title;
  spinEl.style.display = 'block';
  clsBtn.style.display = 'none';
  msgEl.className = 'ok-box';
  msgEl.innerHTML = '1) ✓ تم حفظ جميع الأرصدة والإعدادات على الفلاشة.<br>' +
    '2) ⏳ جاري تبديل الملفات (<span class="bidi">' + escHtml((applying||[]).join(', ')) + '</span>) وإعادة تشغيل الخدمات...<br>' +
    '3) لا تفصل الكهرباء عن الراوترين — ستعود اللوحة تلقائياً خلال ثوانٍ.';
  modal.classList.add('open');

  var origPid = (lastOTAStatus && lastOTAStatus.portal_pid) ? lastOTAStatus.portal_pid : 0;
  var started = Date.now();
  var sawDown = false;

  if(otaPollTimer) clearInterval(otaPollTimer);
  otaPollInFlight = false;
  otaPollTimer = setInterval(async function(){
    if(otaPollInFlight) return;
    otaPollInFlight = true;
    try{
    var elapsed = Math.floor((Date.now() - started) / 1000);
    tmrEl.textContent = 'Elapsed: ' + elapsed + 's';

    if(restartPortal){
      if(elapsed < 5) return;
      try{
        var r = await fetch('/api/version?t=' + Date.now(), {cache:'no-store'});
        if(r.ok){
          var v = await r.json();
          if(v && v.ok && (sawDown || (origPid && v.pid && v.pid !== origPid) || elapsed >= 18)){
            clearInterval(otaPollTimer); otaPollTimer = null;
            spinEl.style.display = 'none';
            msgEl.innerHTML = '✅ <b>اكتمل التحديث بنجاح!</b><br>الإصدار النشط الآن: <b class="bidi">' + escHtml(v.version) + '</b> (PID ' + escHtml(v.pid) + ')<br>جاري إعادة تحميل لوحة التحكم تلقائياً...';
            setTimeout(function(){ window.location.reload(); }, 1800);
          }
        } else {
          sawDown = true;
        }
      }catch(e){
        sawDown = true;
      }
    } else {
      if(elapsed < 9) return;
      try{
        var r2 = await fetch('/admin/api/ota/status?t=' + Date.now(), {cache:'no-store'});
        if(r2.ok){
          var st = await r2.json();
          if(st && st.ok){
            clearInterval(otaPollTimer); otaPollTimer = null;
            spinEl.style.display = 'none';
            clsBtn.style.display = 'inline-flex';
            msgEl.innerHTML = '✅ <b>اكتمل التحديث بنجاح!</b><br>Vault: <b class="bidi">' + escHtml(st.vault_version||'-') + '</b> • Watchdog أُعيد تشغيله بنجاح.';
            loadOTAStatus();
            setTimeout(function(){ closeOTAOverlay(); }, 2500);
          }
        }
      }catch(e){}
    }

    if(elapsed >= 120){
      clearInterval(otaPollTimer); otaPollTimer = null;
      spinEl.style.display = 'none';
      clsBtn.style.display = 'inline-flex';
      msgEl.className = 'warn-box';
      msgEl.textContent = 'استغرق التحديث وقتاً أطول من المعتاد — اضغط إغلاق أو أعد تحميل الصفحة للتحقق من الحالة.';
    }
    }finally{
      otaPollInFlight = false;
    }
  }, 2000);
}

async function startOTAApply(){
  if(!lastOTAStatus || !lastOTAStatus.staged) return;
  var targets = [];
  ['portal','vault','watchdog'].forEach(function(k){
    if(lastOTAStatus.staged[k] && lastOTAStatus.staged[k].exists) targets.push(k);
  });
  if(!targets.length){ toast('لا توجد ملفات مرفوعة للتحديث', true); return; }
  if(!confirm('تأكيد بدء التحديث الآن للمكونات: (' + targets.join(' + ') + ')؟\nسيتم حفظ الأرصدة والنسخة السابقة ثم إعادة التشغيل تلقائياً.')) return;

  try{
    var r = await fetch('/admin/api/ota/apply', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({targets: targets})
    });
    if(r.status === 401){ window.location.href='/admin/login'; return; }
    var d = await r.json();
    if(!r.ok || !d.ok){ toast(d.error || 'فشل بدء التحديث', true); return; }
    openOTAOverlay('🚀 جاري تطبيق التحديث وإعادة التشغيل...', !!d.restart_portal, !!d.restart_vault, d.applying || targets);
  }catch(e){ toast('فشل الاتصال بالراوتر لبدء التحديث', true); }
}

async function startOTARollback(targets){
  var lbl = (targets && targets.length) ? targets.join(' + ') : 'جميع النسخ السابقة المتاحة';
  if(!confirm('تأكيد استرجاع النسخة السابقة (Rollback) لـ: ' + lbl + '؟')) return;
  try{
    var r = await fetch('/admin/api/ota/rollback', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({targets: targets || []})
    });
    if(r.status === 401){ window.location.href='/admin/login'; return; }
    var d = await r.json();
    if(!r.ok || !d.ok){ toast(d.error || 'فشل بدء الاسترجاع', true); return; }
    openOTAOverlay('↩️ جاري استرجاع النسخة السابقة (Rollback)...', !!d.restart_portal, !!d.restart_vault, d.applying || targets);
  }catch(e){ toast('فشل الاتصال بالراوتر لبدء الاسترجاع', true); }
}

async function saveRouterCreds(scope){
  var payload = {scope: scope};
  if(scope === 'vf_auth'){
    payload.row = parseInt(document.getElementById('cred_vf_row').value, 10) || 0;
    payload.new_user = document.getElementById('cred_vf_user').value.trim();
    payload.new_pass = document.getElementById('cred_vf_pass').value;
    payload.old_user = document.getElementById('cred_vf_old_user').value.trim();
    payload.old_pass = document.getElementById('cred_vf_old_pass').value;
    if(!payload.new_user || !payload.new_pass){ toast('أدخل اسم المستخدم وكلمة المرور الجديدة لفودافون', true); return; }
    if(!confirm('تأكيد تغيير بيانات دخول فودافون (صف ' + payload.row + ') وإجراء اختبار الدخول الحي ومزامنة watchdog؟')) return;
  } else if(scope === 'we_web'){
    payload.row = parseInt(document.getElementById('cred_we_web_row').value, 10) || 0;
    payload.new_user = document.getElementById('cred_we_web_user').value.trim();
    payload.new_pass = document.getElementById('cred_we_web_pass').value;
    if(!payload.new_user && !payload.new_pass){ toast('أدخل اسم مستخدم أو كلمة مرور جديدة لويب WE', true); return; }
    if(!confirm('تأكيد تحديث حساب ويب راوتر WE وحفظه في الفلاش؟')) return;
  } else if(scope === 'we_telnet'){
    payload.new_user = document.getElementById('cred_we_tel_user').value.trim();
    payload.new_pass = document.getElementById('cred_we_tel_pass').value;
    if(!payload.new_user || !payload.new_pass){ toast('أدخل TS_UName و TS_UPwd معاً لراوتر WE', true); return; }
    if(!confirm('تأكيد تغيير بيانات تلنت WE وإجراء اختبار الدخول الفوري؟')) return;
  } else if(scope === 'portal_admin'){
    payload.new_user = document.getElementById('cred_adm_user').value.trim();
    payload.new_pass = document.getElementById('cred_adm_pass').value;
    if(!payload.new_user && !payload.new_pass){ toast('أدخل اسم مستخدم أو كلمة مرور جديدة لأدمن البورتال', true); return; }
  }
  toast('جارٍ التطبيق والاختبار...', false);
  var ok = await apiPost('/admin/api/router/creds', payload);
  if(ok){
    ['cred_vf_pass','cred_vf_old_pass','cred_we_web_pass','cred_we_tel_pass','cred_adm_pass'].forEach(function(id){
      var el = document.getElementById(id); if(el) el.value = '';
    });
    loadLEDsAndCreds();
  }
}

// --- Smart Config Explorer (VF + WE + config.json + 5-Point Dictionary + Expert Mode) ---
function onDBSourceChange(){
  var srcEl = document.getElementById('db_source');
  if(!getRouterCaps(curRouter).hasPortalCfg && srcEl.value !== 'router'){
    srcEl.value = 'router';
  }
  var src = srcEl.value;
  var isRouter = (src === 'router');
  document.getElementById('db_filter_wrap').style.display = isRouter ? '' : 'none';
  document.getElementById('db_select_wrap').style.display = isRouter ? '' : 'none';
  loadSmartConfigView();
}
function onExpertToggle(){
  var chk = document.getElementById('db_expert_chk');
  if(chk.checked){
    if(!confirm('تحذير: وضع الخبير يفتح تعديل الجداول الحرجة (البريدج/الفايبر/TR-069/DHCP). هل أنت متأكد من المتابعة؟')){
      chk.checked = false;
      return;
    }
  }
  if(document.getElementById('db_source').value === 'router' && lastLoadedDBTable && lastLoadedDBRows){
    renderDBRows(lastLoadedDBTable, lastLoadedDBRows);
  }
}
function filterDBTables(){
  var q = (document.getElementById('db_filter').value || '').toLowerCase();
  var sel = document.getElementById('db_select');
  sel.innerHTML = allDBTables.filter(function(t){ return !q || t.toLowerCase().indexOf(q) >= 0; })
    .map(function(t){
      var star = CRITICAL_TABLES[t.toLowerCase()] ? ' 🔴' : '';
      return '<option value="' + escHtml(t) + '">' + escHtml(t) + star + '</option>';
    }).join('');
}
function toggleDict(id){
  var el = document.getElementById(id);
  if(el) el.classList.toggle('open');
}
function buildDictBoxHtml(id, tbl, key){
  var info = getDictEntry(tbl, key);
  return '<div id="' + id + '" class="dict-box">' +
    '<div class="d-row"><b>1) ما هو الإعداد؟</b> ' + escHtml(info.what) + ' (<span class="bidi">' + escHtml((tbl ? tbl + '.' : '') + key) + '</span>)</div>' +
    '<div class="d-row"><b>2) القيم المتاحة الموثّقة:</b> <span style="color:#e2e8f0">' + escHtml(info.vals) + '</span></div>' +
    '<div class="d-row"><b>3) أثر التعديل الفعلي:</b> ' + escHtml(info.effect) + '</div>' +
    '<div class="d-row"><b>4) النصيحة الأنسب لشبكتك:</b> <span style="color:#6ee7b7">' + escHtml(info.tip) + '</span></div>' +
    '<div class="d-row"><b>5) مستوى الأمان:</b> ' + lvlBadgeHtml(info.lvl) + '</div>' +
  '</div>';
}

async function loadSmartConfigView(){
  var target = curRouter;
  var caps = getRouterCaps(target);
  var srcEl = document.getElementById('db_source');
  if(!caps.hasPortalCfg && srcEl.value !== 'router'){
    srcEl.value = 'router';
  }
  var src = srcEl.value;
  var seq = ++dbViewReqSeq;
  var wrap = document.getElementById('db_rows_wrap');
  if(src === 'portal_cfg'){
    wrap.innerHTML = '<div style="color:#94a3b8;padding:10px">جارٍ قراءة إعدادات config.json...</div>';
    try{
      var r = await fetch('/admin/api/config/json', {cache:'no-store'});
      var d = await r.json();
      if(seq !== dbViewReqSeq || target !== curRouter || !getRouterCaps(curRouter).hasPortalCfg) return;
      if(!d.ok){ toast(d.error || 'فشل القراءة', true); return; }
      var trs = (d.items || []).map(function(it, idx){
        var iid = 'pcfg_' + idx;
        var did = 'pdict_' + idx;
        var info = getDictEntry('config.json', it.key);
        var inputHtml = '';
        if(!it.editable){
          inputHtml = '<span class="bidi" style="color:#94a3b8">' + escHtml(it.val) + '</span>';
        } else if(it.type === 'bool'){
          inputHtml = '<select id="' + iid + '" style="direction:ltr"><option value="true"' + (it.val==='true'?' selected':'') + '>true (مفعّل)</option><option value="false"' + (it.val==='false'?' selected':'') + '>false (معطّل)</option></select>';
        } else {
          inputHtml = '<input id="' + iid + '" value="' + escHtml(it.val) + '" style="direction:ltr">';
        }
        var actBtn = it.editable
          ? '<button class="b-green" onclick="applyPortalCfgKey(\'' + escJs(it.key) + '\',\'' + iid + '\')">حفظ</button>'
          : '<span class="pill-off">للقراءة فقط</span>';
        return '<tr>' +
          '<td style="text-align:right"><div style="display:flex;justify-content:space-between;align-items:center;gap:6px"><strong class="bidi">' + escHtml(it.key) + '</strong> ' + lvlBadgeHtml(info.lvl) + '</div>' + buildDictBoxHtml(did, 'config.json', it.key) + '</td>' +
          '<td>' + inputHtml + '</td>' +
          '<td><div class="row-btns"><button type="button" class="b-gray" onclick="toggleDict(\'' + did + '\')">📖 شرح</button>' + actBtn + '</div></td></tr>';
      }).join('');
      wrap.innerHTML = '<div class="opt-card"><div style="font-weight:700;color:#7dd3fc;margin-bottom:8px">مستكشف إعدادات البورتال (config.json)</div>' +
        '<div class="tbl-wrap"><table style="min-width:560px"><thead><tr><th>الإعداد والشرح</th><th>القيمة</th><th>إجراء</th></tr></thead><tbody>' + trs + '</tbody></table></div></div>';
    }catch(e){
      if(seq !== dbViewReqSeq || target !== curRouter) return;
      toast('فشل الاتصال', true);
    }
    return;
  }

  var tbl = document.getElementById('db_select').value;
  if(!tbl){ wrap.innerHTML = ''; return; }
  wrap.innerHTML = '<div style="color:#94a3b8;padding:10px">جارٍ قراءة جدول ' + escHtml(tbl) + '...</div>';
  try{
    var r2 = await fetch('/admin/api/router/db?target=' + encodeURIComponent(target) + '&table=' + encodeURIComponent(tbl), {cache:'no-store'});
    var d2 = await r2.json();
    if(seq !== dbViewReqSeq || target !== curRouter) return;
    if(!d2.ok){ toast(d2.error || 'فشل القراءة', true); return; }
    lastLoadedDBTable = tbl;
    lastLoadedDBRows = d2.rows || [];
    renderDBRows(tbl, lastLoadedDBRows);
  }catch(e){
    if(seq !== dbViewReqSeq || target !== curRouter) return;
    toast('فشل الاتصال', true);
  }
}

function renderDBRows(tbl, rows){
  var wrap = document.getElementById('db_rows_wrap');
  if(!rows.length){ wrap.innerHTML = '<div style="color:#94a3b8">الجدول فارغ</div>'; return; }
  var expert = document.getElementById('db_expert_chk').checked;
  var isCritTbl = !!CRITICAL_TABLES[tbl.toLowerCase()];

  wrap.innerHTML = (isCritTbl && !expert ? '<div class="err-box">🔴 هذا الجدول (<b>' + escHtml(tbl) + '</b>) محمي للقراءة فقط لحماية البريدج/الفايبر/TR-069. لتعديله فعّل «وضع الخبير» بالأعلى.</div>' : '') +
  rows.map(function(row){
    var ord = row.order || Object.keys(row.fields || {});
    var trs = ord.map(function(k, idx){
      var v = row.fields[k];
      var iid = 'dbv_' + row.no + '_' + idx;
      var did = 'dbd_' + row.no + '_' + idx;
      var info = getDictEntry(tbl, k);
      var locked = (isCritTbl || info.lvl === 'red') && !expert;
      return '<tr>' +
        '<td style="text-align:right;min-width:240px"><div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap"><strong class="bidi">' + escHtml(k) + '</strong> ' + lvlBadgeHtml(info.lvl) + '</div>' + buildDictBoxHtml(did, tbl, k) + '</td>' +
        '<td><input id="' + iid + '" value="' + escHtml(v) + '" style="direction:ltr"' + (locked ? ' readonly' : '') + '></td>' +
        '<td><div class="row-btns"><button type="button" class="b-gray" onclick="toggleDict(\'' + did + '\')">📖 شرح</button>' +
          (locked
            ? '<button type="button" class="b-gray" disabled>🔒 محمي</button>'
            : '<button class="b-green" onclick="applyDBSingle(\'' + escJs(tbl) + '\',' + row.no + ',\'' + escJs(k) + '\',\'' + iid + '\')">تطبيق</button>') +
        '</div></td></tr>';
    }).join('');
    return '<div class="opt-card"><div style="font-weight:700;color:#7dd3fc;margin-bottom:8px">' + escHtml(tbl) + ' — Row #' + row.no + ' (' + curRouter.toUpperCase() + ')</div>' +
      '<div class="tbl-wrap"><table style="min-width:560px"><thead><tr><th>اسم الإعداد والشرح</th><th>القيمة (Value)</th><th>إجراء</th></tr></thead><tbody>' + trs + '</tbody></table></div></div>';
  }).join('');
}

async function applyPortalCfgKey(key, iid){
  var val = document.getElementById(iid).value;
  var ok = await apiPost('/admin/api/config/json', {key: key, val: val});
  if(ok) loadSmartConfigView();
}

// --- Router Actions ---
async function togglePort(row, ifname, enable, isCritical){
  if(!confirm('تأكيد ' + (enable ? 'تشغيل' : 'إيقاف') + ' البورت ' + ifname + ' على راوتر ' + curRouter.toUpperCase() + '؟')) return;
  if(!enable && isCritical){
    if(!confirm('⚠️ تنبيه مزدوج: البورت ' + ifname + ' هو بورت كابل الربط أو البريدج بين الراوترين، وإيقافه سيفصل الاتصال عبر هذا الكابل. هل أنت متأكد 100%؟')) return;
  }
  toast('جارٍ تطبيق الأمر...', false);
  var ok = await apiPost('/admin/api/router/apply', {target:curRouter, action:'port_toggle', port_row:row, ifname:ifname, enable:enable, save:true});
  if(ok) loadRouterStatus(curRouter);
}
async function applySeqMACs(){
  var rName = curRouter === 'we' ? 'WE (F670L)' : 'فودافون (H1601P)';
  if(!confirm('تثبيت الماك الأصلي على أول بورت وتوزيع ماكات متسلسلة فريدة على باقي بورتات راوتر ' + rName + ' الآن (حياً بدون فصل وبدون تصادم)؟')) return;
  toast('جارٍ توزيع الماكات المتسلسلة الفريدة...', false);
  var ok = await apiPost('/admin/api/router/seq_macs', {target:curRouter}, {skipOverview: true});
  if(ok) await loadRouterStatus(curRouter, true);
}
var curIfaceFilter = 'all';
var ifaceAutoTimer = null;

function setIfaceFilter(flt, btn){
  curIfaceFilter = flt || 'all';
  document.querySelectorAll('.if-flt').forEach(function(b){
    b.className = (b === btn) ? 'b-blue if-flt' : 'b-gray if-flt';
  });
  renderInterfacesTable();
}

function toggleIfaceAutoRefresh(on){
  if(ifaceAutoTimer){ clearInterval(ifaceAutoTimer); ifaceAutoTimer = null; }
  if(on){
    ifaceAutoTimer = setInterval(function(){
      var modalOpen = document.getElementById('ifcfgmodal') && document.getElementById('ifcfgmodal').classList.contains('open');
      if(curRSub === 'interfaces' && !modalOpen && document.getElementById('t_routers').classList.contains('act')){
        loadRouterStatus(curRouter, true);
      }
    }, 4000);
  }
}

function renderInterfacesTable(){
  var bn = document.getElementById('r_ifaces_banner');
  if(bn){
    var isWE = (curRouter === 'we');
    bn.className = 'if-router-banner' + (isWE ? ' we' : '');
    bn.innerHTML =
      '<div>' +
        '<div style="font-size:14px;font-weight:800;color:#fff">' + (isWE ? '🟣 واجهات راوتر WE — ZTE F670L (10.0.0.2)' : '🔵 واجهات راوتر فودافون — Vodafone H1601P V9 (10.0.0.1)') + '</div>' +
        '<div style="font-size:11.5px;color:#cbd5e1;margin-top:2px">أنت تعرض وتتحكم الآن في واجهات هذا الراوتر فقط بشكل مستقل تماماً (' + (window.lastRouterIfaces || []).length + ' واجهة مرصودة).</div>' +
      '</div>' +
      '<div class="row-btns">' +
        '<button type="button" class="' + (!isWE ? 'b-blue' : 'b-gray') + '" onclick="selectRouter(\'vf\')">🔵 واجهات فودافون</button>' +
        '<button type="button" class="' + (isWE ? 'b-purple' : 'b-gray') + '" onclick="selectRouter(\'we\')">🟣 واجهات WE</button>' +
        '<button type="button" class="b-amber" onclick="applySeqMACs()">✨ توزيع ماكات متسلسلة</button>' +
      '</div>';
  }
  var tb = document.getElementById('r_ifaces_tb');
  if(!tb) return;
  var list = (window.lastRouterIfaces || []).filter(function(x){
    if(curIfaceFilter === 'all') return true;
    if(curIfaceFilter === 'wan') return x.type === 'wan' || x.type === 'bridge';
    return x.type === curIfaceFilter;
  });
  var typeBadge = {
    ethernet: '<span class="pill-pri">Ethernet</span>',
    wifi:     '<span class="pill-pur">Wi-Fi</span>',
    wan:      '<span class="pill-warn">WAN</span>',
    bridge:   '<span class="pill-off">Bridge</span>'
  };
  tb.innerHTML = list.map(function(x){
    var stBadge = !x.admin_up
      ? '<span class="pill-blk">معطّل (Disabled)</span>'
      : (x.running ? '<span class="pill-on">متصل (Running)</span>' : '<span class="pill-err">مفعّل — غير متصل</span>');
    var errs = (x.rx_errs || 0) + (x.tx_errs || 0) + (x.rx_drops || 0) + (x.tx_drops || 0);
    var errHtml = errs > 0 ? ('<div style="font-size:10px;color:#fca5a5" class="ltr">Err/Drop: ' + errs + '</div>') : '';
    var star = x.custom_saved ? ' <span class="pill-pri" style="font-size:9.5px;padding:1px 5px" title="يُطبّق تلقائياً عند الإقلاع">⭐</span>' : '';
    var prot = x.protected ? ' <span title="واجهة محمية (Anti-Lockout)">🛡️</span>' : '';
    var togBtn = '';
    var isCrit = !!(x.port_cfg && (x.port_cfg.is_wan || x.port_cfg.is_peer || x.port_cfg.is_bridge));
    if(x.can_toggle){
      togBtn = x.admin_up
        ? '<button class="b-red" onclick="quickToggleIface(\'' + escJs(x.name) + '\',' + (x.row >= 0 ? x.row : -1) + ',false,\'' + escJs(x.type) + '\',' + (isCrit ? 'true' : 'false') + ')">تعطيل</button>'
        : '<button class="b-green" onclick="quickToggleIface(\'' + escJs(x.name) + '\',' + (x.row >= 0 ? x.row : -1) + ',true,\'' + escJs(x.type) + '\',' + (isCrit ? 'true' : 'false') + ')">تشغيل</button>';
    } else if(x.protected){
      togBtn = '<button class="b-gray" disabled>محمي</button>';
    }
    var cfgBtn = '<button class="b-blue" onclick="openIfaceModal(\'' + escJs(x.name) + '\')">⚙️ إعدادات</button>';
    return '<tr>' +
      '<td>' + (typeBadge[x.type] || '') + ' <b>' + escHtml(x.display_name || x.name) + '</b>' + star + prot +
        '<div class="ltr" style="font-size:10.5px;color:#94a3b8">' + escHtml(x.name) + '</div></td>' +
      '<td>' + stBadge + '</td>' +
      '<td class="ltr">' + escHtml(x.link_speed || '-') + '</td>' +
      '<td class="ltr" style="font-family:Consolas,monospace;font-size:11.5px">' + escHtml(x.mac || '-') +
        '<div style="font-size:10px;color:#94a3b8">MTU: ' + (x.mtu || 1500) + '</div></td>' +
      '<td class="ltr" style="font-weight:700;color:#7dd3fc">↓ ' + fmtBps(x.rx_bps || 0) + '<br><span style="color:#a7f3d0">↑ ' + fmtBps(x.tx_bps || 0) + '</span></td>' +
      '<td class="ltr">↓ ' + fmtBytesShort(x.rx_bytes || 0) + ' | ↑ ' + fmtBytesShort(x.tx_bytes || 0) + errHtml + '</td>' +
      '<td><div class="row-btns">' + togBtn + cfgBtn + '</div></td>' +
    '</tr>';
  }).join('') || '<tr><td colspan="7" style="color:#64748b;padding:14px">لا توجد واجهات مطابقة للفلتر الحالي</td></tr>';
}

async function quickToggleIface(ifname, row, enable, itype, isCritical){
  if(itype === 'ethernet' && row >= 0){
    return togglePort(row, ifname, enable, !!isCritical);
  }
  if(!confirm('تأكيد ' + (enable ? 'تشغيل' : 'تعطيل') + ' الواجهة ' + ifname + ' على راوتر ' + curRouter.toUpperCase() + '؟')) return;
  toast('جارٍ تطبيق الأمر...', false);
  var ok = await apiPost('/admin/api/router/iface_cfg', {target:curRouter, ifname:ifname, type:itype, row:row, enable:enable});
  if(ok) loadRouterStatus(curRouter, true);
}

function openIfaceModal(ifname){
  var inf = (window.lastRouterIfaces || []).find(function(x){ return x.name === ifname; });
  var pt = (window.lastRouterPorts || []).find(function(x){ return x.ifname === ifname; });
  if(!inf && !pt){ toast('تعذر العثور على بيانات الواجهة — اضغط تحديث أولاً', true); return; }
  var itype = inf ? inf.type : 'ethernet';
  var row = inf ? inf.row : (pt ? pt.row : -1);
  var alias = inf ? (inf.display_name || inf.name) : (pt ? pt.alias : ifname);
  var mac = inf ? (inf.mac || '') : (pt ? (pt.mac || '') : '');
  var mtu = inf ? (inf.mtu || 1500) : (pt ? (pt.mtu || 1500) : 1500);
  var en = inf ? !!inf.admin_up : (pt ? !!pt.admin_enabled : true);
  var prot = (itype === 'bridge' || itype === 'wan');
  var pcfg = (inf && inf.port_cfg) ? inf.port_cfg : (pt || {});
  var isCritEth = (itype === 'ethernet') && !!(pcfg.is_wan || pcfg.is_peer || pcfg.is_bridge || (pt && (pt.is_bridge_link || pt.is_peer_link)));

  document.getElementById('ifm_title').textContent = '⚙️ إعدادات ' + alias + ' (' + ifname + ') — ' + (curRouter === 'we' ? 'WE F670L' : 'Vodafone H1601P');
  document.getElementById('ifm_ifname').value = ifname;
  document.getElementById('ifm_type').value = itype;
  document.getElementById('ifm_row').value = row;
  document.getElementById('ifm_alias').value = alias;
  document.getElementById('ifm_mtu').value = mtu || 1500;
  document.getElementById('ifm_mac').value = mac;
  document.getElementById('ifm_reset_mac').checked = false;
  document.getElementById('ifm_enable').checked = en;
  document.getElementById('ifm_enable').disabled = prot;

  var warnEl = document.getElementById('ifm_prot_warn');
  if(prot){
    warnEl.style.display = 'block';
    warnEl.innerHTML = '🛡️ <b>واجهة نظام أساسية (Bridge / WAN):</b> تم قفل تعطيلها وتغيير MAC المباشر عليها لحماية الوصول للوحة التحكم.';
  } else if(isCritEth){
    warnEl.style.display = 'block';
    warnEl.innerHTML = '⚠️ <b>تنبيه بورت ربط/بريدج:</b> التحكم مفتوح بالكامل على هذا البورت — تأكد قبل تعطيله أو تفعيل العزل حتى لا ينفصل كابل الربط بين الراوترين.';
  } else {
    warnEl.style.display = 'none';
  }

  var allowMAC = (itype === 'ethernet' || itype === 'wifi');
  document.getElementById('ifm_mac_wrap').style.display = allowMAC ? 'block' : 'none';
  document.getElementById('ifm_en_wrap').style.display = (itype === 'ethernet' || itype === 'wifi') ? 'block' : 'none';
  document.getElementById('ifm_eth_wrap').style.display = (itype === 'ethernet') ? 'block' : 'none';

  if(itype === 'ethernet'){
    document.getElementById('ifm_speed').value = String(pcfg.cfg_speed !== undefined ? pcfg.cfg_speed : 0);
    document.getElementById('ifm_duplex').value = String(pcfg.cfg_duplex !== undefined ? pcfg.cfg_duplex : 0);
    document.getElementById('ifm_isolate').checked = !!pcfg.isolate;
    document.getElementById('ifm_isolate').disabled = prot;
    document.getElementById('ifm_flow').checked = !!pcfg.flow_ctrl;
    document.getElementById('ifm_eee').checked = !!pcfg.eee;
  }
  document.getElementById('ifcfgmodal').classList.add('open');
}

function closeIfaceModal(){
  document.getElementById('ifcfgmodal').classList.remove('open');
}

function genRandomUnicastMAC(){
  var hex = '0123456789ABCDEF';
  var b0 = hex[Math.floor(Math.random()*16)] + '26AE'[Math.floor(Math.random()*4)];
  var parts = [b0];
  for(var i = 0; i < 5; i++){
    parts.push(hex[Math.floor(Math.random()*16)] + hex[Math.floor(Math.random()*16)]);
  }
  document.getElementById('ifm_mac').value = parts.join(':');
  document.getElementById('ifm_reset_mac').checked = false;
}

async function submitIfaceCfg(){
  var ifname = document.getElementById('ifm_ifname').value;
  var itype = document.getElementById('ifm_type').value;
  var row = parseInt(document.getElementById('ifm_row').value, 10);
  if(isNaN(row)) row = -1;
  var payload = {
    target: curRouter,
    ifname: ifname,
    type: itype,
    row: row,
    alias: document.getElementById('ifm_alias').value.trim(),
    mtu: parseInt(document.getElementById('ifm_mtu').value, 10) || 1500
  };
  if(itype === 'ethernet' || itype === 'wifi'){
    if(!document.getElementById('ifm_enable').disabled){
      payload.enable = !!document.getElementById('ifm_enable').checked;
    }
    if(document.getElementById('ifm_reset_mac').checked){
      payload.reset_mac = true;
    } else {
      var macVal = document.getElementById('ifm_mac').value.trim();
      if(macVal) payload.mac = macVal;
    }
  }
  if(itype === 'ethernet'){
    payload.speed_code = parseInt(document.getElementById('ifm_speed').value, 10) || 0;
    payload.duplex_code = parseInt(document.getElementById('ifm_duplex').value, 10) || 0;
    if(!document.getElementById('ifm_isolate').disabled){
      payload.isolate = !!document.getElementById('ifm_isolate').checked;
    }
    payload.flow_ctrl = !!document.getElementById('ifm_flow').checked;
    payload.eee = !!document.getElementById('ifm_eee').checked;
  }
  toast('جارٍ تطبيق وحفظ إعدادات ' + ifname + '...', false);
  var res = await apiPost('/admin/api/router/iface_cfg', payload, {skipOverview: true});
  if(res){
    closeIfaceModal();
    await loadRouterStatus(curRouter, true);
    loadOverview(true);
  }
}
async function applyBatch(updates, label, forceExpert){
  if(!confirm('تأكيد تطبيق ' + label + ' على راوتر ' + curRouter.toUpperCase() + ' وحفظ الإعدادات؟')) return;
  if(forceExpert && !confirm('تأكيد مزدوج (وضع الخبير): هل أنت متأكد 100% من تعديل هذا الإعداد الحرج؟')) return;
  var isWlan = (updates || []).some(function(u){ return /^(WLANCfg|WLANPSK|WLANBase|WLANSetting|MultiAPMaster|MultiAPDomain|MultiAPCfg)$/i.test(String(u.table || '')); });
  toast(isWlan ? 'جارٍ التطبيق الفوري وحفظ إعدادات الواي فاي (قد يستغرق بضع ثوانٍ)...' : 'جارٍ التطبيق والحفظ...', false);
  var ok = await apiPost('/admin/api/router/apply', {target:curRouter, action:'db_batch', updates:updates, save:true, force_expert:!!forceExpert}, {skipOverview: true});
  if(ok){
    await loadRouterStatus(curRouter);
    loadOverview(true);
  }
}
function applyDualBandSync(){
  var checked = document.getElementById('wf_dbsync').checked;
  var v = checked ? '1' : '0';
  var upds = [
    {table:'WLANSetting', row:0, key:'DualBandSync', val:v},
    {table:'MultiAPMaster', row:0, key:'EnBandSteer', val:v}
  ];
  if(checked){
    var n0El = document.getElementById('ss_name_0');
    var n4El = document.getElementById('ss_name_4');
    var n0 = n0El ? n0El.value.trim() : '';
    var n4 = n4El ? n4El.value.trim() : '';
    if(n0 && n0.indexOf('***') === -1 && n0 !== n4){
      upds.push({table:'WLANCfg', row:4, key:'ESSID', val:n0});
    }
    var p0El = document.getElementById('ss_pass_0');
    var p4El = document.getElementById('ss_pass_4');
    var p0 = p0El ? p0El.value : '';
    var p4 = p4El ? p4El.value : '';
    if(p0 && p0.length >= 8 && p0.indexOf('***') === -1 && p0 !== p4){
      var psk4 = (window._vfPskRowByRow && window._vfPskRowByRow[4] !== undefined) ? window._vfPskRowByRow[4] : 4;
      upds.push({table:'WLANPSK', row:psk4, key:'KeyPassphrase', val:p0});
    }
    var en4El = document.getElementById('ss_en_4');
    if(en4El && !en4El.checked){
      upds.push({table:'WLANCfg', row:4, key:'Enable', val:'1'});
    }
  }
  applyBatch(upds, 'توحيد الترددات (DualBandSync + Band Steering)', false);
}
function applyRadio(row){
  var upds = [
    {table:'WLANBase', row:row, key:'RadioStatus', val:document.getElementById('rd_on_'+row).checked ? '1' : '0'},
    {table:'WLANBase', row:row, key:'AutoChannelEnabled', val:document.getElementById('rd_auto_'+row).checked ? '1' : '0'},
    {table:'WLANBase', row:row, key:'Channel', val:document.getElementById('rd_ch_'+row).value.trim()},
    {table:'WLANBase', row:row, key:'BandWidth', val:document.getElementById('rd_bw_'+row).value.trim()},
    {table:'WLANBase', row:row, key:'TxPower', val:document.getElementById('rd_tx_'+row).value.trim()},
    {table:'WLANBase', row:row, key:'PowerEnhance', val:document.getElementById('rd_pe_'+row).checked ? '1' : '0'},
    {table:'WLANBase', row:row, key:'SGIEnabled', val:document.getElementById('rd_sgi_'+row).checked ? '1' : '0'},
    {table:'WLANBase', row:row, key:'SSIDIsolationEnable', val:document.getElementById('rd_iso_'+row).checked ? '1' : '0'}
  ];
  document.querySelectorAll('input[data-w6row="' + row + '"]').forEach(function(ch){
    upds.push({table:'WLANBase', row:row, key:ch.getAttribute('data-w6key'), val:ch.checked ? '1' : '0'});
  });
  applyBatch(upds, 'إعدادات الراديو و Wi-Fi', false);
}
function applySSID(row, pskRow){
  var nameVal = document.getElementById('ss_name_'+row).value.trim();
  var upds = [
    {table:'WLANCfg', row:row, key:'Enable', val:document.getElementById('ss_en_'+row).checked ? '1' : '0'},
    {table:'WLANCfg', row:row, key:'ESSIDHideEnable', val:document.getElementById('ss_hid_'+row).checked ? '1' : '0'},
    {table:'WLANCfg', row:row, key:'VapIsolationEnable', val:document.getElementById('ss_iso_'+row).checked ? '1' : '0'},
    {table:'WLANCfg', row:row, key:'MaxUserNum', val:document.getElementById('ss_max_'+row).value.trim()}
  ];
  if(nameVal && nameVal.indexOf('***') === -1){
    upds.push({table:'WLANCfg', row:row, key:'ESSID', val:nameVal});
  }
  var pw = document.getElementById('ss_pass_'+row).value;
  if(pw && pw.indexOf('***') === -1){
    if(pw.length < 8){ toast('كلمة مرور الواي فاي يجب ألا تقل عن 8 أحرف', true); return; }
    upds.push({table:'WLANPSK', row:pskRow, key:'KeyPassphrase', val:pw});
  }
  if(curRouter === 'vf' && window._vfDualBandSync){ // vf-applyssid-dbsync
    if(row === 0 && window._vfPskRowByRow && window._vfPskRowByRow[4] !== undefined){
      upds.push(
        {table:'WLANCfg', row:4, key:'Enable', val:document.getElementById('ss_en_0').checked ? '1' : '0'},
        {table:'WLANCfg', row:4, key:'ESSIDHideEnable', val:document.getElementById('ss_hid_0').checked ? '1' : '0'},
        {table:'WLANCfg', row:4, key:'VapIsolationEnable', val:document.getElementById('ss_iso_0').checked ? '1' : '0'},
        {table:'WLANCfg', row:4, key:'MaxUserNum', val:document.getElementById('ss_max_0').value.trim()}
      );
      if(nameVal && nameVal.indexOf('***') === -1){
        upds.push({table:'WLANCfg', row:4, key:'ESSID', val:nameVal});
      }
      if(pw && pw.indexOf('***') === -1){
        upds.push({table:'WLANPSK', row:window._vfPskRowByRow[4], key:'KeyPassphrase', val:pw});
      }
    } else if(row === 4){
      if(!confirm('توحيد الترددات (Band Steering) مفعّل حالياً؛ تطبيق إعدادات مستقلة لشبكة 5GHz سيُوقف Band Steering تلقائياً لفصل الترددين. هل تريد المتابعة؟')) return;
      upds.push(
        {table:'WLANSetting', row:0, key:'DualBandSync', val:'0'},
        {table:'MultiAPMaster', row:0, key:'EnBandSteer', val:'0'}
      );
    }
  }
  applyBatch(upds, 'إعدادات الشبكة اللاسلكية', false);
}
async function cacheSSIDPass(row, pskRow){
  var pw = document.getElementById('ss_pass_'+row).value;
  if(!pw || pw.indexOf('***') !== -1){ toast('اكتب كلمة المرور الحالية في الخانة أولاً ثم اضغط حفظ للعرض', true); return; }
  var ok = await apiPost('/admin/api/router/psk_cache', {target:curRouter, psk_row:pskRow, pass:pw});
  if(ok) loadRouterStatus(curRouter);
}
function renderVFWANFull(wf){
  window._lastVFWAN = wf;
  var html = '';
  var conns = wf.connections || [];
  if(conns.length){
    html += conns.map(function(c, idx){
      var medLabel = c.medium === 'dsl' ? 'DSL (خط أرضي)' : (c.medium === '3g' ? '3G/USB' : 'Ethernet WAN');
      var stPill = c.live_status === 'Connected'
        ? '<span class="pill-on ltr">● Connected' + (c.live_ip ? ' • ' + escHtml(c.live_ip) : '') + '</span>'
        : '<span class="pill-warn ltr">' + escHtml(c.live_status || (c.enable ? 'Enabled' : 'Disabled')) + '</span>';
      var liveStrip = c.live_ip
        ? '<div class="hint ltr" style="margin:0 0 10px;padding:7px 10px;background:rgba(15,23,42,.55);border-radius:8px">' +
            'IF: <b>' + escHtml(c.live_ifname || '-') + '</b> • IP: <b>' + escHtml(c.live_ip) + '</b> • GW: <b>' + escHtml(c.live_gw || '-') + '</b> • DNS: <b>' + escHtml(c.live_dns1 || '-') + (c.live_dns2 ? ', ' + escHtml(c.live_dns2) : '') + '</b> • MTU: <b>' + escHtml(c.live_mtu || c.mtu) + '</b>' +
          '</div>'
        : '';
      var uPh = c.user_masked ? 'مخفي بـ *** من فودافون — اكتب اليوزر الجديد أو للحفظ' : 'مثال: 78269344@tedata.net.eg';
      var pPh = c.pass_masked ? 'مخفية بـ *** — اتركها فارغة للإبقاء عليها' : 'أدخل كلمة مرور الخط';
      var cacheBtn = (c.user_masked || c.pass_masked)
        ? '<button type="button" class="b-gray" onclick="cacheWANCreds(' + idx + ')" title="يحفظ اليوزر والباسورد للعرض في اللوحة دون تعديل الراوتر">حفظ للعرض فقط</button>'
        : '';
      return '<div class="opt-card">' +
        '<div class="opt-hdr">' +
          '<h4>🌐 اتصال WAN: <span class="ltr">' + escHtml(c.wanc_name || c.wanc_view) + '</span> <span class="pill-pri ltr">' + medLabel + ' • ' + escHtml(c.ppp_view) + '</span> ' + stPill + '</h4>' +
          '<div class="row-btns">' +
            cacheBtn +
            '<button type="button" class="b-blue" onclick="reconnectWANConn(\'' + escJs(c.ppp_view) + '\')">🔄 إعادة ربط PPPoE</button>' +
            '<button type="button" class="b-green" onclick="applyWANConn(' + idx + ')">تطبيق وحفظ فوري (بدون قيود)</button>' +
          '</div>' +
        '</div>' +
        liveStrip +
        '<div class="form-grid">' +
          '<div><label>اسم الاتصال (Connection Name)</label><input id="wan_name_' + idx + '" value="' + escHtml(c.wanc_name) + '" style="direction:ltr"></div>' +
          '<div><label>حجم الحزمة (MTU / MRU)</label><input id="wan_mtu_' + idx + '" type="number" min="1280" max="1500" value="' + escHtml(c.mtu || '1492') + '" style="direction:ltr"></div>' +
          '<div><label>اسم المستخدم (PPPoE Username — بدون قيود فودافون)</label>' +
            '<div class="pw-row">' +
              '<input id="wan_u_' + idx + '" value="' + escHtml(c.username || '') + '" placeholder="' + uPh + '" style="direction:ltr">' +
              '<button type="button" class="pw-btn" onclick="copyText(document.getElementById(\'wan_u_' + idx + '\').value,\'اسم المستخدم\')">📋</button>' +
            '</div>' +
            '<span class="set-desc">يقبل أي شركة (WE / Orange / Etisalat / Vodafone) بدون رسالة رفض الراوتر. اتركه فارغاً للإبقاء على الحالي.</span></div>' +
          '<div><label>كلمة المرور (PPPoE Password)</label>' +
            '<div class="pw-row">' +
              '<input id="wan_p_' + idx + '" type="password" value="' + escHtml(c.password || '') + '" placeholder="' + pPh + '" style="direction:ltr">' +
              '<button type="button" class="pw-btn" onclick="togglePw(\'wan_p_' + idx + '\',this)">👁️</button>' +
              '<button type="button" class="pw-btn" onclick="copyText(document.getElementById(\'wan_p_' + idx + '\').value,\'كلمة المرور\')">📋</button>' +
            '</div>' +
            '<span class="set-desc">اتركها فارغة أو دون تعديل للإبقاء على كلمة مرور الاشتراك الحالية.</span></div>' +
          '<div><label>إصدار البروتوكول (IP Version)</label><select id="wan_ipv_' + idx + '" style="direction:ltr">' +
            '<option value="ipv4" ' + (c.ip_version==='ipv4'?'selected':'') + '>IPv4</option>' +
            '<option value="ipv6" ' + (c.ip_version==='ipv6'?'selected':'') + '>IPv6</option>' +
            '<option value="ipv4v6" ' + (c.ip_version==='ipv4v6'?'selected':'') + '>IPv4/IPv6</option>' +
          '</select></div>' +
          '<div><label>VLAN ID (عند التفعيل: 1–4094)</label><input id="wan_vid_' + idx + '" type="number" min="0" max="4094" value="' + (c.vlan_id || 0) + '" style="direction:ltr"></div>' +
          '<div><label>أولوية VLAN (802.1p: 0–7)</label><input id="wan_vpr_' + idx + '" type="number" min="0" max="7" value="' + (c.vlan_prio || 0) + '" style="direction:ltr"></div>' +
        '</div>' +
        '<div style="margin:8px 0 6px;font-weight:700;color:#7dd3fc;font-size:12.5px">قائمة الخدمات (Service List — تحكم كامل بدون قفل TR069):</div>' +
        '<div class="toggles-grid">' +
          '<div class="tog-item"><label><input type="checkbox" id="wan_s_int_' + idx + '" ' + (c.serv_internet?'checked':'') + '> INTERNET</label></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="wan_s_tr_' + idx + '" ' + (c.serv_tr069?'checked':'') + '> TR069 (إدارة الشركة)</label></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="wan_s_ip_' + idx + '" ' + (c.serv_iptv?'checked':'') + '> IPTV</label></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="wan_s_vp_' + idx + '" ' + (c.serv_voip?'checked':'') + '> VOIP</label></div>' +
        '</div>' +
        '<div class="toggles-grid" style="margin-top:8px">' +
          '<div class="tog-item"><label><input type="checkbox" id="wan_en_' + idx + '" ' + (c.enable?'checked':'') + '> تفعيل الاتصال (Enable)</label></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="wan_nat_' + idx + '" ' + (c.is_nat?'checked':'') + '> تفعيل NAT</label></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="wan_ven_' + idx + '" ' + (c.vlan_enable?'checked':'') + '> تفعيل VLAN</label></div>' +
          '<div class="tog-item"><label><input type="checkbox" id="wan_rec_' + idx + '" checked> إعادة ربط PPPoE فورياً بعد الحفظ</label></div>' +
        '</div>' +
      '</div>';
    }).join('');
  } else {
    html += '<div class="hint">لا توجد اتصالات WANCPPP مسجلة حالياً على راوتر فودافون.</div>';
  }
  if(wf.tr069){
    var tr = wf.tr069;
    html += '<div class="opt-card">' +
      '<div class="opt-hdr">' +
        '<h4>🛡️ حالة TR-069 العامة (MgtServer) ' + (tr.enabled ? '<span class="pill-warn">مفعّل</span>' : '<span class="pill-on">معطّل بأمان ✓</span>') + '</h4>' +
        '<button type="button" class="' + (tr.enabled ? 'b-red' : 'b-gray') + '" onclick="toggleGlobalTR069(' + (!tr.enabled) + ')">' + (tr.enabled ? 'تعطيل TR-069 العام' : 'تفعيل TR-069 العام') + '</button>' +
      '</div>' +
      '<div class="hint ltr" style="margin:0">ACS URL: ' + escHtml(tr.url || '-') + ' • PeriodicInform: ' + (tr.periodic_inform ? 'ON' : 'OFF') + '</div>' +
    '</div>';
  }
  var atms = wf.atm_links || [];
  if(atms.length){
    html += atms.map(function(a){
      return '<div class="opt-card">' +
        '<div class="opt-hdr"><h4>📞 إعدادات ATM (ADSL • ' + escHtml(a.view) + ')</h4>' +
        '<button type="button" class="b-green" onclick="applyATMLink(' + a.row + ')">حفظ ATM (VPI/VCI)</button></div>' +
        '<div class="form-grid">' +
          '<div><label>VPI/VCI (مثال: 0/35)</label><input id="atm_dest_' + a.row + '" value="' + escHtml(a.dest) + '" style="direction:ltr"></div>' +
          '<div><label>Encapsulation</label><select id="atm_enc_' + a.row + '" style="direction:ltr"><option value="1" ' + (a.encap==='1'?'selected':'') + '>LLC</option><option value="0" ' + (a.encap==='0'?'selected':'') + '>VC-MUX</option></select></div>' +
          '<div><label>QoS Class</label><input id="atm_qos_' + a.row + '" value="' + escHtml(a.qos) + '" style="direction:ltr"></div>' +
        '</div>' +
        '<div class="tog-item"><label><input type="checkbox" id="atm_en_' + a.row + '" ' + (a.enable?'checked':'') + '> تفعيل رابط ATM</label></div>' +
      '</div>';
    }).join('');
  }
  html += '<div class="hint" style="margin:6px 0 10px">💡 أي تعديل من هنا يُكتب مباشرة في ذاكرة وفلاش ZTE ويظهر لحظياً في صفحة الراوتر (10.0.0.1) بدون قيود فودافون. لو أردت إنشاء اتصال DSL جديد من الصفر لأول مرة، أنشئه في صفحة الراوتر بالاسم الافتراضي <span class="ltr">internet@vodafone.com</span> ثم افتح هنا لتعديل اليوزر وإلغاء <span class="ltr">TR069</span> فوراً.</div>';
  return html;
}
async function applyWANConn(idx){
  var wf = window._lastVFWAN;
  if(!wf || !wf.connections || !wf.connections[idx]) return;
  var c = wf.connections[idx];
  var name = document.getElementById('wan_name_' + idx).value.trim();
  var mtu = parseInt(document.getElementById('wan_mtu_' + idx).value, 10) || 1492;
  var u = document.getElementById('wan_u_' + idx).value.trim();
  var pw = document.getElementById('wan_p_' + idx).value;
  var ipv = document.getElementById('wan_ipv_' + idx).value;
  var ven = document.getElementById('wan_ven_' + idx).checked;
  var vid = parseInt(document.getElementById('wan_vid_' + idx).value, 10) || 0;
  var vpr = parseInt(document.getElementById('wan_vpr_' + idx).value, 10) || 0;
  var sInt = document.getElementById('wan_s_int_' + idx).checked;
  var sTr = document.getElementById('wan_s_tr_' + idx).checked;
  var sIp = document.getElementById('wan_s_ip_' + idx).checked;
  var sVp = document.getElementById('wan_s_vp_' + idx).checked;
  var en = document.getElementById('wan_en_' + idx).checked;
  var nat = document.getElementById('wan_nat_' + idx).checked;
  var rec = document.getElementById('wan_rec_' + idx).checked;
  if(!sInt && !sTr && !sIp && !sVp){ toast('اختر خدمة واحدة على الأقل في Service List', true); return; }
  if(!confirm('تأكيد حفظ وتطبيق إعدادات اتصال WAN (' + name + ') على فودافون؟')) return;
  toast('جارٍ حفظ وتطبيق إعدادات WAN على فودافون...', false);
  var ok = await apiPost('/admin/api/router/wan_apply', {
    mode:'update_ppp', wanc_row:c.wanc_row, ppp_row:c.ppp_row, ppp_view:c.ppp_view,
    ip_row:c.ip_row, eth_row:c.eth_row, eth_view:c.eth_view, vlan_row:c.vlan_row,
    wanc_name:name, enable:en, username:u, password:pw, mtu:mtu, ip_version:ipv,
    is_nat:nat, serv_internet:sInt, serv_tr069:sTr, serv_voip:sVp, serv_iptv:sIp,
    vlan_enable:ven, vlan_id:vid, vlan_prio:vpr, reconnect:rec
  }, {skipOverview: true});
  if(ok) setTimeout(function(){ loadRouterStatus(curRouter); }, rec ? 2500 : 600);
}
async function cacheWANCreds(idx){
  var wf = window._lastVFWAN;
  if(!wf || !wf.connections || !wf.connections[idx]) return;
  var c = wf.connections[idx];
  var u = document.getElementById('wan_u_' + idx).value.trim();
  var pw = document.getElementById('wan_p_' + idx).value;
  if((!u || u.indexOf('***') !== -1) && (!pw || pw.indexOf('***') !== -1)){
    toast('اكتب اسم المستخدم أو كلمة المرور في الخانة أولاً ثم اضغط حفظ للعرض', true); return;
  }
  var ok = await apiPost('/admin/api/router/wan_cache', {ppp_row:c.ppp_row, username:u, password:pw}, {skipOverview: true});
  if(ok) loadRouterStatus(curRouter);
}
async function reconnectWANConn(pppView){
  if(!confirm('إعادة ربط اتصال PPPoE (' + pppView + ') الآن؟ سينقطع الإنترنت ~10 ثوانٍ فقط.')) return;
  toast('جارٍ إعادة ربط PPPoE...', false);
  var ok = await apiPost('/admin/api/router/wan_apply', {mode:'reconnect_ppp', ppp_view:pppView}, {skipOverview: true});
  if(ok) setTimeout(function(){ loadRouterStatus(curRouter); }, 4000);
}
async function toggleGlobalTR069(enable){
  if(!confirm('تأكيد ' + (enable ? 'تفعيل' : 'تعطيل') + ' خدمة TR-069 العامة (MgtServer) على فودافون؟')) return;
  var ok = await apiPost('/admin/api/router/wan_apply', {mode:'toggle_tr069', tr069_enable:!!enable}, {skipOverview: true});
  if(ok) loadRouterStatus(curRouter);
}
async function applyATMLink(row){
  var dest = document.getElementById('atm_dest_' + row).value.trim();
  var enc = document.getElementById('atm_enc_' + row).value;
  var qos = document.getElementById('atm_qos_' + row).value.trim();
  var en = document.getElementById('atm_en_' + row).checked;
  if(!confirm('تأكيد حفظ إعدادات ATM (' + dest + ')؟')) return;
  var ok = await apiPost('/admin/api/router/wan_apply', {mode:'update_atm', atm_row:row, atm_dest:dest, atm_encap:enc, atm_qos:qos, atm_enable:en}, {skipOverview: true});
  if(ok) loadRouterStatus(curRouter);
}
async function smartReboot(target){
  var labels = {vf:'راوتر فودافون فقط (H1601P)', we:'راوتر WE فقط (F670L)', both:'الراوترين معاً (WE ثم فودافون)'};
  if(!confirm('تأكيد إعادة تشغيل ' + (labels[target] || target) + '؟ سيتم حفظ جميع أرصدة المشتركين تلقائياً قبل التنفيذ.')) return;
  if(target === 'both' && !confirm('تأكيد نهائي: سيُعاد تشغيل راوتر WE وراوتر فودافون معاً وسينقطع الإنترنت والشبكة لمدة دقيقة تقريباً. متابعة؟')) return;
  if(target === 'we'){
    toast('جارٍ حفظ الأرصدة وإرسال أمر إعادة تشغيل راوتر WE...', false);
    await apiPost('/admin/api/router/reboot', {target:'we'}, {skipOverview: true});
    return;
  }
  var modal = document.getElementById('rebootmodal');
  var msgEl = document.getElementById('rb_modal_msg');
  var timEl = document.getElementById('rb_modal_timer');
  var clsBtn = document.getElementById('rb_modal_close');
  var spin = document.getElementById('rb_modal_spin');
  document.getElementById('rb_modal_title').textContent = target === 'both' ? '🔁 جاري إعادة تشغيل الراوترين معاً...' : '🔄 جاري إعادة تشغيل راوتر فودافون...';
  msgEl.textContent = 'جاري حفظ الأرصدة وتأكيد أمر إعادة التشغيل...';
  clsBtn.style.display = 'none';
  spin.style.display = '';
  modal.style.display = 'flex';
  var startTs = Date.now();
  var ok = await apiPost('/admin/api/router/reboot', {target:target}, {skipOverview: true});
  if(!ok){
    spin.style.display = 'none';
    msgEl.textContent = '❌ تعذر تنفيذ إعادة التشغيل — لم يتم إطفاء الراوتر.';
    clsBtn.style.display = 'inline-block';
    return;
  }
  msgEl.textContent = (ok.ok || 'تم إرسال أمر إعادة التشغيل') + ' — في انتظار عودة البورتال تلقائياً...';
  var rbPollInFlight = false;
  var rbPoll = setInterval(async function(){
    var sec = Math.floor((Date.now() - startTs) / 1000);
    timEl.textContent = 'Elapsed: ' + sec + 's';
    if(sec < 14) return;
    if(sec > 180){
      clearInterval(rbPoll);
      spin.style.display = 'none';
      msgEl.textContent = '⚠️ انتهت مهلة الانتظار — تأكد من اتصال الواي فاي وأعد تحديث الصفحة.';
      clsBtn.style.display = 'inline-block';
      return;
    }
    if(rbPollInFlight) return;
    rbPollInFlight = true;
    try{
      var r = await fetch('/admin/api/overview', {cache:'no-store'});
      if(r.ok || r.status === 401){
        clearInterval(rbPoll);
        msgEl.textContent = '✅ عاد الراوتر للعمل بنجاح! جاري تحديث اللوحة...';
        setTimeout(function(){ window.location.reload(); }, 1000);
      }
    }catch(e){} finally { rbPollInFlight = false; }
  }, 2500);
}
function renderRouterServicesPanel(svcs){
  var el = document.getElementById('r_services_panel');
  if(!el) return;
  if(!svcs || !Object.keys(svcs).length){ el.style.display = 'none'; el.innerHTML = ''; return; }
  var defs = [
    {k:'ftp',           lbl:'خادم FTP (vsftpd)',      desc:'نقل الملفات عبر الشبكة المحلية'},
    {k:'ftp_anon',      lbl:'دخول FTP مجهول',         desc:'يُنصح بإيقافه لأمان الشبكة'},
    {k:'upnp',          lbl:'خدمة UPnP IGD',          desc:'فتح البورتات تلقائياً للألعاب والتطبيقات'},
    {k:'dms',           lbl:'خادم الوسائط DMS/DLNA',  desc:'مشاركة الوسائط على الشبكة المحلية'},
    {k:'samba',         lbl:'مشاركة الملفات Samba',   desc:'مشاركة ملفات الفلاشة عبر SMB'},
    {k:'nat_fullcone',  lbl:'FullCone NAT (ألعاب)',   desc:'تسهيل اتصال الألعاب والـ P2P (NAT Type 1/2)'},
    {k:'anti_arp_mitm', lbl:'حماية Anti-ARP-MITM',    desc:'منع هجمات انتحال الـ ARP على الشبكة'},
    {k:'anti_dos',      lbl:'حماية Anti-DoS',         desc:'الحماية من هجمات إغراق الحزم'}
  ];
  var cards = '';
  defs.forEach(function(it){
    if(typeof svcs[it.k] !== 'boolean') return;
    var on = svcs[it.k];
    var pill = on ? '<span class="pill-on">مفعّل (ON)</span>' : '<span class="pill-off">متوقف (OFF)</span>';
    var btnCls = on ? 'b-red' : 'b-green';
    var btnTxt = on ? 'إيقاف' : 'تفعيل';
    cards += '<div class="hw-card" style="display:flex;flex-direction:column;justify-content:space-between;gap:8px">' +
      '<div><div class="hk">' + escHtml(it.lbl) + '</div><div class="hv">' + pill + '</div><div class="hs">' + escHtml(it.desc) + '</div></div>' +
      '<button type="button" class="' + btnCls + '" style="width:100%" onclick="toggleRouterService(\'' + it.k + '\',' + (!on) + ',\'' + escJs(it.lbl) + '\')">' + btnTxt + '</button>' +
    '</div>';
  });
  if(!cards){ el.style.display = 'none'; el.innerHTML = ''; return; }
  el.style.display = 'block';
  el.innerHTML = '<div class="opt-card"><div class="opt-hdr"><h4>🛡️ الخدمات والأمان (متزامن مع صفحة الويب الرسمية)</h4></div><div class="hw-grid">' + cards + '</div></div>';
}
async function toggleRouterService(svc, enable, label){
  var act = enable ? 'تفعيل' : 'إيقاف';
  if(!confirm(act + ' «' + label + '» على راوتر ' + (curRouter === 'we' ? 'WE' : 'فودافون') + ' وحفظه في قاعدة البيانات؟')) return;
  toast('جارٍ ' + act + ' ' + label + '...', false);
  var res = await apiPost('/admin/api/router/apply', {target:curRouter, action:'service_toggle', service:svc, enable:!!enable, save:true}, {skipOverview:true});
  if(res && res.ok){
    toast((res.verified ? '✅ تم التطبيق والتحقق العكسي بنجاح: ' : '⚠️ تم الحفظ (قد يتطلب إعادة تشغيل): ') + label, false);
    loadRouterStatus(curRouter);
  }
}
async function livePPPReconnect(ifId){
  if(!confirm('إعادة ربط اتصال PPPoE الحي (' + ifId + ') الآن؟ سينقطع الإنترنت ~10 ثوانٍ فقط.')) return;
  toast('جارٍ إعادة ربط PPPoE الحي...', false);
  var res = await apiPost('/admin/api/router/apply', {target:curRouter, action:'ppp_reconnect', ifname:ifId, mode:'reconnect'}, {skipOverview:true});
  if(res && res.ok){
    toast('✅ تم إرسال أمر إعادة ربط PPPoE بنجاح', false);
    setTimeout(function(){ loadRouterStatus(curRouter); }, 3000);
  }
}
function applyPPPoE(row){
  var uVal = document.getElementById('pp_u').value.trim();
  var upds = [
    {table:'PPPIF', row:row, key:'Enable', val:document.getElementById('pp_en').checked ? '1' : '0'},
    {table:'PPPIF', row:row, key:'MaxMRUSize', val:document.getElementById('pp_mru').value.trim()}
  ];
  if(uVal && uVal.indexOf('***') === -1){
    upds.push({table:'PPPIF', row:row, key:'Username', val:uVal});
  }
  var pw = document.getElementById('pp_p').value;
  if(pw && pw.indexOf('***') === -1){
    upds.push({table:'PPPIF', row:row, key:'Password', val:pw});
  }
  applyBatch(upds, 'إعدادات PPPoE', false);
}
function applyDSL(row){
  applyBatch([
    {table:'DSLLine', row:row, key:'Enable', val:document.getElementById('ds_en').checked ? '1' : '0'},
    {table:'DSLLine', row:row, key:'BitSwapEnable', val:document.getElementById('ds_bs').checked ? '1' : '0'},
    {table:'DSLLine', row:row, key:'SRAEnable', val:document.getElementById('ds_sra').checked ? '1' : '0'},
    {table:'DSLLine', row:row, key:'GINPDSEnable', val:document.getElementById('ds_gds').checked ? '1' : '0'},
    {table:'DSLLine', row:row, key:'GINPUSEnable', val:document.getElementById('ds_gus').checked ? '1' : '0'},
    {table:'DSLLine', row:row, key:'VectorEnable', val:document.getElementById('ds_vec').checked ? '1' : '0'}
  ], 'إعدادات خط DSL', false);
}
function applyDBSingle(tbl, row, key, iid){
  var val = document.getElementById(iid).value;
  var expert = document.getElementById('db_expert_chk').checked;
  var isCrit = !!CRITICAL_TABLES[tbl.toLowerCase()] || getDictEntry(tbl, key).lvl === 'red';
  applyBatch([{table:tbl, row:row, key:key, val:val}], tbl + '[' + row + '].' + key, isCrit && expert);
}
async function backupRouter(target){
  toast('جارٍ تصدير ملف الكونفيج إلى الفلاشة...', false);
  var ok = await apiPost('/admin/api/router/backup', {target: target});
  if(ok){
    toast('تم حفظ النسخة على الفلاشة: ' + (ok.name || 'OK') + ' (' + (ok.size || 0) + ' B)', false);
    loadBackupsList();
  }
}
async function loadBackupsList(){
  var target = curRouter;
  var seq = ++backupsReqSeq;
  var prefix = getRouterCaps(target).backupPrefix;
  try{
    var r = await fetch('/admin/api/router/backups', {cache:'no-store'});
    if(seq !== backupsReqSeq || target !== curRouter) return;
    if(!r.ok) return;
    var d = await r.json();
    if(seq !== backupsReqSeq || target !== curRouter) return;
    if(!d.ok) return;
    var list = (d.files || []).filter(function(f){
      return String(f.name || '').toLowerCase().indexOf(prefix) === 0;
    });
    var emptyLabel = (target === 'we')
      ? 'لا توجد نسخ احتياطية لراوتر WE (F670L) على الفلاشة بعد'
      : 'لا توجد نسخ احتياطية لراوتر فودافون (H1601P V9) على الفلاشة بعد';
    document.getElementById('tb_backups').innerHTML = list.map(function(f){
      return '<tr><td class="ltr" style="font-weight:700">' + escHtml(f.name) + '</td>' +
        '<td class="ltr">' + (f.size/1024).toFixed(1) + ' KB</td>' +
        '<td><a class="btn b-blue" href="/admin/api/router/backup/download?name=' + encodeURIComponent(f.name) + '">تحميل الملف</a></td></tr>';
    }).join('') || '<tr><td colspan="3" style="color:#64748b;padding:14px">' + emptyLabel + '</td></tr>';
  }catch(e){}
}

applyRouterIsolation(curRouter);
loadOverview();
setInterval(function(){
  loadOverview();
  if(curTab === 't_events') loadEvents();
}, 3500);
// --- v7.5 Event Log Max RAM Preset & Isolated Vouchers Manager (User Manager Style) ---
function escVCode(s){
  return String(s == null ? '' : s).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

async function blockMACAction(act, mac, devName){
  mac = String(mac || '').trim();
  if(!mac){ toast('أدخل عنوان MAC صحيح أولاً', true); return; }
  var lbl = devName ? (devName + ' (' + mac + ')') : mac;
  if(act === 'add'){
    if(!confirm('تأكيد حظر الجهاز ' + lbl + ' نهائياً وفصله من الشبكة ومنع دخوله؟')) return;
  } else {
    if(!confirm('فك حظر الجهاز ' + lbl + ' والسماح له بالاتصال مرة أخرى؟')) return;
  }
  var ok = await apiPost('/admin/api/block', {action: act, mac: mac});
  if(ok){
    var inp = document.getElementById('new_block_mac');
    if(inp && act === 'add') inp.value = '';
    loadOverview(true);
  }
}

function setEventMaxRAMPreset(n){
  var el = document.getElementById('set_ev_max_ram');
  if(el) el.value = n;
  var el2 = document.getElementById('ev_max_ram');
  if(el2) el2.value = n;
  toast('تم ضبط حد سجل الرام إلى ' + n + ' — اضغط «حفظ الإعدادات» للتطبيق الفوري', false);
}

var vouchersListCache = [];
var selectedVoucherCodes = {};

function toggleVoucherGen(){
  var box = document.getElementById('v_gen_box');
  if(!box) return;
  box.style.display = (box.style.display === 'none') ? '' : 'none';
}

function toggleVoucherPassLen(){
  var m = document.getElementById('vg_passmode').value;
  var w = document.getElementById('vg_passlen_wrap');
  if(w) w.style.display = (m === 'random') ? '' : 'none';
}

function toggleVoucherQuotaVal(){
  var u = document.getElementById('vg_qunit').value;
  var inp = document.getElementById('vg_qval');
  if(!inp) return;
  if(u === 'unlimited'){
    inp.value = '0';
    inp.disabled = true;
  } else {
    inp.disabled = false;
    if(parseFloat(inp.value) <= 0) inp.value = (u === 'mb') ? '500' : '1';
  }
}

function setVoucherPreset(qVal, qUnit, d, h, m, dl, ul){
  document.getElementById('vg_qunit').value = qUnit;
  toggleVoucherQuotaVal();
  if(qUnit !== 'unlimited') document.getElementById('vg_qval').value = qVal;
  document.getElementById('vg_days').value = d;
  document.getElementById('vg_hrs').value = h;
  document.getElementById('vg_mins').value = m;
  document.getElementById('vg_dl').value = dl;
  document.getElementById('vg_ul').value = ul;
  toast('تم تعبئة الباقة السريعة — حدد العدد واضغط «توليد وحفظ الكروت»', false);
}

function updateVoucherSelectionBadge(){
  var cnt = 0;
  for(var k in selectedVoucherCodes){
    if(Object.prototype.hasOwnProperty.call(selectedVoucherCodes, k) && selectedVoucherCodes[k]) cnt++;
  }
  var b = document.getElementById('v_sel_badge');
  if(b) b.textContent = 'المحدد: ' + cnt + ' كرت';
}

function getFilteredVouchers(){
  var q = (document.getElementById('vf_search') ? document.getElementById('vf_search').value : '').trim().toLowerCase();
  var b = document.getElementById('vf_batch') ? document.getElementById('vf_batch').value : 'all';
  var st = document.getElementById('vf_status') ? document.getElementById('vf_status').value : 'all';
  return vouchersListCache.filter(function(v){
    if(b !== 'all' && (v.batch || '') !== b) return false;
    if(st !== 'all' && v.status !== st) return false;
    if(q){
      var hay = ((v.code || '') + ' ' + (v.batch || '') + ' ' + (v.password || '')).toLowerCase();
      if(hay.indexOf(q) < 0) return false;
    }
    return true;
  });
}

function toggleVoucherRowChk(code, checked){
  if(checked) selectedVoucherCodes[code] = true;
  else delete selectedVoucherCodes[code];
  updateVoucherSelectionBadge();
}

function toggleVisibleVouchersChk(checked){
  var lim = parseInt((document.getElementById('vf_limit') ? document.getElementById('vf_limit').value : '100'), 10) || 0;
  var filtered = getFilteredVouchers();
  var slice = (lim > 0 && filtered.length > lim) ? filtered.slice(0, lim) : filtered;
  slice.forEach(function(v){
    if(checked) selectedVoucherCodes[v.code] = true;
    else delete selectedVoucherCodes[v.code];
  });
  renderVouchersTable();
}

function selectAllFilteredVouchers(checked){
  var filtered = getFilteredVouchers();
  if(!checked){
    selectedVoucherCodes = {};
  } else {
    filtered.forEach(function(v){ selectedVoucherCodes[v.code] = true; });
  }
  renderVouchersTable();
}

function getSelectedVoucherList(){
  var arr = [];
  for(var k in selectedVoucherCodes){
    if(Object.prototype.hasOwnProperty.call(selectedVoucherCodes, k) && selectedVoucherCodes[k]) arr.push(k);
  }
  return arr;
}

async function loadVouchers(){
  try{
    var r = await fetch('/admin/api/vouchers', {cache:'no-store'});
    if(r.status === 401){ window.location.href='/admin/login'; return; }
    var d = await r.json();
    if(!d.ok) return;
    vouchersListCache = d.vouchers || [];

    var validMap = {};
    vouchersListCache.forEach(function(v){ validMap[v.code] = true; });
    for(var k in selectedVoucherCodes){
      if(!validMap[k]) delete selectedVoucherCodes[k];
    }

    var elTot = document.getElementById('vst_tot');
    if(elTot) elTot.textContent = d.total || 0;
    var elUn = document.getElementById('vst_unused');
    if(elUn) elUn.textContent = d.unused || 0;
    var elOn = document.getElementById('vst_online');
    if(elOn) elOn.textContent = d.online || 0;
    var elAc = document.getElementById('vst_active');
    if(elAc) elAc.textContent = d.active || 0;
    var elDi = document.getElementById('vst_dis');
    if(elDi) elDi.textContent = d.disabled || 0;
    var elFi = document.getElementById('vst_file');
    if(elFi) elFi.textContent = (d.file || 'vouchers.json') + ' (v' + (d.version || 0) + ')';
    var vTabCnt = document.getElementById('tab_v_cnt');
    if(vTabCnt) vTabCnt.textContent = d.total || 0;

    var bSel = document.getElementById('vf_batch');
    if(bSel){
      var prevB = bSel.value || 'all';
      var opts = '<option value="all">كل المجموعات (' + (d.total || 0) + ')</option>';
      (d.batches || []).forEach(function(b){
        opts += '<option value="' + escHtml(b.name) + '">' + escHtml(b.name) + ' (' + b.count + ')</option>';
      });
      bSel.innerHTML = opts;
      bSel.value = prevB;
      if(bSel.value !== prevB) bSel.value = 'all';
    }
    renderVouchersTable();
  }catch(e){}
}

function renderVouchersTable(){
  var tb = document.getElementById('vouchers_tb');
  if(!tb) return;
  var filtered = getFilteredVouchers();
  var lim = parseInt((document.getElementById('vf_limit') ? document.getElementById('vf_limit').value : '100'), 10) || 0;
  var visible = (lim > 0 && filtered.length > lim) ? filtered.slice(0, lim) : filtered;

  var allVisChecked = visible.length > 0;
  visible.forEach(function(v){ if(!selectedVoucherCodes[v.code]) allVisChecked = false; });
  var chkAll = document.getElementById('v_chk_all');
  if(chkAll) chkAll.checked = allVisChecked;
  updateVoucherSelectionBadge();

  if(!visible.length){
    tb.innerHTML = '<tr><td colspan="9" style="color:#64748b;padding:18px">لا توجد كروت مطابقة — استخدم مولّد الكروت بالأعلى لإنشاء دفعة جديدة</td></tr>';
    return;
  }

  var html = visible.map(function(v){
    var isSel = !!selectedVoucherCodes[v.code];
    var safeC = escVCode(v.code);
    var stBadge = '<span class="pill-pri">جاهز</span>';
    if(v.status === 'online') stBadge = '<span class="pill-on">متصل (' + v.online + ')</span>';
    else if(v.status === 'active') stBadge = '<span class="pill-warn">مستخدم (أوفلاين)</span>';
    else if(v.status === 'disabled') stBadge = '<span class="pill-err">معطّل</span>';
    else if(v.status === 'expired') stBadge = '<span class="pill-err">منتهي الوقت</span>';
    else if(v.status === 'exhausted') stBadge = '<span class="pill-err">نفدت الكوتة</span>';

    var pwLine = v.password
      ? '<div class="sub-line ltr" style="color:#94a3b8;font-size:11px">Pass: <b>' + escHtml(v.password) + '</b></div>'
      : '<div class="sub-line" style="color:#38bdf8;font-size:11px">كود فقط (بدون باسورد)</div>';

    var quotaCell = v.unlimited_data
      ? '<span class="pill-pur">مفتوح ∞</span><div class="ltr" style="font-size:11px;color:#94a3b8">مستهلك: ' + escHtml(v.used_exact) + '</div>'
      : '<div class="ltr" style="font-size:12px"><b>' + escHtml(v.used_exact) + '</b> / ' + escHtml(v.total_exact) + '</div>' +
        '<div class="bar" style="margin:3px 0"><div class="fill ' + (v.percent>=100?'full':(v.percent>=85?'warn':'')) + '" style="width:' + v.percent + '%"></div></div>' +
        '<div class="ltr" style="font-size:11px;color:#7dd3fc">متبقي: ' + escHtml(v.rem_exact) + '</div>';

    var expCell = '<span class="pill-off">' + escHtml(v.expiry_rem_str || 'مفتوحة') + '</span>';
    if(v.expiry_date_str){
      expCell = '<div style="font-size:12px;color:#fcd34d">' + escHtml(v.expiry_rem_str) + '</div><div class="ltr" style="font-size:11px;color:#94a3b8">' + escHtml(v.expiry_date_str) + '</div>';
    }

    var flags = [];
    flags.push('<span class="pill-off">' + (v.shared_users || 1) + ' جهاز</span>');
    if(v.auto_delete) flags.push('<span class="pill-on" title="حذف تلقائي عند الانتهاء">حذف تلقائي</span>');
    if(v.vpn_lock) flags.push('<span class="pill-pur">VPN-PS</span>');

    var toggleAct = v.disabled ? 'false' : 'true';
    var toggleLbl = v.disabled ? '▶️' : '⏸️';
    var toggleTitle = v.disabled ? 'تفعيل الكرت' : 'تعطيل الكرت';

    return '<tr>' +
      '<td><input type="checkbox" ' + (isSel ? 'checked' : '') + ' onchange="toggleVoucherRowChk(\'' + safeC + '\',this.checked)" style="width:16px;height:16px"></td>' +
      '<td><b class="ltr" style="font-family:Consolas,monospace;font-size:14px;color:#fff">' + escHtml(v.code) + '</b>' + pwLine + '</td>' +
      '<td><span class="pill-off ltr">' + escHtml(v.batch || '-') + '</span><div class="ltr" style="font-size:10px;color:#64748b">' + escHtml(v.created_at_str || '') + '</div></td>' +
      '<td>' + stBadge + '</td>' +
      '<td>' + quotaCell + '</td>' +
      '<td class="ltr" style="font-size:12px">' + escHtml(v.speed_limit_str || 'مفتوحة') + '</td>' +
      '<td>' + expCell + '</td>' +
      '<td style="white-space:normal">' + flags.join(' ') + '</td>' +
      '<td class="row-btns">' +
        '<button type="button" class="b-gray" title="نسخ الكود" onclick="copyTextRaw(\'' + safeC + '\')">📋</button>' +
        '<button type="button" class="b-amber" title="' + toggleTitle + '" onclick="voucherSingleAction(\'toggle_selected\',\'' + safeC + '\',' + toggleAct + ')">' + toggleLbl + '</button>' +
        (v.online > 0 ? '<button type="button" class="b-gray" title="فصل المتصل" onclick="voucherSingleAction(\'kick_selected\',\'' + safeC + '\')">⏏️</button>' : '') +
        '<button type="button" class="b-red" title="حذف الكرت نهائياً" onclick="voucherSingleAction(\'delete_selected\',\'' + safeC + '\')">🗑️</button>' +
      '</td></tr>';
  }).join('');

  if(filtered.length > visible.length){
    html += '<tr><td colspan="9" style="color:#fbbf24;padding:10px">يتم عرض أول ' + visible.length + ' كرت من إجمالي ' + filtered.length + ' — غيّر «عدد الصفوف بالعرض» لإظهار الكل (زر «تحديد كل المطابق» يحدد الـ ' + filtered.length + ' كرت بالكامل).</td></tr>';
  }
  tb.innerHTML = html;
}

function copyTextRaw(txt){
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(txt).then(function(){ toast('تم النسخ: ' + txt, false); });
  } else {
    var ta = document.createElement('textarea');
    ta.value = txt; document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); document.body.removeChild(ta);
    toast('تم النسخ: ' + txt, false);
  }
}

async function generateVouchers(){
  var cnt = parseInt(document.getElementById('vg_count').value, 10);
  if(isNaN(cnt) || cnt < 1 || cnt > 1000){
    toast('عدد الكروت يجب أن يكون بين 1 و 1000 كرت', true);
    return;
  }
  var qUnit = document.getElementById('vg_qunit').value;
  var qVal = (qUnit === 'unlimited') ? 0 : (parseFloat(document.getElementById('vg_qval').value) || 0);
  var dDays = parseInt(document.getElementById('vg_days').value, 10) || 0;
  var dHrs = parseInt(document.getElementById('vg_hrs').value, 10) || 0;
  var dMins = parseInt(document.getElementById('vg_mins').value, 10) || 0;
  if(qVal <= 0 && dDays <= 0 && dHrs <= 0 && dMins <= 0){
    toast('حدد كوتة (ميجا/جيجا) أو مدة زمنية (أيام/ساعات/دقائق) على الأقل', true);
    return;
  }
  var payload = {
    count: cnt,
    batch: document.getElementById('vg_batch').value.trim(),
    prefix: document.getElementById('vg_prefix').value.trim(),
    code_len: parseInt(document.getElementById('vg_len').value, 10) || 6,
    charset: document.getElementById('vg_charset').value,
    pass_mode: document.getElementById('vg_passmode').value,
    pass_len: parseInt(document.getElementById('vg_passlen').value, 10) || 4,
    quota_value: qVal,
    quota_unit: qUnit,
    duration_days: dDays,
    duration_hours: dHrs,
    duration_minutes: dMins,
    start_on_first_login: document.getElementById('vg_start_first').checked,
    down_mbps: parseFloat(document.getElementById('vg_dl').value) || 0,
    up_mbps: parseFloat(document.getElementById('vg_ul').value) || 0,
    shared_users: parseInt(document.getElementById('vg_shared').value, 10) || 1,
    vpn_lock: document.getElementById('vg_vpn').checked,
    auto_delete: document.getElementById('vg_autodel').checked
  };
  var ok = await apiPost('/admin/api/vouchers/generate', payload);
  if(ok){
    loadVouchers();
    loadOverview(true);
  }
}

async function voucherSingleAction(action, code, disabledVal){
  if(action === 'delete_selected'){
    if(!confirm('حذف الكرت ' + code + ' نهائياً وفصل أي جهاز متصل عليه؟')) return;
  }
  var ok = await apiPost('/admin/api/vouchers/action', {
    action: action,
    codes: [code],
    disabled: !!disabledVal
  });
  if(ok){
    if(action === 'delete_selected') delete selectedVoucherCodes[code];
    loadVouchers();
    loadOverview(true);
  }
}

async function voucherBulkAction(action, disabledVal){
  var codes = getSelectedVoucherList();
  var batch = document.getElementById('vf_batch') ? document.getElementById('vf_batch').value : 'all';

  if(action === 'delete_selected' || action === 'toggle_selected' || action === 'kick_selected'){
    if(!codes.length){
      toast('حدد كرت واحد على الأقل أولاً', true);
      return;
    }
    if(action === 'delete_selected' && !confirm('تأكيد حذف ' + codes.length + ' كرت محدد نهائياً وفصل أي أجهزة متصلة عليها؟')) return;
  } else if(action === 'delete_batch'){
    if(!batch || batch === 'all'){
      toast('اختر المجموعة (Batch) من القائمة أولاً', true);
      return;
    }
    if(!confirm('تأكيد حذف جميع كروت المجموعة "' + batch + '" نهائياً؟')) return;
  } else if(action === 'delete_unused'){
    if(!confirm('تأكيد حذف جميع الكروت غير المستخدمة نهائياً؟')) return;
  } else if(action === 'delete_all'){
    if(!vouchersListCache.length){
      toast('لا توجد كروت لحذفها', true);
      return;
    }
    if(!confirm('⚠️ تحذير: سيتم حذف جميع الكروت بالكامل (' + vouchersListCache.length + ' كرت) وفصل الأجهزة المتصلة عليها! متابعة؟')) return;
    if(!confirm('تأكيد نهائي: حذف كل الكروت من ملف vouchers.json؟')) return;
  }

  var ok = await apiPost('/admin/api/vouchers/action', {
    action: action,
    codes: codes,
    batch: (batch === 'all' ? '' : batch),
    disabled: !!disabledVal
  });
  if(ok){
    if(action === 'delete_selected' || action === 'delete_all' || action === 'delete_batch' || action === 'delete_unused'){
      selectedVoucherCodes = {};
    }
    loadVouchers();
    loadOverview(true);
  }
}

function copyVoucherCodes(){
  var sel = getSelectedVoucherList();
  var source = sel.length
    ? vouchersListCache.filter(function(v){ return !!selectedVoucherCodes[v.code]; })
    : getFilteredVouchers();
  if(!source.length){
    toast('لا توجد كروت للنسخ', true);
    return;
  }
  var lines = source.map(function(v){
    return v.password ? (v.code + ' | Pass: ' + v.password + ' | ' + v.total_exact + ' | ' + v.duration_label) : (v.code + ' | ' + v.total_exact + ' | ' + v.duration_label);
  });
  copyTextRaw(lines.join('\n'));
}

function printVouchers(){
  var sel = getSelectedVoucherList();
  var source = sel.length
    ? vouchersListCache.filter(function(v){ return !!selectedVoucherCodes[v.code]; })
    : getFilteredVouchers();
  if(!source.length){
    toast('لا توجد كروت للطباعة', true);
    return;
  }
  var brand = (document.getElementById('set_brand') && document.getElementById('set_brand').value) ? document.getElementById('set_brand').value : 'DOCARA WI-FI';
  var win = window.open('', '_blank', 'width=960,height=720');
  if(!win){
    toast('المتصفح منع نافذة الطباعة — اسمح بالـ Popups ثم أعد المحاولة', true);
    return;
  }
  var cards = source.map(function(v){
    var pwHtml = v.password ? ('<div class="v-pw">كلمة المرور: <b>' + escHtml(v.password) + '</b></div>') : '<div class="v-pw">الدخول بالكود فقط</div>';
    return '<div class="vcard">' +
      '<div class="vhdr">' + escHtml(brand) + '</div>' +
      '<div class="vcode">' + escHtml(v.code) + '</div>' +
      pwHtml +
      '<div class="vmeta">' +
        '<span>الباقة: <b>' + escHtml(v.total_exact) + '</b></span>' +
        '<span>المدة: <b>' + escHtml(v.duration_label) + '</b></span>' +
        '<span>السرعة: <b>' + escHtml(v.speed_limit_str || 'مفتوحة') + '</b></span>' +
      '</div>' +
      (v.batch ? '<div class="vbatch">' + escHtml(v.batch) + '</div>' : '') +
    '</div>';
  }).join('');
  win.document.write('<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>طباعة كروت ' + escHtml(brand) + '</title>' +
    '<style>body{font-family:Segoe UI,Tahoma,sans-serif;margin:14px;color:#0f172a;background:#fff}' +
    '.bar{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;padding-bottom:8px;border-bottom:1px solid #cbd5e1}' +
    '.btn{background:#0284c7;color:#fff;border:0;padding:8px 16px;border-radius:6px;cursor:pointer;font-weight:700}' +
    '.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}' +
    '.vcard{border:1.5px dashed #334155;border-radius:8px;padding:10px;text-align:center;page-break-inside:avoid;break-inside:avoid}' +
    '.vhdr{font-size:12px;font-weight:700;color:#0369a1;margin-bottom:4px}' +
    '.vcode{font-family:Consolas,monospace;font-size:20px;font-weight:800;letter-spacing:1.5px;direction:ltr;background:#f1f5f9;padding:6px;border-radius:5px;margin:4px 0}' +
    '.v-pw{font-size:12px;color:#334155;margin-bottom:5px}' +
    '.vmeta{font-size:11px;color:#475569;display:flex;flex-direction:column;gap:2px}' +
    '.vbatch{font-size:10px;color:#64748b;margin-top:5px;border-top:1px solid #e2e8f0;padding-top:3px}' +
    '@media print{.bar{display:none}body{margin:6px}}</style></head><body>' +
    '<div class="bar"><b>🎟️ طباعة كروت ' + escHtml(brand) + ' (' + source.length + ' كرت)</b><button class="btn" onclick="window.print()">🖨️ طباعة الآن</button></div>' +
    '<div class="grid">' + cards + '</div></body></html>');
  win.document.close();
}
</script></body></html>`
