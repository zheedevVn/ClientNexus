use crate::config::{is_admin_user, NK_CLIENT_VERSION};
use crate::models::{AuditRow, OrderRow, PayloadRow, UserRow};
use chrono::{DateTime, Utc};

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn fmt_utc(ts: i64, fmt: &str) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.format(fmt).to_string())
        .unwrap_or_else(|| "-".to_string())
}

pub fn brand_svg() -> &'static str {
    r##"<svg width="30" height="30" viewBox="0 0 36 36" fill="none" aria-hidden="true">
  <defs>
    <linearGradient id="nkHex" x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#E5C57D"/>
      <stop offset="100%" stop-color="#A88238"/>
    </linearGradient>
  </defs>
  <polygon points="18,2 32,10 32,26 18,34 4,26 4,10" fill="#121620" stroke="url(#nkHex)" stroke-width="1.8"/>
  <path d="M11 24V12L18 18.5L25 12V24" stroke="url(#nkHex)" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="18" cy="9.5" r="1.4" fill="#E5C57D"/>
</svg>"##
}

const COSMOS_JS: &str = r##"<script>
(function(){
  var c = document.getElementById('nkCosmos');
  if(!c) return;
  var ctx = c.getContext('2d');
  var w = 0, h = 0, stars = [], shoots = [], dpr = Math.min(window.devicePixelRatio || 1, 2);
  function resize(){
    w = window.innerWidth; h = window.innerHeight;
    c.width = w * dpr; c.height = h * dpr;
    c.style.width = w + 'px'; c.style.height = h + 'px';
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    stars = [];
    var count = Math.min(140, Math.floor((w * h) / 11000));
    for(var i=0;i<count;i++){
      stars.push({
        x: Math.random()*w, y: Math.random()*h,
        r: Math.random()*1.35 + 0.35,
        a: Math.random()*0.65 + 0.25,
        sp: Math.random()*0.015 + 0.005,
        ph: Math.random()*Math.PI*2,
        gold: Math.random() < 0.18
      });
    }
  }
  resize();
  window.addEventListener('resize', resize);

  var t = 0;
  function drawPlanet(px, py, rad){
    ctx.save();
    ctx.translate(px, py);
    var glow = ctx.createRadialGradient(0, 0, rad*0.4, 0, 0, rad*2.2);
    glow.addColorStop(0, 'rgba(91, 134, 229, 0.18)');
    glow.addColorStop(0.6, 'rgba(200, 164, 93, 0.06)');
    glow.addColorStop(1, 'rgba(0,0,0,0)');
    ctx.fillStyle = glow;
    ctx.beginPath(); ctx.arc(0, 0, rad*2.2, 0, Math.PI*2); ctx.fill();

    ctx.beginPath();
    ctx.ellipse(0, 0, rad*1.85, rad*0.48, -0.32, Math.PI, Math.PI*2);
    ctx.strokeStyle = 'rgba(200,164,93,0.32)'; ctx.lineWidth = 2.5; ctx.stroke();

    var bg = ctx.createRadialGradient(-rad*0.35, -rad*0.35, rad*0.15, 0, 0, rad);
    bg.addColorStop(0, '#3a5788'); bg.addColorStop(0.55, '#19253b'); bg.addColorStop(1, '#090d16');
    ctx.fillStyle = bg;
    ctx.beginPath(); ctx.arc(0, 0, rad, 0, Math.PI*2); ctx.fill();

    ctx.beginPath();
    ctx.ellipse(0, 0, rad*1.85, rad*0.48, -0.32, 0, Math.PI);
    ctx.strokeStyle = 'rgba(229,197,125,0.45)'; ctx.lineWidth = 2.5; ctx.stroke();
    ctx.restore();
  }

  function drawGalaxy(gx, gy, gr){
    ctx.save();
    ctx.translate(gx, gy);
    ctx.rotate(t * 0.06);
    var core = ctx.createRadialGradient(0, 0, 0, 0, 0, gr);
    core.addColorStop(0, 'rgba(229,197,125,0.42)');
    core.addColorStop(0.35, 'rgba(130,160,235,0.16)');
    core.addColorStop(1, 'rgba(0,0,0,0)');
    ctx.fillStyle = core;
    ctx.beginPath(); ctx.arc(0, 0, gr, 0, Math.PI*2); ctx.fill();
    for(var a=0;a<2;a++){
      ctx.beginPath();
      for(var i=0;i<36;i++){
        var ang = i*0.22 + a*Math.PI;
        var dist = (i/36)*gr*0.9;
        var x = Math.cos(ang)*dist;
        var y = Math.sin(ang)*dist*0.62;
        if(i===0) ctx.moveTo(x,y); else ctx.lineTo(x,y);
      }
      ctx.strokeStyle = 'rgba(200,164,93,0.16)';
      ctx.lineWidth = 2; ctx.stroke();
    }
    ctx.restore();
  }

  var ptrX = 0, ptrY = 0, curX = 0, curY = 0;
  window.addEventListener('pointermove', function(e){
    ptrX = (e.clientX / Math.max(1, w) - 0.5) * 2;
    ptrY = (e.clientY / Math.max(1, h) - 0.5) * 2;
  }, {passive: true});

  function drawPortal(px, py, rad, c1, c2, c3, dir){
    ctx.save();
    ctx.translate(px, py);
    var halo = ctx.createRadialGradient(0, 0, rad*0.25, 0, 0, rad*1.9);
    halo.addColorStop(0, 'rgba('+c1+',0.20)');
    halo.addColorStop(0.45, 'rgba('+c2+',0.09)');
    halo.addColorStop(1, 'rgba(0,0,0,0)');
    ctx.fillStyle = halo;
    ctx.beginPath(); ctx.arc(0, 0, rad*1.9, 0, Math.PI*2); ctx.fill();

    ctx.save();
    ctx.scale(1, 0.56);
    for(var arm=0; arm<3; arm++){
      var baseA = arm*(Math.PI*2/3) + t*0.35*dir;
      ctx.beginPath();
      for(var st=0; st<=36; st++){
        var frac = st/36;
        var ang = baseA + frac*3.8*dir;
        var rr = rad*(0.42 + frac*0.88);
        var x = Math.cos(ang)*rr, y = Math.sin(ang)*rr;
        if(st===0) ctx.moveTo(x,y); else ctx.lineTo(x,y);
      }
      var sg = ctx.createRadialGradient(0, 0, rad*0.38, 0, 0, rad*1.3);
      sg.addColorStop(0, 'rgba('+c1+',0.52)');
      sg.addColorStop(0.55, 'rgba('+c2+',0.24)');
      sg.addColorStop(1, 'rgba('+c2+',0)');
      ctx.strokeStyle = sg; ctx.lineWidth = 1.8; ctx.stroke();
    }
    ctx.restore();

    var hr = rad*0.38;
    ctx.save();
    ctx.beginPath(); ctx.arc(0, 0, hr, 0, Math.PI*2); ctx.clip();
    var ubg = ctx.createRadialGradient(-hr*0.25, -hr*0.25, 1, 0, 0, hr*1.2);
    ubg.addColorStop(0, 'rgba('+c3+',0.85)');
    ubg.addColorStop(0.55, 'rgba(12,16,32,0.96)');
    ubg.addColorStop(1, 'rgba(4,6,12,1)');
    ctx.fillStyle = ubg; ctx.fillRect(-hr, -hr, hr*2, hr*2);
    ctx.fillStyle = 'rgba(255,246,214,0.9)';
    ctx.beginPath(); ctx.arc(-hr*0.32, -hr*0.24, 1.3, 0, Math.PI*2); ctx.fill();
    ctx.fillStyle = 'rgba('+c1+',0.7)';
    ctx.beginPath(); ctx.arc(hr*0.26, hr*0.18, hr*0.24, 0, Math.PI*2); ctx.fill();
    ctx.restore();

    ctx.strokeStyle = 'rgba(255,246,220,0.68)'; ctx.lineWidth = 1.3;
    ctx.beginPath(); ctx.arc(0, 0, hr, 0, Math.PI*2); ctx.stroke();
    ctx.restore();
  }

  function loop(){
    t += 0.016;
    curX += (ptrX - curX) * 0.05; curY += (ptrY - curY) * 0.05;
    ctx.clearRect(0, 0, w, h);
    for(var i=0;i<stars.length;i++){
      var s = stars[i];
      var al = s.a * (0.65 + 0.35*Math.sin(t*s.sp*60 + s.ph));
      ctx.fillStyle = s.gold ? ('rgba(229,197,125,'+al+')') : ('rgba(225,232,248,'+al+')');
      ctx.beginPath(); ctx.arc(s.x + curX*(s.r*8), s.y + curY*(s.r*8), s.r, 0, Math.PI*2); ctx.fill();
    }
    drawGalaxy(w*0.16 + curX*10, h*0.30 + curY*10, Math.min(w,h)*0.11);
    drawPlanet(w*0.84 - curX*12, h*0.20 - curY*12, Math.min(w,h)*0.065);
    drawPortal(w*0.84 + curX*14, h*0.76 + curY*10, Math.min(w,h)*0.075, '229,197,125', '115,172,248', '58,42,102', 1);
    drawPortal(w*0.52 - curX*10, h*0.14 - curY*8, Math.min(w,h)*0.055, '138,205,255', '198,162,92', '24,62,88', -1);
    if(Math.random() < 0.008 && shoots.length < 2){
      shoots.push({x: Math.random()*w*0.7, y: Math.random()*h*0.35, vx: 6+Math.random()*4, vy: 2.5+Math.random()*2, life: 1});
    }
    for(var j=shoots.length-1;j>=0;j--){
      var sh = shoots[j];
      ctx.strokeStyle = 'rgba(229,197,125,'+(sh.life*0.7)+')';
      ctx.lineWidth = 1.6;
      ctx.beginPath(); ctx.moveTo(sh.x, sh.y); ctx.lineTo(sh.x-sh.vx*4, sh.y-sh.vy*4); ctx.stroke();
      sh.x += sh.vx; sh.y += sh.vy; sh.life -= 0.03;
      if(sh.life <= 0) shoots.splice(j, 1);
    }
    requestAnimationFrame(loop);
  }
  loop();
})();
</script>"##;

const BASE_CSS: &str = r##"<style>
:root{
  --bg:#07090E;--surface:#0E121B;--surface-2:#141925;--editor:#0A0D14;
  --border:#1E2535;--border-soft:#171D2B;
  --text:#EEF1F7;--muted:#8F98AA;--dim:#606A7E;
  --gold:#C8A45D;--gold-hi:#E5C57D;--ok:#4F9D69;--err:#D65A5A;
  --font:'Inter',system-ui,-apple-system,sans-serif;
  --mono:'JetBrains Mono',ui-monospace,monospace;
}
*,*::before,*::after{box-sizing:border-box;}
html,body{margin:0;padding:0;background:#06080D;color:var(--text);font-family:var(--font);font-size:14.5px;line-height:1.6;-webkit-font-smoothing:antialiased;overflow-x:hidden;min-height:100dvh;}
a{color:inherit;text-decoration:none;}
.mono{font-family:var(--mono);}
#nkCosmos{position:fixed;inset:0;width:100vw;height:100dvh;z-index:0;pointer-events:none;display:block;}
.container{width:100%;max-width:1180px;margin:0 auto;padding:0 22px;position:relative;z-index:2;}
.nav-wrap{position:sticky;top:0;z-index:40;background:rgba(7,9,14,0.82);backdrop-filter:blur(14px);border-bottom:1px solid var(--border-soft);}
.nav-inner{max-width:1180px;margin:0 auto;padding:12px 22px;display:flex;align-items:center;justify-content:space-between;gap:16px;}
.brand{display:inline-flex;align-items:center;gap:10px;font-weight:700;font-size:15px;letter-spacing:0.06em;}
.brand span{color:var(--gold);}
.nav-links{display:flex;align-items:center;gap:22px;font-size:13.5px;color:var(--muted);}
.nav-links a:hover{color:var(--text);}
.nav-actions{display:flex;align-items:center;gap:10px;}
.nav-toggle{display:none;background:transparent;border:1px solid var(--border);color:var(--text);border-radius:8px;padding:7px;cursor:pointer;}
.nav-drawer{display:none;flex-direction:column;padding:10px 22px 16px;border-top:1px solid var(--border-soft);gap:10px;}
.nav-drawer.open{display:flex;}
@media(max-width:860px){.nav-links{display:none;}.nav-toggle{display:inline-flex;}}

.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;background:linear-gradient(135deg,var(--gold-hi),var(--gold));color:#0B0E14;font-weight:600;font-size:13.5px;padding:9px 18px;border-radius:8px;border:none;cursor:pointer;transition:transform .14s,opacity .14s;}
.btn:hover{transform:translateY(-1px);opacity:0.95;}
.btn-outline{background:rgba(20,25,37,0.7);color:var(--text);border:1px solid var(--border);}
.btn-outline:hover{border-color:var(--gold);color:var(--gold-hi);}
.btn-sm{padding:6px 12px;font-size:12.5px;border-radius:7px;}

.card{background:rgba(14,18,27,0.88);backdrop-filter:blur(12px);border:1px solid var(--border);border-radius:14px;padding:22px;}
.card-tag{font-size:11px;text-transform:uppercase;letter-spacing:0.1em;color:var(--gold);font-weight:600;margin-bottom:4px;}
h1,h2,h3,h4{margin:0 0 10px;line-height:1.25;letter-spacing:-0.015em;}
p{margin:0 0 10px;color:var(--muted);}

.pill{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600;background:rgba(255,255,255,0.05);border:1px solid var(--border);color:var(--muted);}
.pill-gold{background:rgba(200,164,93,0.14);border-color:rgba(200,164,93,0.35);color:var(--gold-hi);}
.pill-ok{background:rgba(79,157,105,0.14);border-color:rgba(79,157,105,0.35);color:#7CE09B;}
.pill-warn{background:rgba(214,90,90,0.14);border-color:rgba(214,90,90,0.35);color:#F08C8C;}

.alert{padding:12px 15px;border-radius:10px;font-size:13.5px;margin-bottom:16px;border:1px solid;}
.alert-ok{background:rgba(79,157,105,0.12);border-color:rgba(79,157,105,0.38);color:#8CE9AA;}
.alert-err{background:rgba(214,90,90,0.12);border-color:rgba(214,90,90,0.38);color:#F59D9D;}

label{display:block;font-size:12.5px;font-weight:500;color:var(--muted);margin:14px 0 6px;}
input,select,textarea{width:100%;background:var(--editor);border:1px solid var(--border);color:var(--text);border-radius:8px;padding:10px 12px;font-family:var(--font);font-size:13.5px;outline:none;transition:border-color .15s;}
input:focus,select:focus,textarea:focus{border-color:var(--gold);}
textarea{min-height:110px;font-family:var(--mono);font-size:12.5px;}

.auth-wrap{max-width:430px;margin:48px auto;padding:0 18px;position:relative;z-index:2;}
.auth-card{background:rgba(14,18,27,0.92);backdrop-filter:blur(16px);border:1px solid var(--border);border-radius:16px;padding:28px;}
.auth-head{display:flex;align-items:center;gap:12px;margin-bottom:18px;}
.auth-title{font-size:20px;margin:0;}
.auth-sub{font-size:12.5px;color:var(--muted);}
.input-wrap{position:relative;}
.input-wrap input{padding-left:38px;}
.input-wrap.has-toggle input{padding-right:38px;}
.input-icon{position:absolute;left:12px;top:50%;transform:translateY(-50%);color:var(--dim);display:inline-flex;pointer-events:none;}
.pw-toggle{position:absolute;right:10px;top:50%;transform:translateY(-50%);background:none;border:none;color:var(--muted);cursor:pointer;padding:4px;display:inline-flex;}
.auth-foot{margin-top:18px;padding-top:16px;border-top:1px solid var(--border-soft);display:flex;justify-content:space-between;align-items:center;font-size:13px;color:var(--muted);}

.hero{padding:64px 0 42px;display:grid;grid-template-columns:1.15fr 0.85fr;gap:36px;align-items:center;}
.hero-eyebrow{display:inline-flex;align-items:center;gap:8px;padding:4px 12px;border-radius:999px;background:rgba(200,164,93,0.1);border:1px solid rgba(200,164,93,0.28);color:var(--gold-hi);font-size:12px;font-weight:600;margin-bottom:16px;}
.hero h1{font-size:clamp(30px,4.5vw,48px);margin-bottom:14px;}
.hero h1 span{color:var(--gold-hi);}
.hero-cta{display:flex;gap:12px;flex-wrap:wrap;margin:22px 0;}
.hero-metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;padding-top:18px;border-top:1px solid var(--border-soft);}
.metric-val{font-weight:700;font-size:15px;}
.metric-lbl{font-size:12px;color:var(--muted);}
@media(max-width:900px){.hero{grid-template-columns:1fr;padding:38px 0 26px;}}

.band{padding:44px 0;}
.sec-head{margin-bottom:22px;}
.sec-head h2{font-size:26px;}
.grid-2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;}
.grid-3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px;}
.grid-4{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;}
@media(max-width:960px){.grid-3,.grid-4{grid-template-columns:repeat(2,minmax(0,1fr));}}
@media(max-width:680px){.grid-2,.grid-3,.grid-4{grid-template-columns:1fr;}}

.price-card{display:flex;flex-direction:column;justify-content:space-between;gap:18px;}
.price-card.featured{border-color:rgba(200,164,93,0.55);box-shadow:0 0 32px rgba(200,164,93,0.08);}
.price-num{font-size:32px;font-weight:700;margin:10px 0;}
.price-num span{font-size:14px;color:var(--muted);font-weight:400;}
.feat-list{list-style:none;padding:0;margin:0;display:flex;flex-direction:column;gap:8px;font-size:13.5px;color:var(--muted);}
.feat-list li::before{content:'✓ ';color:var(--gold);font-weight:700;}

.kv{display:flex;justify-content:space-between;gap:12px;padding:8px 0;border-bottom:1px solid var(--border-soft);font-size:13px;}
.kv .k{color:var(--muted);}
.kv .v{font-family:var(--mono);text-align:right;word-break:break-all;}

.table-wrap{overflow-x:auto;}
table{width:100%;border-collapse:collapse;font-size:13px;}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--border-soft);white-space:nowrap;}
th{font-size:11.5px;text-transform:uppercase;letter-spacing:0.06em;color:var(--muted);}

.app-shell{display:flex;min-height:100vh;position:relative;z-index:2;}
.sidebar{width:248px;flex-shrink:0;background:rgba(11,14,22,0.92);backdrop-filter:blur(16px);border-right:1px solid var(--border);display:flex;flex-direction:column;justify-content:space-between;padding:16px 12px;transition:width .2s;}
body.nk-rail .sidebar{width:68px;}
body.nk-rail .sidebar .brand div,body.nk-rail .sidebar .side-lbl,body.nk-rail .sidebar .side-link span:not(.side-link-l),body.nk-rail .sidebar .side-link-l span,body.nk-rail .sidebar .side-user>div:last-child,body.nk-rail .sidebar .side-foot form button span{display:none;}
.side-brand{display:flex;align-items:center;justify-content:space-between;padding:4px 6px 14px;border-bottom:1px solid var(--border-soft);}
.side-toggle{background:transparent;border:1px solid var(--border);color:var(--muted);border-radius:7px;padding:5px;cursor:pointer;display:inline-flex;}
.side-body{padding:12px 0;overflow-y:auto;}
.side-lbl{font-size:10.5px;text-transform:uppercase;letter-spacing:0.1em;color:var(--dim);padding:10px 10px 6px;}
.side-nav{display:flex;flex-direction:column;gap:4px;}
.side-link{display:flex;align-items:center;justify-content:space-between;padding:9px 10px;border-radius:8px;color:var(--muted);font-size:13.5px;font-weight:500;transition:background .12s,color .12s;}
.side-link:hover{background:rgba(255,255,255,0.04);color:var(--text);}
.side-link.active{background:rgba(200,164,93,0.14);color:var(--gold-hi);}
.side-link-l{display:inline-flex;align-items:center;gap:10px;}
.side-link-l svg{width:17px;height:17px;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0;}
.side-foot{padding-top:12px;border-top:1px solid var(--border-soft);display:flex;flex-direction:column;gap:10px;}
.side-user{display:flex;align-items:center;gap:10px;padding:4px 6px;}
.side-avatar{width:32px;height:32px;border-radius:999px;background:rgba(200,164,93,0.18);border:1px solid rgba(200,164,93,0.45);color:var(--gold-hi);display:flex;align-items:center;justify-content:center;font-weight:700;font-size:13px;flex-shrink:0;}
.main-pane{flex:1;min-width:0;display:flex;flex-direction:column;}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:16px 26px;border-bottom:1px solid var(--border-soft);background:rgba(7,9,14,0.65);backdrop-filter:blur(10px);}
.topbar h1{font-size:19px;margin:0;}
.content-wrap{padding:24px 26px;max-width:1280px;width:100%;}
.mob-bar{display:none;}
@media(max-width:860px){
  .sidebar{position:fixed;left:-260px;top:0;bottom:0;z-index:50;transition:left .2s;}
  .sidebar.open{left:0;}
  .mob-bar{display:inline-flex;}
  .topbar,.content-wrap{padding-left:16px;padding-right:16px;}
}

.admin-panel{display:none;}
.admin-panel.active{display:block;}
.nk-chart-bar{transform-origin:bottom;animation:nkBarGrow .65s ease-out both;}
@keyframes nkBarGrow{from{transform:scaleY(0.15);opacity:0.4;}to{transform:scaleY(1);opacity:1;}}
.nk-flow-line{stroke-dasharray:5 4;animation:nkFlow 1.4s linear infinite;}
@keyframes nkFlow{to{stroke-dashoffset:-18;}}

.foot{border-top:1px solid var(--border-soft);padding:34px 0 26px;margin-top:44px;position:relative;z-index:2;}
.foot-grid{display:grid;grid-template-columns:1.5fr 1fr 1fr;gap:28px;}
.foot-col{display:flex;flex-direction:column;gap:8px;font-size:13px;color:var(--muted);}
.foot-col h4{font-size:12px;text-transform:uppercase;letter-spacing:0.08em;color:var(--text);margin-bottom:4px;}
.foot-bottom{margin-top:24px;padding-top:18px;border-top:1px solid var(--border-soft);font-size:12px;color:var(--dim);display:flex;justify-content:space-between;flex-wrap:wrap;gap:10px;}
@media(max-width:720px){.foot-grid{grid-template-columns:1fr;}}

::-webkit-scrollbar{width:7px;height:7px;}
::-webkit-scrollbar-track{background:#090C12;}
::-webkit-scrollbar-thumb{background:#232B3D;border-radius:999px;}
::-webkit-scrollbar-thumb:hover{background:#C8A45D;}
@supports not selector(::-webkit-scrollbar){*{scrollbar-width:thin;scrollbar-color:#232B3D #090C12;}}
</style>"##;

pub fn render_head(title: &str, desc: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{t}</title>
<meta name="description" content="{d}">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
{BASE_CSS}
</head>
<body>
<canvas id="nkCosmos" aria-hidden="true"></canvas>"#,
        t = esc(title),
        d = esc(desc)
    )
}

pub fn render_public_nav(user: Option<&UserRow>) -> String {
    let dash_link = if user.is_some() {
        r#"<a href="/client/user/dashboard">Dashboard</a>"#
    } else {
        ""
    };
    let actions = if user.is_some() {
        r#"<a href="/client/user/dashboard" class="btn btn-sm">Open Console</a>"#
    } else {
        r#"<a href="/client/auth/login" class="btn btn-outline btn-sm">Sign In</a>
          <a href="/client/auth/register" class="btn btn-sm">Create Account</a>"#
    };
    let mob_extra = if user.is_some() {
        r#"<a href="/client/user/dashboard">Dashboard</a><a href="/client/user/payloads">Payloads</a>"#
    } else {
        ""
    };
    format!(
        r#"<header class="nav-wrap">
  <div class="nav-inner">
    <a href="/" class="brand">{svg}<div>NEXUS<span>KING</span></div></a>
    <nav class="nav-links" aria-label="Primary">
      <a href="/#features">Capabilities</a>
      <a href="/#workflow">Workflow</a>
      <a href="/#architecture">Security</a>
      <a href="/#pricing">Licensing</a>
      <a href="/#faq">FAQ</a>
      {dash_link}
    </nav>
    <div class="nav-actions">
      {actions}
      <button type="button" class="nav-toggle" id="nkNavToggle" aria-label="Toggle navigation" aria-expanded="false">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
      </button>
    </div>
  </div>
  <nav class="nav-drawer" id="nkNavDrawer" aria-label="Mobile Navigation">
    <a href="/#features">Capabilities</a>
    <a href="/#workflow">Workflow</a>
    <a href="/#architecture">Security</a>
    <a href="/#pricing">Licensing</a>
    <a href="/#faq">FAQ</a>
    {mob_extra}
  </nav>
</header>
<script>
(function(){{
  var b=document.getElementById('nkNavToggle'),d=document.getElementById('nkNavDrawer');
  if(b&&d)b.addEventListener('click',function(){{var o=d.classList.toggle('open');b.setAttribute('aria-expanded',o?'true':'false');}});
}})();
</script>"#,
        svg = brand_svg()
    )
}

pub fn render_public_footer() -> String {
    format!(
        r#"<footer class="foot">
  <div class="container">
    <div class="foot-grid">
      <div>
        <a href="/" class="brand">{svg}<div>NEXUS<span>KING</span></div></a>
        <p style="margin-top:10px;max-width:340px;">Enterprise-grade execution runtime, multi-tab session orchestration, and HWID-bound cloud licensing.</p>
      </div>
      <div class="foot-col">
        <h4>Platform</h4>
        <a href="/#features">Capabilities</a>
        <a href="/#workflow">Workflow</a>
        <a href="/#architecture">Security</a>
        <a href="/#pricing">Licensing</a>
        <a href="/#faq">FAQ</a>
      </div>
      <div class="foot-col">
        <h4>Portal</h4>
        <a href="/client/auth/login">Sign In</a>
        <a href="/client/auth/register">Create Account</a>
        <a href="/client/user/dashboard">Dashboard</a>
        <a href="/client/user/payloads">Payloads</a>
      </div>
    </div>
    <div class="foot-bottom">
      <div class="foot-copy">
        <span>&copy; 2026 <strong>NexusKing</strong></span>
        <span style="opacity:0.4;">&bull;</span>
        <span>Execution Environment</span>
      </div>
      <div class="foot-badges">
        <span class="foot-chip ok"><span class="dot" style="width:6px;height:6px;"></span>All Systems Operational</span>
        <span class="foot-chip">TLS 1.3</span>
        <span class="foot-chip">BCrypt</span>
        <span class="foot-chip">{ver}</span>
      </div>
    </div>
  </div>
</footer>
{COSMOS_JS}
</body></html>"#,
        svg = brand_svg(),
        ver = NK_CLIENT_VERSION
    )
}

pub fn render_app_shell_start(
    user: &UserRow,
    active: &str,
    heading: &str,
    payload_count: i64,
    csrf: &str,
) -> String {
    let is_adm = is_admin_user(&user.username, &user.tier);
    let dn = user
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&user.username);
    let initial = dn
        .chars()
        .next()
        .unwrap_or('U')
        .to_uppercase()
        .to_string();
    let act = |k: &str| if active == k { "active" } else { "" };
    let adm_nav = if is_adm {
        r#"<div class="side-lbl">Administration</div>
          <nav class="side-nav">
            <a class="side-link" href="/client/admin/overview" title="Admin Console">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg><span>Admin Console</span></span>
            </a>
            <a class="side-link" href="/client/admin/users" title="Users &amp; Keys">
              <span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg><span>Users &amp; Keys</span></span>
            </a>
          </nav>"#
    } else {
        ""
    };
    let badge = if payload_count > 0 {
        format!(r#"<span class="mono" style="font-size:11px;opacity:0.85;">{payload_count}</span>"#)
    } else {
        String::new()
    };

    format!(
        r#"<div class="app-shell">
  <aside class="sidebar">
    <div style="display:flex;flex-direction:column;min-height:0;flex:1;">
      <div class="side-brand">
        <a href="/client/user/dashboard" class="brand">{svg}<div>NEXUS<span>KING</span></div></a>
        <button type="button" class="side-toggle" aria-label="Toggle menu"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg></button>
      </div>
      <div class="side-body">
        <div class="side-lbl">Personal Account</div>
        <nav class="side-nav">
          <a class="side-link {a_dash}" href="/client/user/dashboard" title="Overview"><span class="side-link-l"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg><span>Overview</span></span></a>
          <a class="side-link {a_pay}" href="/client/user/payloads" title="Payloads &amp; Sync"><span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg><span>Payloads &amp; Sync</span></span>{badge}</a>
          <a class="side-link {a_plan}" href="/client/user/plans" title="Plans &amp; Billing"><span class="side-link-l"><svg viewBox="0 0 24 24"><rect x="2" y="5" width="20" height="14" rx="2"/><line x1="2" y1="10" x2="22" y2="10"/></svg><span>Plans &amp; Billing</span></span></a>
          <a class="side-link {a_sec}" href="/client/user/security" title="Security &amp; Audit"><span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span>Security &amp; Audit</span></span></a>
          <a class="side-link {a_set}" href="/client/user/settings" title="Account Settings"><span class="side-link-l"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.79 1.02 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg><span>Account Settings</span></span></a>
        </nav>
        {adm_nav}
      </div>
    </div>
    <div class="side-foot">
      <div class="side-user">
        <div class="side-avatar">{initial}</div>
        <div style="min-width:0;">
          <div style="font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">{dn_esc}</div>
          <div style="font-size:11px;color:var(--gold);">{tier_esc} Tier</div>
        </div>
      </div>
      <form method="post" action="/client/auth/logout">
        <input type="hidden" name="csrf" value="{csrf_esc}">
        <button type="submit" class="btn btn-outline btn-sm" style="width:100%;"><span>Sign Out</span></button>
      </form>
    </div>
  </aside>
  <div class="main-pane">
    <div class="topbar">
      <div style="display:flex;align-items:center;gap:12px;">
        <button type="button" class="side-toggle mob-bar" aria-label="Menu"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg></button>
        <h1>{h_esc}</h1>
      </div>
      <span class="pill pill-gold">{tier_esc}</span>
    </div>
    <main class="content-wrap">"#,
        svg = brand_svg(),
        a_dash = act("dashboard"),
        a_pay = act("payloads"),
        a_plan = act("plans"),
        a_sec = act("security"),
        a_set = act("settings"),
        dn_esc = esc(dn),
        tier_esc = esc(&user.tier),
        csrf_esc = esc(csrf),
        h_esc = esc(heading)
    )
}

pub fn render_admin_shell_start(
    user: &UserRow,
    active_tab: &str,
    heading: &str,
    user_count: i64,
    payload_count: i64,
    csrf: &str,
) -> String {
    let initial = user
        .username
        .chars()
        .next()
        .unwrap_or('A')
        .to_uppercase()
        .to_string();
    let act = |k: &str| if active_tab == k { "active" } else { "" };
    format!(
        r#"<div class="app-shell">
  <aside class="sidebar">
    <div style="display:flex;flex-direction:column;min-height:0;flex:1;">
      <div class="side-brand">
        <a href="/client/admin/overview" class="brand">{svg}<div>NEXUS<span>ADMIN</span></div></a>
        <button type="button" class="side-toggle" aria-label="Toggle menu"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg></button>
      </div>
      <div class="side-body">
        <div class="side-lbl">Administration</div>
        <nav class="side-nav">
          <a class="side-link {a_ov}" href="/client/admin/overview" data-admin-tab="overview"><span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg><span>Admin Overview</span></span></a>
          <a class="side-link {a_us}" href="/client/admin/users" data-admin-tab="users"><span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/></svg><span>Users &amp; Keys</span></span><span class="mono" style="font-size:11px;opacity:0.85;">{user_count}</span></a>
          <a class="side-link {a_pl}" href="/client/admin/payloads" data-admin-tab="payloads"><span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg><span>Server Payloads</span></span><span class="mono" style="font-size:11px;opacity:0.85;">{payload_count}</span></a>
          <a class="side-link {a_au}" href="/client/admin/audit" data-admin-tab="audit"><span class="side-link-l"><svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/></svg><span>Global Audit</span></span></a>
        </nav>
        <div class="side-lbl">User Portal</div>
        <nav class="side-nav">
          <a class="side-link" href="/client/user/dashboard"><span class="side-link-l"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/></svg><span>Client Dashboard</span></span></a>
        </nav>
      </div>
    </div>
    <div class="side-foot">
      <div class="side-user">
        <div class="side-avatar">{initial}</div>
        <div style="min-width:0;"><div style="font-size:13px;font-weight:600;">{u_esc}</div><div style="font-size:11px;color:var(--gold);">Administrator</div></div>
      </div>
      <form method="post" action="/client/auth/logout">
        <input type="hidden" name="csrf" value="{csrf_esc}">
        <button type="submit" class="btn btn-outline btn-sm" style="width:100%;"><span>Sign Out</span></button>
      </form>
    </div>
  </aside>
  <div class="main-pane">
    <div class="topbar">
      <div style="display:flex;align-items:center;gap:12px;">
        <button type="button" class="side-toggle mob-bar" aria-label="Menu"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg></button>
        <h1 id="nkAdminHeading">{h_esc}</h1>
      </div>
      <span class="pill pill-gold">Enterprise Admin</span>
    </div>
    <main class="content-wrap">"#,
        svg = brand_svg(),
        a_ov = act("overview"),
        a_us = act("users"),
        a_pl = act("payloads"),
        a_au = act("audit"),
        u_esc = esc(&user.username),
        csrf_esc = esc(csrf),
        h_esc = esc(heading)
    )
}

pub fn render_shell_end() -> String {
    format!(
        r#"</main>
  </div>
</div>
<script>
(function(){{
  var sb=document.querySelector('.sidebar');
  if(localStorage.getItem('nk_rail')==='1'&&window.innerWidth>860)document.body.classList.add('nk-rail');
  document.querySelectorAll('.side-toggle').forEach(function(btn){{
    btn.addEventListener('click',function(){{
      if(window.innerWidth<=860){{if(sb)sb.classList.toggle('open');}}
      else{{var r=document.body.classList.toggle('nk-rail');localStorage.setItem('nk_rail',r?'1':'0');}}
    }});
  }});
}})();
</script>
{COSMOS_JS}
</body></html>"#
    )
}

pub fn render_landing(user: Option<&UserRow>) -> String {
    let mut out = render_head(
        "NexusKing — Execution & Telemetry Platform",
        "NexusKing desktop client and cloud licensing platform with multi-instance Roblox tab management, automated session logging, and HWID-bound security.",
    );
    out.push_str(&render_public_nav(user));
    out.push_str(&format!(
        r#"<main><div class="container">
  <section class="hero">
    <div>
      <div class="hero-eyebrow">NexusKing {ver} &middot; Windows x64</div>
      <h1>Precision <span>Execution</span> &amp; Multi-Tab Control.</h1>
      <p>A unified desktop client and cloud licensing platform with multi-instance Roblox tab management, automated session logging, and synchronized account control.</p>
      <div class="hero-cta">
        <a href="/client/auth/login" class="btn"><span>Sign In to Portal</span></a>
        <a href="/client/auth/register" class="btn btn-outline">Create Account</a>
      </div>
      <div class="hero-metrics">
        <div><div class="metric-val">Multi-Tab</div><div class="metric-lbl">Concurrent Instances</div></div>
        <div><div class="metric-val">Cloud Sync</div><div class="metric-lbl">Authenticated Delivery</div></div>
        <div><div class="metric-val">HWID Locked</div><div class="metric-lbl">Device-Bound Access</div></div>
      </div>
    </div>
    <div class="card">
      <div class="card-tag">Live Telemetry</div>
      <h3>Runtime Integrity</h3>
      <p>Rust-powered Axum &amp; SQLite WAL backend delivering sub-millisecond license validation and signed payload streaming.</p>
      <div class="kv"><span class="k">Transport</span><span class="v">TLS 1.3 + HMAC-SHA256</span></div>
      <div class="kv"><span class="k">Nonce Window</span><span class="v">90s Replay-Protected</span></div>
      <div class="kv"><span class="k">Engine</span><span class="v">Rust Axum + SQLite WAL</span></div>
    </div>
  </section>
  <section id="features" class="band">
    <div class="sec-head"><h2>Platform Capabilities</h2><p>Engineered for low-latency control and zero-trust verification.</p></div>
    <div class="grid-3">
      <div class="card"><h3>Multi-Tab Control</h3><p>Attach and manage concurrent Roblox instances with isolated Lua environments.</p></div>
      <div class="card"><h3>HWID Binding</h3><p>Hardware-locked licenses with instant self-service reset from the web portal.</p></div>
      <div class="card"><h3>Encrypted Delivery</h3><p>Every payload is SHA-256 hashed, HMAC-signed, and gated by license tier.</p></div>
    </div>
  </section>
  <section id="pricing" class="band">
    <div class="sec-head"><h2>Licensing Tiers</h2><p>Flexible plans built for personal execution and multi-tab control.</p></div>
    <div class="grid-3">
      <div class="card price-card">
        <div><span class="pill">Standard</span><div class="price-num">$0 <span>/ month</span></div><ul class="feat-list"><li>Core runtime payload</li><li>Single workstation HWID lock</li><li>Web portal HWID self-reset</li></ul></div>
        <a href="/client/auth/register" class="btn btn-outline">Create Free Account</a>
      </div>
      <div class="card price-card featured">
        <div><span class="pill pill-gold">Pro &middot; Full Features</span><div class="price-num">$9 <span>/ 1 month</span></div><ul class="feat-list"><li>Full access to all features &amp; payloads</li><li>Multi-tab instance presets</li><li>30-day audit telemetry</li></ul></div>
        <a href="/client/auth/login" class="btn">Get Pro (1 Month)</a>
      </div>
      <div class="card price-card">
        <div><span class="pill pill-ok">Ultimate &middot; +2 Bonus Months</span><div class="price-num">$20 <span>/ 3 months</span></div><ul class="feat-list"><li>Everything in Pro (Full Features)</li><li>Includes +2 bonus months (3 months total)</li><li>Priority zero-queue cloud sync</li></ul></div>
        <a href="/client/auth/login" class="btn btn-outline">Get Ultimate (3 Months)</a>
      </div>
    </div>
  </section>
</div></main>"#,
        ver = NK_CLIENT_VERSION
    ));
    out.push_str(&render_public_footer());
    out
}

pub fn render_login(err: &str, csrf: &str) -> String {
    let mut out = render_head("Sign In — NexusKing", "Sign in to the NexusKing portal.");
    out.push_str(&render_public_nav(None));
    let err_html = if err.is_empty() {
        String::new()
    } else {
        format!(r#"<div class="alert alert-err">{}</div>"#, esc(err))
    };
    out.push_str(&format!(
        r#"<main><div class="auth-wrap">{err_html}
  <div class="auth-card">
    <div class="auth-head">{svg}<div><h1 class="auth-title">Welcome back</h1><div class="auth-sub">Sign in to your NexusKing Portal</div></div></div>
    <form method="post" action="/client/auth/login/submit">
      <input type="hidden" name="csrf" value="{csrf_esc}">
      <label for="nkUser">Username or Email</label>
      <div class="input-wrap"><span class="input-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg></span>
        <input id="nkUser" type="text" name="username" placeholder="username or you@gmail.com" required autofocus>
      </div>
      <div style="display:flex;align-items:center;justify-content:space-between;margin-top:14px;">
        <label for="nkPass" style="margin:0;">Password</label>
        <a href="/client/auth/forgot-password" style="font-size:12px;color:var(--gold);font-weight:500;">Forgot password?</a>
      </div>
      <div class="input-wrap has-toggle"><span class="input-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span>
        <input id="nkPass" type="password" name="password" placeholder="Enter your password" required>
        <button type="button" class="pw-toggle" data-target="nkPass" aria-label="Show password"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>
      </div>
      <button type="submit" class="btn" style="margin-top:22px;width:100%;padding:11px 18px;">Sign In &rarr;</button>
    </form>
    <div class="auth-foot"><span>New to NexusKing?</span><a href="/client/auth/register" style="color:var(--gold);font-weight:600;">Create Account &rarr;</a></div>
  </div>
  <div style="text-align:center;margin-top:20px;font-size:12.5px;"><a href="/" style="color:var(--muted);">&larr; Back to Overview</a></div>
</div></main>
<script>document.querySelectorAll('.pw-toggle').forEach(function(b){{b.addEventListener('click',function(){{var i=document.getElementById(b.getAttribute('data-target'));if(i)i.type=i.type==='password'?'text':'password';}});}});</script>"#,
        svg = brand_svg(),
        csrf_esc = esc(csrf)
    ));
    out.push_str(&render_public_footer());
    out
}

pub fn render_register(err: &str, csrf: &str) -> String {
    let mut out = render_head("Register — NexusKing", "Create a NexusKing account.");
    out.push_str(&render_public_nav(None));
    let err_html = if err.is_empty() {
        String::new()
    } else {
        format!(r#"<div class="alert alert-err">{}</div>"#, esc(err))
    };
    out.push_str(&format!(
        r#"<main><div class="auth-wrap">{err_html}
  <div class="auth-card">
    <div class="auth-head">{svg}<div><h1 class="auth-title">Create Account</h1><div class="auth-sub">Standard License Provisioning</div></div></div>
    <form method="post" action="/client/auth/register/submit">
      <input type="hidden" name="csrf" value="{csrf_esc}">
      <label for="nkRegUser">Username</label>
      <div class="input-wrap"><span class="input-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg></span>
        <input id="nkRegUser" type="text" name="reg_username" placeholder="3-24 alphanumeric or underscore" pattern="[a-zA-Z0-9_]{{3,24}}" required autofocus>
      </div>
      <label for="nkRegEmail">Recovery Email <span style="color:var(--dim);font-weight:400;">(recommended)</span></label>
      <div class="input-wrap"><span class="input-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg></span>
        <input id="nkRegEmail" type="email" name="reg_email" maxlength="100" placeholder="you@gmail.com (for password recovery)">
      </div>
      <label for="nkRegPass">Password</label>
      <div class="input-wrap has-toggle"><span class="input-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span>
        <input id="nkRegPass" type="password" name="reg_password" placeholder="Minimum 8 characters" minlength="8" required>
        <button type="button" class="pw-toggle" data-target="nkRegPass" aria-label="Show password"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>
      </div>
      <label for="nkRegPassConf">Confirm Password</label>
      <div class="input-wrap has-toggle"><span class="input-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></span>
        <input id="nkRegPassConf" type="password" name="reg_password_confirm" placeholder="Re-enter password" minlength="8" required>
        <button type="button" class="pw-toggle" data-target="nkRegPassConf" aria-label="Show password"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>
      </div>
      <button type="submit" class="btn" style="margin-top:22px;width:100%;padding:11px 18px;">Create Account &rarr;</button>
    </form>
    <div class="auth-foot"><span>Already have an account?</span><a href="/client/auth/login" style="color:var(--gold);font-weight:600;">Sign In &rarr;</a></div>
  </div>
  <div style="text-align:center;margin-top:20px;font-size:12.5px;"><a href="/" style="color:var(--muted);">&larr; Back to Overview</a></div>
</div></main>
<script>document.querySelectorAll('.pw-toggle').forEach(function(b){{b.addEventListener('click',function(){{var i=document.getElementById(b.getAttribute('data-target'));if(i)i.type=i.type==='password'?'text':'password';}});}});</script>"#,
        svg = brand_svg(),
        csrf_esc = esc(csrf)
    ));
    out.push_str(&render_public_footer());
    out
}

pub fn render_forgot(step: &str, account: &str, err: &str, msg: &str, reset_done: bool, csrf: &str) -> String {
    let mut out = render_head("Reset Password — NexusKing", "Recover access to your NexusKing account.");
    out.push_str(&render_public_nav(None));
    let err_html = if err.is_empty() { String::new() } else { format!(r#"<div class="alert alert-err">{}</div>"#, esc(err)) };
    let msg_html = if msg.is_empty() { String::new() } else { format!(r#"<div class="alert alert-ok">{}</div>"#, esc(msg)) };
    let (title, sub) = if reset_done {
        ("Password Updated", "Recovery complete")
    } else if step == "verify" {
        ("Verify OTP Code", "Enter the 6-digit code sent to your email")
    } else {
        ("Reset Password", "We will send a 6-digit OTP to your bound email")
    };
    let body = if reset_done {
        r#"<a href="/client/auth/login" class="btn" style="width:100%;padding:11px 18px;margin-top:8px;">Sign In Now &rarr;</a>"#.to_string()
    } else if step == "verify" {
        format!(
            r#"<form method="post" action="/client/auth/forgot-password/verify">
      <input type="hidden" name="csrf" value="{csrf_esc}">
      <input type="hidden" name="form_action" value="verify_otp">
      <label for="nkRecAcct">Username or Recovery Email</label>
      <div class="input-wrap"><input id="nkRecAcct" type="text" name="account" value="{acct_esc}" placeholder="username or you@gmail.com" required></div>
      <label for="nkOtp">6-Digit Verification Code</label>
      <div class="input-wrap"><input id="nkOtp" type="text" name="otp_code" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" placeholder="e.g. 849201" required autofocus></div>
      <label for="nkNewPass">New Password</label>
      <div class="input-wrap has-toggle"><input id="nkNewPass" type="password" name="new_password" placeholder="Minimum 8 characters" minlength="8" required><button type="button" class="pw-toggle" data-target="nkNewPass" aria-label="Show password">Show</button></div>
      <label for="nkCnfPass">Confirm New Password</label>
      <div class="input-wrap has-toggle"><input id="nkCnfPass" type="password" name="confirm_password" placeholder="Re-enter new password" minlength="8" required><button type="button" class="pw-toggle" data-target="nkCnfPass" aria-label="Show password">Show</button></div>
      <button type="submit" class="btn" style="margin-top:22px;width:100%;padding:11px 18px;">Verify &amp; Reset Password &rarr;</button>
    </form>
    <div class="auth-foot"><span>Did not receive the code?</span><a href="/client/auth/forgot-password" style="color:var(--gold);font-weight:600;">Request New Code &rarr;</a></div>"#,
            csrf_esc = esc(csrf),
            acct_esc = esc(account)
        )
    } else {
        format!(
            r#"<form method="post" action="/client/auth/forgot-password/request">
      <input type="hidden" name="csrf" value="{csrf_esc}">
      <input type="hidden" name="form_action" value="request_otp">
      <label for="nkForgotAcct">Username or Recovery Email</label>
      <div class="input-wrap"><input id="nkForgotAcct" type="text" name="account" value="{acct_esc}" placeholder="username or you@gmail.com" required autofocus></div>
      <button type="submit" class="btn" style="margin-top:22px;width:100%;padding:11px 18px;">Send Verification Code &rarr;</button>
    </form>
    <div class="auth-foot"><span>Remembered your password?</span><a href="/client/auth/login" style="color:var(--gold);font-weight:600;">Sign In &rarr;</a></div>"#,
            csrf_esc = esc(csrf),
            acct_esc = esc(account)
        )
    };
    out.push_str(&format!(
        r#"<main><div class="auth-wrap">{err_html}{msg_html}
  <div class="auth-card">
    <div class="auth-head">{svg}<div><h1 class="auth-title">{title}</h1><div class="auth-sub">{sub}</div></div></div>
    {body}
  </div>
  <div style="text-align:center;margin-top:20px;font-size:12.5px;"><a href="/client/auth/login" style="color:var(--muted);">&larr; Back to Sign In</a></div>
</div></main>
<script>document.querySelectorAll('.pw-toggle').forEach(function(b){{b.addEventListener('click',function(){{var i=document.getElementById(b.getAttribute('data-target'));if(i)i.type=i.type==='password'?'text':'password';}});}});</script>"#,
        svg = brand_svg()
    ));
    out.push_str(&render_public_footer());
    out
}

pub fn render_dashboard(
    user: &UserRow,
    payload_count: i64,
    days_labels: &[String],
    days_counts: &[i64],
    err: &str,
    msg: &str,
    csrf: &str,
) -> String {
    let mut out = render_head("Dashboard — NexusKing", "NexusKing account overview.");
    out.push_str(&render_app_shell_start(user, "dashboard", "Account Overview", payload_count, csrf));
    if !err.is_empty() {
        out.push_str(&format!(r#"<div class="alert alert-err">{}</div>"#, esc(err)));
    }
    if !msg.is_empty() {
        out.push_str(&format!(r#"<div class="alert alert-ok">{}</div>"#, esc(msg)));
    }

    let max_c = days_counts.iter().copied().max().unwrap_or(1).max(1);
    let mut bars = String::new();
    for (i, (lbl, &cnt)) in days_labels.iter().zip(days_counts.iter()).enumerate() {
        let x = 18 + i * 58;
        let bh = ((cnt as f64 / max_c as f64) * 70.0).round() as i64;
        let bh = if cnt > 0 { bh.max(6) } else { 3 };
        let y = 92 - bh;
        bars.push_str(&format!(
            r##"<rect class="nk-chart-bar" x="{x}" y="{y}" width="30" height="{bh}" rx="4" fill="rgba(200,164,93,0.85)" style="animation-delay:{d}ms"/>
<text x="{cx}" y="110" text-anchor="middle" fill="#8F98AA" font-size="9.5" font-family="JetBrains Mono,monospace">{lbl}</text>
<text x="{cx}" y="{ty}" text-anchor="middle" fill="#EEF1F7" font-size="9.5" font-family="JetBrains Mono,monospace">{cnt}</text>"##,
            cx = x + 15,
            ty = y - 4,
            d = i * 55
        ));
    }

    let hwid_disp = user
        .hwid
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| format!("{}...", esc(&s.chars().take(24).collect::<String>())))
        .unwrap_or_else(|| "Unbound (locks on first client login)".to_string());
    let hwid_short = if user.hwid.as_deref().map(|s| !s.is_empty()).unwrap_or(false) {
        ("Bound", "#4F9D69")
    } else {
        ("Unbound", "#8F98AA")
    };
    let hash_disp = user
        .client_hash
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| format!("{}...", esc(&s.chars().take(24).collect::<String>())))
        .unwrap_or_else(|| "No client sync yet".to_string());
    let last_login_disp = user
        .last_login
        .map(|t| fmt_utc(t, "%Y-%m-%d %H:%M:%S UTC"))
        .unwrap_or_else(|| "Never".to_string());
    let admin_btn = if is_admin_user(&user.username, &user.tier) {
        r#"<a href="/client/admin/overview" class="btn btn-outline btn-sm" style="border-color:var(--gold);color:var(--gold);">Admin Console</a>"#
    } else {
        ""
    };

    out.push_str(&format!(
        r##"<div class="grid-2" style="margin-bottom:22px;">
  <div class="card">
    <div class="card-tag">Telemetry</div>
    <h3>7-Day Client Activity</h3>
    <svg viewBox="0 0 430 124" style="width:100%;height:auto;display:block;margin-top:8px;">{bars}</svg>
  </div>
  <div class="card">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px;">
      <div><div class="card-tag">Pipeline</div><h3 style="margin-bottom:0;">Client Sync Flow</h3></div>
      <a href="/client/user/plans" class="btn btn-outline btn-sm">Upgrade Plan</a>
    </div>
    <svg viewBox="0 0 440 135" style="width:100%;height:auto;display:block;">
      <rect x="6" y="34" width="90" height="58" rx="8" fill="#0D1017" stroke="#252A36"/>
      <text x="51" y="57" text-anchor="middle" fill="#C8A45D" font-size="10" font-weight="700" font-family="JetBrains Mono,monospace">ACCOUNT</text>
      <text x="51" y="74" text-anchor="middle" fill="#EEF1F7" font-size="11" font-weight="600">{tier}</text>
      <line class="nk-flow-line" x1="96" y1="63" x2="116" y2="63" stroke="#C8A45D" stroke-width="1.6"/>
      <rect x="118" y="34" width="90" height="58" rx="8" fill="#0D1017" stroke="#4F9D69"/>
      <text x="163" y="57" text-anchor="middle" fill="#4F9D69" font-size="10" font-weight="700" font-family="JetBrains Mono,monospace">TLS 1.3</text>
      <text x="163" y="74" text-anchor="middle" fill="#EEF1F7" font-size="11" font-weight="600">Verified</text>
      <line class="nk-flow-line" x1="208" y1="63" x2="228" y2="63" stroke="#C8A45D" stroke-width="1.6"/>
      <rect x="230" y="34" width="90" height="58" rx="8" fill="#0D1017" stroke="{hc}"/>
      <text x="275" y="57" text-anchor="middle" fill="{hc}" font-size="10" font-weight="700" font-family="JetBrains Mono,monospace">HWID</text>
      <text x="275" y="74" text-anchor="middle" fill="#EEF1F7" font-size="11" font-weight="600">{hs}</text>
      <line class="nk-flow-line" x1="320" y1="63" x2="340" y2="63" stroke="#C8A45D" stroke-width="1.6"/>
      <rect x="342" y="34" width="92" height="58" rx="8" fill="#0D1017" stroke="#C8A45D"/>
      <text x="388" y="57" text-anchor="middle" fill="#C8A45D" font-size="10" font-weight="700" font-family="JetBrains Mono,monospace">PAYLOADS</text>
      <text x="388" y="74" text-anchor="middle" fill="#EEF1F7" font-size="11" font-weight="600">{payload_count} Ready</text>
    </svg>
  </div>
</div>
<div class="grid-2">
  <div class="card">
    <h3>License &amp; Client Binding</h3>
    <div class="kv"><span class="k">Username</span><span class="v">{u}</span></div>
    <div class="kv"><span class="k">License Key</span><span class="v" style="color:var(--gold);">{lk}</span></div>
    <div class="kv"><span class="k">Bound HWID</span><span class="v">{hwid_disp}</span></div>
    <div class="kv"><span class="k">Last Client Hash</span><span class="v">{hash_disp}</span></div>
    <div class="kv"><span class="k">Last Client Login</span><span class="v">{last_login_disp}</span></div>
    <form method="post" action="/client/user/dashboard/hwid-reset" style="margin-top:16px;">
      <input type="hidden" name="csrf" value="{csrf_esc}">
      <button type="submit" class="btn btn-outline btn-sm">Reset HWID Binding</button>
    </form>
  </div>
  <div class="card">
    <h3>Desktop Client Quick Sync</h3>
    <p style="margin-bottom:14px;">Launch <span class="mono">NexusKing.exe</span> and authenticate using either your License Key or <span class="mono">username:password</span>:</p>
    <div style="background:var(--editor);border:1px solid var(--border);border-radius:6px;padding:12px;font-size:12.5px;" class="mono">
      Host: https://client.mmovn.space<br>Key : {lk}<br>Auth: {u}:&lt;your_password&gt;
    </div>
    <div style="margin-top:16px;display:flex;gap:10px;flex-wrap:wrap;">
      <a href="/client/user/payloads" class="btn btn-sm">Browse Payloads</a>
      <a href="/client/user/plans" class="btn btn-outline btn-sm">Plans &amp; Billing</a>
      <a href="/client/user/security" class="btn btn-outline btn-sm">Security Logs</a>
      <a href="/client/user/settings" class="btn btn-outline btn-sm">Settings</a>
      {admin_btn}
    </div>
  </div>
</div>"##,
        tier = esc(&user.tier),
        hs = hwid_short.0,
        hc = hwid_short.1,
        u = esc(&user.username),
        lk = esc(&user.license_key),
        csrf_esc = esc(csrf)
    ));
    out.push_str(&render_shell_end());
    out
}

pub fn render_payloads(user: &UserRow, payloads: &[PayloadRow], csrf: &str) -> String {
    let mut out = render_head("Payloads — NexusKing", "Server-gated payloads.");
    out.push_str(&render_app_shell_start(user, "payloads", "Server-Gated Payloads", payloads.len() as i64, csrf));
    out.push_str(r#"<div class="grid-3">"#);
    for p in payloads {
        let locked = crate::config::tier_rank(&user.tier) < crate::config::tier_rank(&p.min_tier);
        let btn = if locked {
            format!(r#"<span class="pill pill-warn" style="font-size:11px;">Requires {}</span>"#, esc(&p.min_tier))
        } else {
            format!(r#"<a class="btn btn-sm" href="/client/user/payloads/download/{}">Download .lua</a>"#, urlencoding::encode(&p.id))
        };
        out.push_str(&format!(
            r#"<div class="card" style="display:flex;flex-direction:column;justify-content:space-between;gap:12px;">
  <div>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
      <span class="pill pill-gold">{tier}</span><span class="mono" style="font-size:12px;color:var(--dim);">v{ver}</span>
    </div>
    <h3>{title}</h3>
    <div class="mono" style="font-size:12px;color:var(--muted);">id: {id}</div>
  </div>
  <div style="display:flex;align-items:center;justify-content:space-between;padding-top:12px;border-top:1px solid var(--border-soft);">
    <span style="font-size:11.5px;color:var(--dim);">Updated {dt}</span>{btn}
  </div>
</div>"#,
            tier = esc(&p.min_tier),
            ver = esc(&p.version),
            title = esc(&p.title),
            id = esc(&p.id),
            dt = fmt_utc(p.updated_at, "%Y-%m-%d")
        ));
    }
    out.push_str("</div>");
    out.push_str(&render_shell_end());
    out
}

pub fn render_plans(user: &UserRow, payload_count: i64, orders: &[OrderRow], err: &str, msg: &str, csrf: &str) -> String {
    let mut out = render_head("Plans & Billing — NexusKing", "Upgrade your NexusKing plan.");
    out.push_str(&render_app_shell_start(user, "plans", "Plans & Billing", payload_count, csrf));
    if !err.is_empty() { out.push_str(&format!(r#"<div class="alert alert-err">{}</div>"#, esc(err))); }
    if !msg.is_empty() { out.push_str(&format!(r#"<div class="alert alert-ok">{}</div>"#, esc(msg))); }
    let mut rows = String::new();
    if orders.is_empty() {
        rows.push_str(r#"<tr><td colspan="4" style="color:var(--muted);">No upgrade orders submitted yet.</td></tr>"#);
    } else {
        for o in orders {
            let cls = match o.status.as_str() { "approved" => "pill-ok", "rejected" => "pill-warn", _ => "pill-gold" };
            rows.push_str(&format!(
                r#"<tr><td class="mono">{}</td><td>{}</td><td><span class="pill {cls}" style="padding:2px 8px;font-size:11px;">{}</span></td><td class="mono">{}</td></tr>"#,
                esc(&o.requested_tier), esc(&o.payment_method), esc(&o.status), fmt_utc(o.created_at, "%Y-%m-%d %H:%M")
            ));
        }
    }
    let u_esc = esc(&user.username);
    let u_url = urlencoding::encode(&user.username);
    out.push_str(&format!(
        r#"<div class="grid-2">
  <div class="card">
    <h3>Submit Upgrade Order</h3>
    <p>Choose your target tier and scan the MB Bank VietQR below. Once verified, your license key upgrades automatically.</p>
    <form method="post" action="/client/user/plans/order">
      <input type="hidden" name="csrf" value="{csrf_esc}">
      <label for="nkReqTier">Target Plan</label>
      <select id="nkReqTier" name="requested_tier" onchange="nkUpdateQr()"><option value="Pro">Pro — $9 (1 Month · Full Features)</option><option value="Ultimate">Ultimate — $20 (3 Months · Full + 2 Bonus Months)</option></select>
      <label for="nkPayMethod">Payment Method</label>
      <select id="nkPayMethod" name="payment_method" onchange="nkUpdateQr()"><option value="Bank Transfer / VietQR">Bank Transfer / VietQR (MB Bank)</option><option value="Crypto USDT">Crypto (USDT TRC20)</option><option value="Card / PayPal">Card / PayPal</option></select>
      <div id="nkQrBox" style="margin-top:16px;padding:14px;border-radius:10px;background:var(--editor);border:1px solid var(--border);display:flex;gap:14px;align-items:center;flex-wrap:wrap;">
        <img id="nkQrImg" src="https://img.vietqr.io/image/MB-0899256226-compact2.png?amount=230000&addInfo=NK-{u_url}&accountName=HO%20DUC%20MINH" alt="MB Bank VietQR" style="width:136px;height:136px;border-radius:8px;background:#fff;padding:4px;flex-shrink:0;">
        <div style="min-width:0;flex:1;">
          <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.08em;color:var(--gold);font-weight:700;margin-bottom:4px;">MB Bank Transfer</div>
          <div class="kv" style="padding:5px 0;"><span class="k">Bank</span><span class="v">MB Bank</span></div>
          <div class="kv" style="padding:5px 0;"><span class="k">Account Name</span><span class="v">HO DUC MINH</span></div>
          <div class="kv" style="padding:5px 0;"><span class="k">Account No.</span><span class="v" style="color:var(--gold);">0899256226</span></div>
          <div class="kv" style="padding:5px 0;border-bottom:none;"><span class="k">Amount / Memo</span><span class="v" id="nkQrMeta">230,000 VND &middot; NK-{u_esc}</span></div>
        </div>
      </div>
      <label for="nkOrderNote">Transaction Reference / Note</label>
      <input id="nkOrderNote" type="text" name="order_note" maxlength="160" placeholder="Optional transfer memo">
      <button type="submit" class="btn" style="margin-top:16px;">Submit Upgrade Request</button>
    </form>
  </div>
  <div class="card">
    <h3>Recent Orders</h3>
    <div class="table-wrap" style="margin-top:12px;"><table><thead><tr><th>Tier</th><th>Method</th><th>Status</th><th>Date (UTC)</th></tr></thead><tbody>{rows}</tbody></table></div>
  </div>
</div>
<script>
function nkUpdateQr(){{
  var t=document.getElementById('nkReqTier'),pm=document.getElementById('nkPayMethod'),b=document.getElementById('nkQrBox'),im=document.getElementById('nkQrImg'),mt=document.getElementById('nkQrMeta');
  if(!t||!b)return;
  var isB=!pm||pm.value.indexOf('VietQR')!==-1;
  b.style.display=isB?'flex':'none';
  if(!isB)return;
  var amt=t.value==='Ultimate'?510000:230000;
  var af=t.value==='Ultimate'?'510,000 VND':'230,000 VND';
  if(im)im.src='https://img.vietqr.io/image/MB-0899256226-compact2.png?amount='+amt+'&addInfo=NK-{u_url}&accountName=HO%20DUC%20MINH';
  if(mt)mt.textContent=af+' \u00b7 NK-{u_esc}';
}}
nkUpdateQr();
</script>"#,
        csrf_esc = esc(csrf)
    ));
    out.push_str(&render_shell_end());
    out
}

pub fn render_security(user: &UserRow, payload_count: i64, audits: &[AuditRow], csrf: &str) -> String {
    let mut out = render_head("Security & Audit — NexusKing", "Account security logs.");
    out.push_str(&render_app_shell_start(user, "security", "Security & Audit Telemetry", payload_count, csrf));
    let mut rows = String::new();
    if audits.is_empty() {
        rows.push_str(r#"<tr><td colspan="4" style="color:var(--muted);">No security events recorded yet.</td></tr>"#);
    } else {
        for a in audits {
            rows.push_str(&format!(
                r#"<tr><td class="mono">{}</td><td><span class="pill" style="padding:2px 8px;font-size:11px;">{}</span></td><td class="mono">{}</td><td class="mono">{}</td></tr>"#,
                fmt_utc(a.created_at, "%Y-%m-%d %H:%M:%S"),
                esc(&a.action),
                esc(a.detail.as_deref().unwrap_or("")),
                esc(a.ip.as_deref().unwrap_or(""))
            ));
        }
    }
    out.push_str(&format!(
        r#"<div class="card"><h3>Account Security &amp; Audit History</h3><div class="table-wrap" style="margin-top:14px;"><table><thead><tr><th>Timestamp (UTC)</th><th>Action</th><th>Detail</th><th>Source IP</th></tr></thead><tbody>{rows}</tbody></table></div></div>"#
    ));
    out.push_str(&render_shell_end());
    out
}

pub fn render_settings(user: &UserRow, payload_count: i64, err: &str, msg: &str, csrf: &str) -> String {
    let mut out = render_head("Account Settings — NexusKing", "Manage profile and security.");
    out.push_str(&render_app_shell_start(user, "settings", "Account Settings", payload_count, csrf));
    if !err.is_empty() { out.push_str(&format!(r#"<div class="alert alert-err">{}</div>"#, esc(err))); }
    if !msg.is_empty() { out.push_str(&format!(r#"<div class="alert alert-ok">{}</div>"#, esc(msg))); }
    let hw = user.hwid.as_deref().filter(|s| !s.is_empty()).unwrap_or("Unbound");
    out.push_str(&format!(
        r#"<div class="card" style="margin-bottom:22px;">
  <h3>Profile &amp; Contact Information</h3>
  <form method="post" action="/client/user/settings/profile">
    <input type="hidden" name="csrf" value="{csrf_esc}">
    <div class="grid-3" style="gap:14px;">
      <div><label>Display Name</label><input type="text" name="display_name" maxlength="40" value="{dn}"></div>
      <div><label>Email Address</label><input type="text" name="email" maxlength="100" value="{em}"></div>
      <div><label>Discord / Telegram</label><input type="text" name="discord" maxlength="48" value="{dc}"></div>
    </div>
    <div style="margin-top:16px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">
      <span class="mono" style="font-size:12px;color:var(--muted);">Account: {u} &middot; Tier: {tier}</span>
      <button type="submit" class="btn">Save Profile</button>
    </div>
  </form>
</div>
<div class="grid-2">
  <div class="card">
    <h3>Change Account Password</h3>
    <form method="post" action="/client/user/settings/password">
      <input type="hidden" name="csrf" value="{csrf_esc}">
      <label>Current Password</label><input type="password" name="cur_password" required>
      <label>New Password (min 8 chars)</label><input type="password" name="new_password" required>
      <button type="submit" class="btn" style="margin-top:16px;">Update Password</button>
    </form>
  </div>
  <div class="card">
    <h3>Hardware Binding</h3>
    <p>Clear your HWID lock here before signing in on a new Windows workstation.</p>
    <div class="kv" style="margin-top:12px;"><span class="k">Current HWID</span><span class="v">{hw_esc}</span></div>
    <form method="post" action="/client/user/settings/hwid-reset" style="margin-top:16px;">
      <input type="hidden" name="csrf" value="{csrf_esc}">
      <button type="submit" class="btn btn-outline">Clear HWID Lock</button>
    </form>
  </div>
</div>"#,
        csrf_esc = esc(csrf),
        dn = esc(user.display_name.as_deref().unwrap_or("")),
        em = esc(user.email.as_deref().unwrap_or("")),
        dc = esc(user.discord.as_deref().unwrap_or("")),
        u = esc(&user.username),
        tier = esc(&user.tier),
        hw_esc = esc(hw)
    ));
    out.push_str(&render_shell_end());
    out
}

pub fn render_admin(
    user: &UserRow,
    tab: &str,
    users: &[UserRow],
    orders: &[OrderRow],
    payloads: &[PayloadRow],
    audits: &[AuditRow],
    err: &str,
    msg: &str,
    csrf: &str,
) -> String {
    let heading = match tab {
        "users" => "Users & License Keys",
        "payloads" => "Server Payloads",
        "audit" => "Global Audit Stream",
        _ => "Enterprise Admin Overview",
    };
    let mut out = render_head("Admin Console — NexusKing", "Enterprise administration.");
    out.push_str(&render_admin_shell_start(
        user,
        tab,
        heading,
        users.len() as i64,
        payloads.len() as i64,
        csrf,
    ));
    if !err.is_empty() { out.push_str(&format!(r#"<div class="alert alert-err">{}</div>"#, esc(err))); }
    if !msg.is_empty() { out.push_str(&format!(r#"<div class="alert alert-ok">{}</div>"#, esc(msg))); }

    let active_cls = |t: &str| if tab == t { "active" } else { "" };
    let csrf_esc = esc(csrf);

    let mut recent_users_rows = String::new();
    for u in users.iter().take(5) {
        let sc = if u.status == "active" { "pill-ok" } else { "pill-warn" };
        recent_users_rows.push_str(&format!(
            r#"<tr><td><strong>{}</strong></td><td class="mono">{}</td><td><span class="pill {sc}" style="padding:2px 8px;font-size:11px;">{}</span></td></tr>"#,
            esc(&u.username), esc(&u.tier), esc(&u.status)
        ));
    }
    let mut recent_audit_rows = String::new();
    for a in audits.iter().take(5) {
        recent_audit_rows.push_str(&format!(
            r#"<tr><td>{}</td><td><span class="pill" style="padding:2px 8px;font-size:11px;">{}</span></td><td class="mono">{}</td></tr>"#,
            esc(a.username.as_deref().unwrap_or("-")), esc(&a.action), fmt_utc(a.created_at, "%m-%d %H:%M")
        ));
    }

    let mut all_user_rows = String::new();
    for u in users {
        let sc = if u.status == "active" { "pill-ok" } else { "pill-warn" };
        let hw = u.hwid.as_deref().filter(|s| !s.is_empty()).map(|s| esc(&s.chars().take(10).collect::<String>()) + "...").unwrap_or_else(|| r#"<span style="color:var(--muted)">Unbound</span>"#.to_string());
        let opts = ["Standard", "Pro", "Enterprise"]
            .iter()
            .map(|tr| format!(r#"<option value="{tr}" {}>{tr}</option>"#, if u.tier == *tr { "selected" } else { "" }))
            .collect::<String>();
        let ban_btn = if u.id != user.id {
            let next_op = if u.status == "active" { "ban" } else { "unban" };
            let next_lbl = if u.status == "active" { "Suspend" } else { "Restore" };
            format!(
                r#"<form method="post" action="/client/admin/users/update" style="display:inline;"><input type="hidden" name="csrf" value="{csrf_esc}"><input type="hidden" name="target_uid" value="{}"><input type="hidden" name="op" value="{next_op}"><button type="submit" class="btn btn-outline btn-sm">{next_lbl}</button></form>"#,
                u.id
            )
        } else {
            String::new()
        };
        all_user_rows.push_str(&format!(
            r#"<tr><td><strong>{un}</strong></td><td class="mono">{lk}</td><td><form method="post" action="/client/admin/users/update" style="display:inline-flex;"><input type="hidden" name="csrf" value="{csrf_esc}"><input type="hidden" name="target_uid" value="{uid}"><input type="hidden" name="op" value="set_tier"><select name="new_tier" onchange="this.form.submit()" style="padding:4px 6px;font-size:11.5px;width:auto;">{opts}</select></form></td><td class="mono">{hw}</td><td><span class="pill {sc}" style="padding:2px 8px;font-size:11px;">{st}</span></td><td><div style="display:flex;gap:6px;flex-wrap:wrap;"><form method="post" action="/client/admin/users/update" style="display:inline;"><input type="hidden" name="csrf" value="{csrf_esc}"><input type="hidden" name="target_uid" value="{uid}"><input type="hidden" name="op" value="reset_hwid"><button type="submit" class="btn btn-outline btn-sm">Reset HWID</button></form><form method="post" action="/client/admin/users/update" style="display:inline;"><input type="hidden" name="csrf" value="{csrf_esc}"><input type="hidden" name="target_uid" value="{uid}"><input type="hidden" name="op" value="regen_key"><button type="submit" class="btn btn-outline btn-sm">New Key</button></form>{ban_btn}</div></td></tr>"#,
            uid = u.id, un = esc(&u.username), lk = esc(&u.license_key), st = esc(&u.status)
        ));
    }

    let mut order_rows = String::new();
    for o in orders {
        let cls = match o.status.as_str() { "approved" => "pill-ok", "rejected" => "pill-warn", _ => "pill-gold" };
        let btns = if o.status == "pending" {
            format!(
                r#"<div style="display:flex;gap:6px;"><form method="post" action="/client/admin/orders/update" style="display:inline;"><input type="hidden" name="csrf" value="{csrf_esc}"><input type="hidden" name="order_id" value="{}"><input type="hidden" name="op" value="approve"><button type="submit" class="btn btn-sm">Approve</button></form><form method="post" action="/client/admin/orders/update" style="display:inline;"><input type="hidden" name="csrf" value="{csrf_esc}"><input type="hidden" name="order_id" value="{}"><input type="hidden" name="op" value="reject"><button type="submit" class="btn btn-outline btn-sm">Reject</button></form></div>"#,
                o.id, o.id
            )
        } else {
            r#"<span style="color:var(--dim);font-size:12px;">Processed</span>"#.to_string()
        };
        order_rows.push_str(&format!(
            r#"<tr><td>{}</td><td class="mono">{}</td><td>{}</td><td><span class="pill {cls}" style="padding:2px 8px;font-size:11px;">{}</span></td><td>{btns}</td></tr>"#,
            esc(&o.username), esc(&o.requested_tier), esc(&o.payment_method), esc(&o.status)
        ));
    }

    let mut payload_rows = String::new();
    for p in payloads {
        payload_rows.push_str(&format!(
            r#"<tr><td class="mono">{id}</td><td>{t}</td><td class="mono">{v}</td><td><span class="pill pill-gold" style="padding:2px 8px;font-size:11px;">{mt}</span></td><td><form method="post" action="/client/admin/payloads/delete" style="display:inline;"><input type="hidden" name="csrf" value="{csrf_esc}"><input type="hidden" name="p_id" value="{id}"><button type="submit" class="btn btn-outline btn-sm">Delete</button></form></td></tr>"#,
            id = esc(&p.id), t = esc(&p.title), v = esc(&p.version), mt = esc(&p.min_tier)
        ));
    }

    let mut audit_rows = String::new();
    for a in audits {
        audit_rows.push_str(&format!(
            r#"<tr><td class="mono">{}</td><td>{}</td><td><span class="pill" style="padding:2px 8px;font-size:11px;">{}</span></td><td class="mono">{}</td><td class="mono">{}</td></tr>"#,
            fmt_utc(a.created_at, "%Y-%m-%d %H:%M:%S"),
            esc(a.username.as_deref().unwrap_or("-")),
            esc(&a.action),
            esc(a.detail.as_deref().unwrap_or("")),
            esc(a.ip.as_deref().unwrap_or(""))
        ));
    }

    out.push_str(&format!(
        r#"<section id="tab-overview" class="admin-panel {ov}">
  <div class="grid-3" style="margin-bottom:22px;">
    <div class="card"><div class="card-tag">Accounts</div><div style="font-size:28px;font-weight:700;">{uc}</div><p>Total registered users</p></div>
    <div class="card"><div class="card-tag">Payloads</div><div style="font-size:28px;font-weight:700;">{pc}</div><p>Active server scripts</p></div>
    <div class="card"><div class="card-tag">Orders</div><div style="font-size:28px;font-weight:700;">{oc}</div><p>Recent billing requests</p></div>
  </div>
  <div class="grid-2">
    <div class="card"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;"><h3 style="margin:0;">Recent Users</h3><a href="/client/admin/users" data-admin-tab="users" class="btn btn-outline btn-sm">Manage All &rarr;</a></div><div class="table-wrap"><table><thead><tr><th>User</th><th>Tier</th><th>Status</th></tr></thead><tbody>{recent_users_rows}</tbody></table></div></div>
    <div class="card"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;"><h3 style="margin:0;">Latest Audit Activity</h3><a href="/client/admin/audit" data-admin-tab="audit" class="btn btn-outline btn-sm">Full Stream &rarr;</a></div><div class="table-wrap"><table><thead><tr><th>User</th><th>Action</th><th>Time (UTC)</th></tr></thead><tbody>{recent_audit_rows}</tbody></table></div></div>
  </div>
</section>
<section id="tab-users" class="admin-panel {us}">
  <div class="card" style="margin-bottom:22px;">
    <h3>Provision User / License Key</h3>
    <form method="post" action="/client/admin/users/create" autocomplete="off">
      <input type="hidden" name="csrf" value="{csrf_esc}">
      <div class="grid-3" style="gap:14px;">
        <div><label>Username</label><input type="text" name="a_username" required></div>
        <div><label>Password</label><input type="password" name="a_password" required></div>
        <div><label>License Tier</label><select name="a_tier"><option value="Standard">Standard</option><option value="Pro">Pro</option><option value="Enterprise">Enterprise</option></select></div>
      </div>
      <button type="submit" class="btn" style="margin-top:14px;">Create User &amp; Generate Key</button>
    </form>
  </div>
  <div class="card" style="margin-bottom:22px;"><h3>All Registered Users &amp; Keys</h3><div class="table-wrap" style="margin-top:12px;"><table><thead><tr><th>User</th><th>License Key</th><th>Tier</th><th>HWID</th><th>Status</th><th>Actions</th></tr></thead><tbody>{all_user_rows}</tbody></table></div></div>
  <div class="card"><h3>Upgrade Orders</h3><div class="table-wrap" style="margin-top:12px;"><table><thead><tr><th>User</th><th>Tier</th><th>Method</th><th>Status</th><th>Action</th></tr></thead><tbody>{order_rows}</tbody></table></div></div>
</section>
<section id="tab-payloads" class="admin-panel {pl}">
  <div class="grid-2">
    <div class="card">
      <h3>Publish / Update Server Payload</h3>
      <form method="post" action="/client/admin/payloads/save">
        <input type="hidden" name="csrf" value="{csrf_esc}">
        <label>Payload ID (slug)</label><input type="text" name="p_id" placeholder="core_runtime" required>
        <label>Display Title</label><input type="text" name="p_title" placeholder="NexusKing Core Runtime" required>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
          <div><label>Version</label><input type="text" name="p_version" value="1.0.0" required></div>
          <div><label>Minimum Tier</label><select name="p_tier"><option value="Standard">Standard</option><option value="Pro">Pro</option><option value="Enterprise">Enterprise</option></select></div>
        </div>
        <label>Lua Source Content</label><textarea name="p_content" required></textarea>
        <button type="submit" class="btn" style="margin-top:14px;">Save &amp; Sync Payload</button>
      </form>
    </div>
    <div class="card"><h3>Active Server Payloads ({pc})</h3><div class="table-wrap" style="margin-top:12px;"><table><thead><tr><th>ID</th><th>Title</th><th>Ver</th><th>Tier</th><th>Action</th></tr></thead><tbody>{payload_rows}</tbody></table></div></div>
  </div>
</section>
<section id="tab-audit" class="admin-panel {au}">
  <div class="card"><h3>Global Security &amp; Telemetry Stream</h3><div class="table-wrap" style="margin-top:12px;"><table><thead><tr><th>Time (UTC)</th><th>User</th><th>Action</th><th>Detail</th><th>IP</th></tr></thead><tbody>{audit_rows}</tbody></table></div></div>
</section>
<script>
(function(){{
  var titles={{"overview":"Enterprise Admin Overview","users":"Users & License Keys","payloads":"Server Payloads","audit":"Global Audit Stream"}};
  var headEl=document.getElementById('nkAdminHeading');
  function switchTab(name,push){{
    if(!titles[name])name='overview';
    document.querySelectorAll('.admin-panel').forEach(function(p){{p.classList.toggle('active',p.id==='tab-'+name);}});
    document.querySelectorAll('.side-link[data-admin-tab]').forEach(function(a){{a.classList.toggle('active',a.getAttribute('data-admin-tab')===name);}});
    if(headEl)headEl.textContent=titles[name];
    if(push&&window.history&&history.pushState)history.pushState({{tab:name}},'','/client/admin/'+name);
  }}
  document.addEventListener('click',function(e){{
    var a=e.target.closest('a[data-admin-tab]');
    if(!a||e.metaKey||e.ctrlKey||e.shiftKey)return;
    e.preventDefault();switchTab(a.getAttribute('data-admin-tab'),true);
  }});
  window.addEventListener('popstate',function(e){{
    var m=window.location.pathname.match(/\/client\/admin\/(overview|users|payloads|audit)/);
    switchTab((e.state&&e.state.tab)||(m&&m[1])||'overview',false);
  }});
}})();
</script>"#,
        ov = active_cls("overview"),
        us = active_cls("users"),
        pl = active_cls("payloads"),
        au = active_cls("audit"),
        uc = users.len(),
        pc = payloads.len(),
        oc = orders.len()
    ));
    out.push_str(&render_shell_end());
    out
}

pub fn render_404(user: Option<&UserRow>) -> String {
    let mut out = render_head("404 — Dimension Not Found — NexusKing", "The requested NexusKing route could not be located.");
    out.push_str(&render_public_nav(user));
    let (cta_href, cta_label) = if user.is_some() {
        ("/client/user/dashboard", "Open Dashboard")
    } else {
        ("/client/auth/login", "Sign In")
    };
    out.push_str(&format!(
        r##"<main><div class="wrap" style="padding:72px 24px 88px;max-width:760px;">
  <div class="card" style="text-align:center;padding:48px 28px;border-color:rgba(200,164,93,0.34);background:rgba(16,18,27,0.86);backdrop-filter:blur(12px);">
    <div style="display:inline-flex;align-items:center;gap:8px;padding:6px 14px;border-radius:999px;border:1px solid rgba(200,164,93,0.35);background:rgba(200,164,93,0.08);color:var(--gold);font-family:'JetBrains Mono',monospace;font-size:12px;font-weight:600;letter-spacing:0.08em;text-transform:uppercase;margin-bottom:20px;">
      <span>Error 404</span><span style="opacity:0.45;">&middot;</span><span>Dimension Not Found</span>
    </div>
    <div style="font-size:clamp(64px,12vw,108px);font-weight:800;line-height:0.95;letter-spacing:-0.04em;background:linear-gradient(135deg,#F3E3BD 0%,#C8A45D 55%,#7A5C22 100%);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:14px;">404</div>
    <h1 style="font-size:clamp(22px,3.2vw,30px);font-weight:700;margin:0 0 12px;color:#EEF1F7;">Route Lost in the Multiverse</h1>
    <p style="color:var(--muted);max-width:480px;margin:0 auto 28px;line-height:1.65;">The endpoint or sector you requested does not exist, was relocated, or is sealed behind another coordinate.</p>
    <div style="display:flex;gap:12px;justify-content:center;flex-wrap:wrap;">
      <a href="/" class="btn">Return to Portal &rarr;</a>
      <a href="/client/download" class="btn btn-outline">Download Client</a>
      <a href="{cta_href}" class="btn btn-outline">{cta_label}</a>
    </div>
  </div>
</div></main>"##
    ));
    out.push_str(&render_public_footer());
    out
}

