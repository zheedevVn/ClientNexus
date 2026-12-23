<?php
// NexusKing/server/index.php
// Public Landing Page (all actions routed to dedicated endpoints)

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

// Backward-compatible route redirects
if (isset($_GET['page'])) {
    if ($_GET['page'] === 'login') { header('Location: /client/auth/login'); exit; }
    if ($_GET['page'] === 'register') { header('Location: /client/auth/register'); exit; }
}
if (isset($_GET['dl'])) {
    header('Location: /client/user/payloads?dl=' . urlencode((string)$_GET['dl']));
    exit;
}
if (isset($_GET['tab'])) {
    $map = [
        'overview' => '/client/user/dashboard',
        'payloads' => '/client/user/payloads',
        'security' => '/client/user/security',
        'settings' => '/client/user/settings',
        'admin'    => '/client/admin/overview',
    ];
    if (isset($map[$_GET['tab']])) {
        header('Location: ' . $map[$_GET['tab']]);
        exit;
    }
}

nk_render_head('NexusKing — Execution & Telemetry Platform', 'NexusKing desktop client and cloud licensing platform with multi-instance Roblox tab management, automated session logging, and HWID-bound security.');
nk_render_public_nav();
?>
<main>
  <div class="container">
    <section class="hero">
      <div>
        <div class="hero-eyebrow">NexusKing <?= htmlspecialchars(NK_CLIENT_VERSION) ?> &middot; Windows x64</div>
        <h1>Precision <span>Execution</span> &amp; Multi-Tab Control.</h1>
        <p>
          A unified desktop client and cloud licensing platform with multi-instance Roblox tab management,
          automated session logging, and synchronized account control.
        </p>
        <div class="hero-cta">
          <a href="/client/download/latest" class="btn" id="ctaDownloadExe">
            <span>Download Client (.exe)</span>
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
          </a>
          <a href="/client/auth/login" class="btn btn-outline" id="ctaSignIn">Sign In to Portal</a>
          <a href="/client/auth/register" class="btn btn-outline" id="ctaRegister">Create Account</a>
        </div>
        <div class="hero-metrics">
          <div><div class="metric-val">Multi-Tab</div><div class="metric-lbl">Concurrent Instances</div></div>
          <div><div class="metric-val">Cloud Sync</div><div class="metric-lbl">Authenticated Delivery</div></div>
          <div><div class="metric-val">HWID Locked</div><div class="metric-lbl">Device-Bound Access</div></div>
        </div>
      </div>

      <div class="hero-orbit">
        <div class="orbit-ring" aria-hidden="true"></div>
        <div class="orbit-ring-2" aria-hidden="true"></div>
        <div class="preview-win" id="workspacePreview">
          <div class="preview-bar">
            <div class="preview-dots"><i></i><i></i><i></i></div>
            <span class="mono" id="previewFileName">NexusKing &mdash; main.lua</span>
            <span style="color:var(--ok);font-weight:600;font-size:11px;">ACTIVE</span>
          </div>
          <div class="preview-tabs" role="tablist" aria-label="Workspace Scripts">
            <button type="button" class="preview-tab active" data-tab="main" role="tab" aria-selected="true">main.lua</button>
            <button type="button" class="preview-tab" data-tab="autologin" role="tab" aria-selected="false">autologin.lua</button>
            <button type="button" class="preview-tab" data-tab="telemetry" role="tab" aria-selected="false">telemetry.lua</button>
          </div>
          <pre class="preview-code mono" id="previewCode"></pre>
          <div class="preview-console mono">
            <span id="previewConsoleOut">Ready &middot; Click Run Sim to test workspace attach</span>
            <div style="display:flex;gap:6px;">
              <button type="button" class="icon-btn" id="btnCopyCode" aria-label="Copy snippet">
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                <span id="btnCopyLabel">Copy</span>
              </button>
              <button type="button" class="icon-btn" id="btnRunSim" aria-label="Run simulation" style="border-color:rgba(200,164,93,0.4);color:var(--gold);">
                <svg width="13" height="13" viewBox="0 0 24 24" fill="currentColor"><polygon points="6 4 20 12 6 20 6 4"/></svg>
                <span>Run Sim</span>
              </button>
            </div>
          </div>
          <div class="preview-foot">
            <span>&#9679; Synced: client.mmovn.space</span>
            <span>TLS 1.3 &middot; Verified</span>
          </div>
        </div>
      </div>
    </section>

    <section id="features" class="band reveal">
      <div class="sec-head">
        <div class="sec-kicker">Core Capabilities</div>
        <h2 class="sec-title">Engineered for Speed and Control</h2>
        <p class="sec-sub">Unified workspace management, multi-tab control, and synchronized cloud licensing built for Windows x64.</p>
      </div>
      <div class="grid-3">
        <div class="card">
          <div class="card-head">
            <div class="card-icon">
              <svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><line x1="3" y1="10" x2="21" y2="10"/><line x1="9" y1="4" x2="9" y2="10"/></svg>
            </div>
            <div>
              <div class="card-tag">Concurrency</div>
              <h3>Multi-Tab Manager</h3>
            </div>
          </div>
          <p>Launch, switch, attach, and close multiple independent Roblox tabs from a single control panel with isolated script states.</p>
          <div class="card-meta"><span>Isolated Runtime</span><span>Auto-Attach</span></div>
        </div>
        <div class="card">
          <div class="card-head">
            <div class="card-icon">
              <svg viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
            </div>
            <div>
              <div class="card-tag">Telemetry</div>
              <h3>Session Logging</h3>
            </div>
          </div>
          <p>Automatic attach-triggered execution logs and organized workspace tabs for clean script debugging and audit history.</p>
          <div class="card-meta"><span>Real-Time Output</span><span>Audit Trail</span></div>
        </div>
        <div class="card">
          <div class="card-head">
            <div class="card-icon">
              <svg viewBox="0 0 24 24"><path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/></svg>
            </div>
            <div>
              <div class="card-tag">Delivery</div>
              <h3>Cloud-Gated Sync</h3>
            </div>
          </div>
          <p>Access your payloads and runtime modules only after active server authentication and device HWID verification.</p>
          <div class="card-meta"><span>TLS 1.3</span><span>HWID Verified</span></div>
        </div>
      </div>
    </section>

    <section id="workflow" class="band reveal">
      <div class="sec-head">
        <div class="sec-kicker">Workflow</div>
        <h2 class="sec-title">From Portal Sign-In to Active Session</h2>
        <p class="sec-sub">Three streamlined steps keep your desktop client synchronized with your web account.</p>
      </div>
      <div class="grid-3">
        <div class="card">
          <div class="step-num">Step 01</div>
          <h3>Create &amp; Bind Account</h3>
          <p>Register on the portal to receive your unique <span class="mono">NK-XXXX</span> license key. Your first client login locks safely to your machine HWID.</p>
        </div>
        <div class="card">
          <div class="step-num">Step 02</div>
          <h3>Authenticate Desktop Client</h3>
          <p>Launch <span class="mono">NexusKing.exe</span> and sign in with your license key or portal credentials over encrypted TLS 1.3.</p>
        </div>
        <div class="card">
          <div class="step-num">Step 03</div>
          <h3>Attach &amp; Execute</h3>
          <p>Open multiple workspace tabs, pull synced cloud payloads, and monitor live session telemetry directly from your dashboard.</p>
        </div>
      </div>
    </section>

    <section id="architecture" class="band reveal">
      <div class="sec-head">
        <div class="sec-kicker">Platform Security</div>
        <h2 class="sec-title">Protected Account &amp; Device Access</h2>
        <p class="sec-sub">Every session is verified against the central portal before unlocking client features.</p>
      </div>
      <div class="grid-2">
        <div class="card">
          <div class="card-head">
            <div class="card-icon">
              <svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            </div>
            <div>
              <div class="card-tag">Encryption</div>
              <h3>Centralized Authentication</h3>
            </div>
          </div>
          <p>Sign in with your account credentials or issued license key, synchronized directly with <span class="mono">client.mmovn.space</span> using BCrypt and AES-256-GCM payload bundles.</p>
          <div class="card-meta"><span>BCrypt Cost 11</span><span>AES-256-GCM</span></div>
        </div>
        <div class="card">
          <div class="card-head">
            <div class="card-icon">
              <svg viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            </div>
            <div>
              <div class="card-tag">Device Lock</div>
              <h3>HWID Self-Service</h3>
            </div>
          </div>
          <p>Hardware-bound licenses protect your account against unauthorized sharing while allowing instant self-service resets from your web dashboard.</p>
          <div class="card-meta"><span>1-Click Reset</span><span>Portal Managed</span></div>
        </div>
      </div>
    </section>

    <section id="pricing" class="band reveal">
      <div class="sec-head">
        <div class="sec-kicker">Licensing</div>
        <h2 class="sec-title">Synchronized Account Tiers</h2>
        <p class="sec-sub">One account across the web management portal and the native Windows client.</p>
      </div>
      <div class="grid-3">
        <div class="card price-card">
          <div>
            <span class="pill">Standard</span>
            <div class="price-num">$0 <span>/ month</span></div>
            <ul class="feat-list">
              <li>1 HWID-bound Windows device</li>
              <li>Server-gated Core Runtime</li>
              <li>Attach-triggered session logging</li>
              <li>Web portal HWID self-reset</li>
            </ul>
          </div>
          <a href="/client/auth/register" class="btn btn-outline">Create Free Account</a>
        </div>
        <div class="card price-card featured">
          <div>
            <span class="pill pill-gold">Pro &middot; Full Features</span>
            <div class="price-num">$9 <span>/ 1 month</span></div>
            <ul class="feat-list">
              <li>Full access to all features &amp; payloads</li>
              <li>Encrypted AES-256-GCM bundles</li>
              <li>Multi-tab instance presets</li>
              <li>30-day audit telemetry retention</li>
            </ul>
          </div>
          <a href="/client/auth/login" class="btn">Get Pro (1 Month)</a>
        </div>
        <div class="card price-card">
          <div>
            <span class="pill pill-ok">Ultimate &middot; +2 Bonus Months</span>
            <div class="price-num">$20 <span>/ 3 months</span></div>
            <ul class="feat-list">
              <li>Everything in Pro (Full Features)</li>
              <li>Includes +2 bonus months (3 months total)</li>
              <li>Priority zero-queue cloud sync</li>
              <li>Priority support &amp; fast HWID recovery</li>
            </ul>
          </div>
          <a href="/client/auth/login" class="btn btn-outline">Get Ultimate (3 Months)</a>
        </div>
      </div>
    </section>

    <section id="faq" class="band reveal">
      <div class="sec-head">
        <div class="sec-kicker">FAQ</div>
        <h2 class="sec-title">Frequently Asked Questions</h2>
        <p class="sec-sub">Quick answers about licensing, hardware binding, and desktop synchronization.</p>
      </div>
      <div class="faq-list">
        <details class="faq-item" open>
          <summary>
            <span>How does HWID binding and self-reset work?</span>
            <svg viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>
          </summary>
          <div class="faq-body">
            Your license binds automatically to the first Windows x64 machine you log in from. If you upgrade hardware or switch PCs, open your web dashboard and click <strong>Reset HWID Binding</strong> to clear the lock immediately.
          </div>
        </details>
        <details class="faq-item">
          <summary>
            <span>Can I sign in with a license key instead of a password?</span>
            <svg viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>
          </summary>
          <div class="faq-body">
            Yes. Both the web portal and <span class="mono">NexusKing.exe</span> accept either your <span class="mono">username:password</span> pair or your issued <span class="mono">NK-XXXX-XXXX-XXXX</span> license key.
          </div>
        </details>
        <details class="faq-item">
          <summary>
            <span>What happens when a new payload version is published?</span>
            <svg viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>
          </summary>
          <div class="faq-body">
            Authorized payloads are delivered directly from <span class="mono">client.mmovn.space</span> after session verification, ensuring your desktop workspace stays up to date without manual file replacement.
          </div>
        </details>
      </div>
    </section>
  </div>
</main>

<footer>
  <div class="container">
    <div class="foot-grid">
      <div>
        <a href="/" class="brand">
          <?= nk_brand_svg() ?>
          <div>NEXUS<span>KING</span></div>
        </a>
        <p class="foot-desc">Unified Windows x64 execution environment, multi-tab workspace manager, and cloud-synchronized licensing portal.</p>
      </div>
      <div class="foot-cols">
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
    </div>
    <div class="foot-bottom">
      <div class="foot-copy">
        <span>&copy; <?= date('Y') ?> <strong>NexusKing</strong></span>
        <span style="opacity:0.4;">&bull;</span>
        <span>Execution Environment</span>
      </div>
      <div class="foot-badges">
        <span class="foot-chip ok"><span class="dot" style="width:6px;height:6px;"></span>All Systems Operational</span>
        <span class="foot-chip">TLS 1.3</span>
        <span class="foot-chip">BCrypt</span>
        <span class="foot-chip">AES-256-GCM</span>
      </div>
    </div>
  </div>
</footer>

<script>
(function(){
  var snippets = {
    main: {
      title: 'NexusKing \u2014 main.lua',
      raw: '-- NexusKing Workspace\nlocal Players = game:GetService("Players")\nlocal LocalPlayer = Players.LocalPlayer\n\nif LocalPlayer then\n    print("[NexusKing] Ready:", LocalPlayer.Name)\nend',
      html: '<span class="c-com">-- NexusKing Workspace</span>\n<span class="c-kw">local</span> Players = game:<span class="c-fn">GetService</span>(<span class="c-str">"Players"</span>)\n<span class="c-kw">local</span> LocalPlayer = Players.LocalPlayer\n\n<span class="c-kw">if</span> LocalPlayer <span class="c-kw">then</span>\n    <span class="c-fn">print</span>(<span class="c-str">"[NexusKing] Ready:"</span>, LocalPlayer.Name)\n<span class="c-kw">end</span>',
      sim: '[14:52:04] Attached Tab #1 (PID 18420) \u00b7 Ready: PlayerOne'
    },
    autologin: {
      title: 'NexusKing \u2014 autologin.lua',
      raw: '-- Multi-Tab Session Sync\nlocal Nexus = require("nexus_cloud")\nlocal ok, tier = Nexus:VerifySession("client.mmovn.space")\n\nif ok then\n    Nexus:BindActiveTabs({ autoAttach = true, tier = tier })\nend',
      html: '<span class="c-com">-- Multi-Tab Session Sync</span>\n<span class="c-kw">local</span> Nexus = <span class="c-fn">require</span>(<span class="c-str">"nexus_cloud"</span>)\n<span class="c-kw">local</span> ok, tier = Nexus:<span class="c-fn">VerifySession</span>(<span class="c-str">"client.mmovn.space"</span>)\n\n<span class="c-kw">if</span> ok <span class="c-kw">then</span>\n    Nexus:<span class="c-fn">BindActiveTabs</span>({ autoAttach = <span class="c-kw">true</span>, tier = tier })\n<span class="c-kw">end</span>',
      sim: '[14:52:05] Session verified \u00b7 3 tabs synchronized (Pro Tier)'
    },
    telemetry: {
      title: 'NexusKing \u2014 telemetry.lua',
      raw: '-- Encrypted Audit Stream\nlocal Audit = require("nexus_audit")\nAudit:PushEvent({\n    event = "attach_success",\n    hash  = "sha256:9f82c1a4",\n    host  = "client.mmovn.space"\n})',
      html: '<span class="c-com">-- Encrypted Audit Stream</span>\n<span class="c-kw">local</span> Audit = <span class="c-fn">require</span>(<span class="c-str">"nexus_audit"</span>)\nAudit:<span class="c-fn">PushEvent</span>({\n    event = <span class="c-str">"attach_success"</span>,\n    hash  = <span class="c-str">"sha256:9f82c1a4"</span>,\n    host  = <span class="c-str">"client.mmovn.space"</span>\n})',
      sim: '[14:52:06] Audit event logged \u00b7 AES-256-GCM OK'
    }
  };

  var activeKey = 'main';
  var codeEl = document.getElementById('previewCode');
  var fileEl = document.getElementById('previewFileName');
  var outEl = document.getElementById('previewConsoleOut');
  var copyBtn = document.getElementById('btnCopyCode');
  var copyLbl = document.getElementById('btnCopyLabel');
  var runBtn = document.getElementById('btnRunSim');
  var tabs = document.querySelectorAll('.preview-tab');

  function setTab(key) {
    if (!snippets[key]) return;
    activeKey = key;
    codeEl.innerHTML = snippets[key].html;
    fileEl.textContent = snippets[key].title;
    tabs.forEach(function(btn) {
      var isAct = btn.getAttribute('data-tab') === key;
      btn.classList.toggle('active', isAct);
      btn.setAttribute('aria-selected', isAct ? 'true' : 'false');
    });
  }

  tabs.forEach(function(btn) {
    btn.addEventListener('click', function() {
      setTab(btn.getAttribute('data-tab'));
      outEl.style.color = 'var(--muted)';
      outEl.textContent = 'Ready \u00b7 Click Run Sim to test ' + btn.textContent;
    });
  });

  if (copyBtn) {
    copyBtn.addEventListener('click', function() {
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(snippets[activeKey].raw).then(function() {
        copyLbl.textContent = 'Copied';
        setTimeout(function() { copyLbl.textContent = 'Copy'; }, 1500);
      });
    });
  }

  if (runBtn) {
    runBtn.addEventListener('click', function() {
      outEl.style.color = 'var(--ok)';
      outEl.textContent = snippets[activeKey].sim;
    });
  }

  setTab('main');

  var reveals = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window) {
    var io = new IntersectionObserver(function(entries) {
      entries.forEach(function(entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add('visible');
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12 });
    reveals.forEach(function(el) { io.observe(el); });
  } else {
    reveals.forEach(function(el) { el.classList.add('visible'); });
  }
})();
</script>
</body>
</html>
