<?php
// NexusKing/server/payloads.php
// Dedicated Server-Gated Payload Vault & Download handler

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
$current_user = nk_require_auth();

if (isset($_GET['dl'])) {
    $pid = trim((string)$_GET['dl']);
    if (!preg_match('/^[a-zA-Z0-9_-]{1,64}$/', $pid)) {
        http_response_code(400);
        exit('Invalid payload identifier.');
    }
    $pstmt = $pdo->prepare('SELECT id, min_tier, content FROM payloads WHERE id = ? LIMIT 1');
    $pstmt->execute([$pid]);
    $pl = $pstmt->fetch();
    if (!$pl) {
        http_response_code(404);
        exit('Payload not found.');
    }
    if (nk_tier_rank_web($current_user['tier']) < nk_tier_rank_web($pl['min_tier'])) {
        http_response_code(403);
        exit('Insufficient tier for this payload.');
    }
    $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
        ->execute([$current_user['username'], (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0'), 'web_download', 'payload=' . $pl['id'], time()]);
    header('Content-Type: text/plain; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . preg_replace('/[^a-zA-Z0-9_\-]/', '_', $pl['id']) . '.lua"');
    echo $pl['content'];
    exit;
}

$payloads = $pdo->query('SELECT id, title, version, min_tier, content, updated_at FROM payloads ORDER BY id')->fetchAll();

nk_render_head('Payloads — NexusKing');
nk_render_app_shell_start('payloads', 'Server-Gated Payloads', count($payloads));
?>
<div class="card" style="margin-bottom:20px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:14px;box-shadow:inset 0 2px 0 var(--gold);">
  <div>
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:4px;">
      <h3 style="margin:0;font-size:17px;">Server-Authenticated Payload Vault</h3>
      <span class="pill pill-gold" style="padding:2px 9px;font-size:11px;"><?= count($payloads) ?> Modules</span>
    </div>
    <p style="margin:0;">Authenticated modules for <span class="mono" style="color:var(--gold);"><?= htmlspecialchars($current_user['tier']) ?></span> tier.</p>
  </div>
  <input id="plFilter" type="text" placeholder="Filter modules..." oninput="filterPayloads(this.value)" style="width:240px;">
</div>

<div class="grid-2" id="plGrid">
  <?php foreach ($payloads as $p):
    $sha = hash('sha256', $p['content']);
    $bytes = strlen($p['content']);
    $locked = nk_tier_rank_web($current_user['tier']) < nk_tier_rank_web($p['min_tier']);
  ?>
  <div class="card pl-card" data-name="<?= htmlspecialchars(strtolower($p['id'] . ' ' . $p['title'])) ?>" style="display:flex;flex-direction:column;justify-content:space-between;gap:16px;transition:transform 0.16s ease, border-color 0.16s ease, box-shadow 0.16s ease;" onmouseover="this.style.transform='translateY(-2px)';this.style.boxShadow='0 14px 32px rgba(0,0,0,0.42)';" onmouseout="this.style.transform='none';this.style.boxShadow='none';">
    <div>
      <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px;">
        <div style="display:flex;align-items:center;gap:8px;">
          <span class="mono" style="font-size:10.5px;font-weight:700;color:#569CD6;background:rgba(86,156,214,0.12);border:1px solid rgba(86,156,214,0.3);padding:2px 7px;border-radius:4px;">LUA</span>
          <span class="mono" style="font-size:12px;color:var(--muted);">v<?= htmlspecialchars($p['version']) ?></span>
        </div>
        <span class="pill pill-gold" style="padding:2px 9px;font-size:11px;"><?= htmlspecialchars($p['min_tier']) ?></span>
      </div>

      <h3 style="font-size:16px;margin-bottom:4px;"><?= htmlspecialchars($p['title']) ?></h3>
      <div class="mono" style="font-size:12px;color:var(--muted);margin-bottom:14px;"><?= htmlspecialchars($p['id']) ?>.lua &middot; <?= $bytes ?> B</div>

      <div style="background:var(--editor);border:1px solid var(--border-soft);border-radius:5px;padding:9px 11px;display:flex;align-items:center;justify-content:space-between;gap:8px;">
        <span class="mono" style="font-size:11.5px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">SHA-256: <?= htmlspecialchars(substr($sha, 0, 24)) ?>...</span>
        <button type="button" class="btn btn-outline btn-sm" style="padding:3px 9px;font-size:11px;" onclick="copyHash(this, '<?= htmlspecialchars($sha) ?>')">Copy</button>
      </div>
    </div>

    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding-top:12px;border-top:1px solid var(--border-soft);">
      <span style="font-size:11.5px;color:var(--dim);">Updated <?= gmdate('Y-m-d', (int)$p['updated_at']) ?></span>
      <?php if ($locked): ?>
        <span class="pill pill-warn" style="font-size:11px;">Requires <?= htmlspecialchars($p['min_tier']) ?></span>
      <?php else: ?>
        <!-- From Uiverse.io by cybrejon - https://uiverse.io/cybrejon/old-termite-43
             MIT License, Copyright (c) cybrejon (aocosmic) -->
        <a class="nk-uiverse-dl nk-uiverse-dl-sm" href="/client/user/payloads/download/<?= urlencode($p['id']) ?>">
          <svg viewBox="0 0 256 256" height="18" width="20" xmlns="http://www.w3.org/2000/svg">
            <path d="M74.34 85.66a8 8 0 0 1 11.32-11.32L120 108.69V24a8 8 0 0 1 16 0v84.69l34.34-34.35a8 8 0 0 1 11.32 11.32l-48 48a8 8 0 0 1-11.32 0ZM240 136v64a16 16 0 0 1-16 16H32a16 16 0 0 1-16-16v-64a16 16 0 0 1 16-16h52.4a4 4 0 0 1 2.83 1.17L111 145a24 24 0 0 0 34 0l23.8-23.8a4 4 0 0 1 2.8-1.2H224a16 16 0 0 1 16 16m-40 32a12 12 0 1 0-12 12a12 12 0 0 0 12-12" fill="currentColor"></path>
          </svg>
          <span>Download .lua</span>
        </a>
      <?php endif; ?>
    </div>
  </div>
  <?php endforeach; ?>
</div>

<script>
function filterPayloads(q) {
  q = q.trim().toLowerCase();
  document.querySelectorAll('.pl-card').forEach(c => {
    c.style.display = (!q || c.dataset.name.includes(q)) ? 'flex' : 'none';
  });
}
function copyHash(btn, h) {
  if (navigator.clipboard) navigator.clipboard.writeText(h);
  btn.textContent = 'Copied';
  btn.style.borderColor = 'var(--ok)';
  btn.style.color = 'var(--ok)';
  setTimeout(() => {
    btn.textContent = 'Copy';
    btn.style.borderColor = '';
    btn.style.color = '';
  }, 1400);
}
</script>
<?php
nk_render_app_shell_end();
