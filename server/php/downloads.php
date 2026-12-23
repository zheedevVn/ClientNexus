<?php
// NexusKing/server/downloads.php
// Dedicated Client Downloads & Release Metadata Center

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

$meta_path = NK_DATA_DIR . '/releases/meta.json';
$exe_path  = NK_DATA_DIR . '/releases/NexusKing.exe';
$has_exe   = is_file($exe_path);
$meta      = is_file($meta_path) ? json_decode((string)@file_get_contents($meta_path), true) : null;
if (!is_array($meta)) $meta = [];

$rel_ver  = (string)($meta['version'] ?? NK_CLIENT_VERSION);
$rel_sha  = (string)($meta['sha256'] ?? '');
$rel_size = (int)($meta['size'] ?? ($has_exe ? (int)filesize($exe_path) : 0));
$rel_time = (int)($meta['updated_at'] ?? ($has_exe ? (int)filemtime($exe_path) : 0));
$size_kb  = $rel_size > 0 ? number_format($rel_size / 1024, 1) . ' KB' : 'Pending Build';

$payload_count = (int)$pdo->query('SELECT COUNT(*) FROM payloads')->fetchColumn();

nk_render_head('Client Downloads — NexusKing', 'Download the latest NexusKing Windows x64 client binary and view SHA-256 verification metadata.');
if ($current_user) {
    nk_render_app_shell_start('downloads', 'Client Downloads', $payload_count);
} else {
    nk_render_public_nav();
    echo '<main><div class="container" style="padding-top:34px;padding-bottom:44px;">';
}
?>
<div class="grid-2" style="margin-bottom:22px;">
  <div class="card">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px;">
      <div class="card-tag" style="margin-bottom:0;">Desktop Client &middot; Windows x64</div>
      <span class="pill <?= $has_exe ? 'pill-ok' : 'pill-warn' ?>"><?= $has_exe ? 'Ready' : 'Unavailable' ?></span>
    </div>
    <h3>NexusKing.exe</h3>
    <p>Native Win32 execution client with license-key-only authentication, HWID device binding, and encrypted payload sync.</p>
    <div class="kv"><span class="k">Version</span><span class="v" style="color:var(--gold);"><?= htmlspecialchars($rel_ver) ?></span></div>
    <div class="kv"><span class="k">File Size</span><span class="v"><?= htmlspecialchars($size_kb) ?></span></div>
    <div class="kv"><span class="k">Updated (UTC)</span><span class="v"><?= $rel_time ? gmdate('Y-m-d H:i', $rel_time) : '-' ?></span></div>
    <div class="kv" style="border-bottom:none;"><span class="k">SHA-256</span><span class="v"><?= $rel_sha ? htmlspecialchars(substr($rel_sha, 0, 24) . '...') : '-' ?></span></div>
    <div style="margin-top:16px;display:flex;gap:10px;flex-wrap:wrap;">
      <?php if ($has_exe): ?>
        <a href="/client/download/latest" class="btn">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
          <span>Download NexusKing.exe</span>
        </a>
      <?php else: ?>
        <span class="btn btn-outline" style="opacity:0.6;cursor:default;">Build Pending</span>
      <?php endif; ?>
      <?php if ($current_user): ?>
        <a href="/client/user/payloads" class="btn btn-outline">Browse Lua Payloads (<?= $payload_count ?>)</a>
      <?php else: ?>
        <a href="/client/auth/login" class="btn btn-outline">Sign In for License Key</a>
      <?php endif; ?>
    </div>
  </div>

  <div class="card">
    <div class="card-tag">Quick Setup</div>
    <h3>Activation Guide</h3>
    <p>Follow these 3 steps to authenticate your Windows workstation:</p>
    <div class="kv"><span class="k">1. Download</span><span class="v" style="font-family:inherit;">Run <span class="mono">NexusKing.exe</span></span></div>
    <div class="kv"><span class="k">2. License Key</span><span class="v" style="color:var(--gold);"><?= $current_user ? htmlspecialchars($current_user['license_key']) : 'NK-XXXX-XXXX-XXXX' ?></span></div>
    <div class="kv" style="border-bottom:none;"><span class="k">3. HWID Lock</span><span class="v" style="font-family:inherit;">Binds on first sign-in</span></div>
    <div style="margin-top:16px;padding:12px;border-radius:8px;background:var(--editor);border:1px solid var(--border);font-size:12.5px;color:var(--muted);">
      Need to switch PCs? Reset your HWID anytime from <a href="<?= $current_user ? '/client/user/settings' : '/client/auth/login' ?>" style="color:var(--gold);font-weight:600;">Account Settings</a>.
    </div>
  </div>
</div>
<?php
if ($current_user) {
    nk_render_app_shell_end();
} else {
    echo '</div></main>';
    nk_render_public_footer();
}
