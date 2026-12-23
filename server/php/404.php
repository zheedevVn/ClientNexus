<?php
// NexusKing/server/404.php
// Custom Multiverse 404 Error Page

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

http_response_code(404);

nk_render_head('404 — Dimension Not Found · NexusKing', 'The requested route could not be located in the NexusKing portal.');
nk_render_public_nav();
?>
<main>
  <div class="auth-wrap" style="max-width:520px;text-align:center;">
    <div class="card" style="padding:36px 28px;">
      <div style="display:inline-flex;align-items:center;gap:8px;padding:4px 12px;border-radius:999px;background:rgba(200,164,93,0.12);border:1px solid rgba(200,164,93,0.35);color:var(--gold-hov);font-size:11.5px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;margin-bottom:14px;">
        Signal Lost &middot; Error 404
      </div>
      <div style="font-family:'Space Grotesk','Inter',sans-serif;font-size:64px;font-weight:800;line-height:1;letter-spacing:-0.03em;background:linear-gradient(135deg,#EEF1F7 20%,#C8A45D 95%);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:10px;">
        404
      </div>
      <h1 style="font-size:22px;margin-bottom:8px;">Dimension Not Found</h1>
      <p style="font-size:13.5px;color:var(--muted);max-width:380px;margin:0 auto 24px;">
        The portal route you requested does not exist, has been relocated, or is restricted in this sector.
      </p>
      <div style="display:flex;gap:10px;justify-content:center;flex-wrap:wrap;">
        <a href="/" class="btn">
          <span>Back to Overview</span>
        </a>
        <a href="/client/download" class="btn btn-outline">
          <span>Client Downloads</span>
        </a>
        <?php if ($current_user): ?>
          <a href="/client/user/dashboard" class="btn btn-outline">Open Console</a>
        <?php else: ?>
          <a href="/client/auth/login" class="btn btn-outline">Sign In</a>
        <?php endif; ?>
      </div>
    </div>
  </div>
</main>
<?php
nk_render_public_footer();
