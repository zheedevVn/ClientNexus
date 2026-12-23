<?php
// NexusKing/server/plans.php
// Dedicated Plans & Billing Page (Tier Comparison, Upgrade Order Submission & Order History)

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
$current_user = nk_require_auth();

$err = '';
$msg = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!nk_verify_csrf()) {
        $err = 'Invalid security token. Please refresh and try again.';
    } else {
        $act = (string)($_POST['form_action'] ?? '');
        if ($act === 'create_order') {
            $req_tier = (string)($_POST['requested_tier'] ?? '');
            $method   = (string)($_POST['payment_method'] ?? '');
            $note     = trim((string)($_POST['note'] ?? ''));

            if (!in_array($req_tier, ['Pro', 'Ultimate'], true)) {
                $err = 'Please select a valid upgrade tier (Pro or Ultimate).';
            } elseif (!in_array($method, ['Bank Transfer / VietQR', 'Crypto (USDT)', 'Card / PayPal'], true)) {
                $err = 'Please select a valid payment method.';
            } elseif (nk_tier_rank_web($req_tier) <= nk_tier_rank_web($current_user['tier'])) {
                $err = 'Your account is already on ' . $current_user['tier'] . ' tier or higher.';
            } elseif (strlen($note) > 200) {
                $err = 'Reference note must be 200 characters or fewer.';
            } else {
                $pdo->prepare('INSERT INTO plan_orders (user_id, username, requested_tier, payment_method, note, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
                    ->execute([(int)$current_user['id'], $current_user['username'], $req_tier, $method, $note !== '' ? $note : null, 'pending', time()]);
                $oid = (int)$pdo->lastInsertId();
                $ip  = (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
                $pdo->prepare('INSERT INTO audit_logs (username, ip, action, detail, created_at) VALUES (?, ?, ?, ?, ?)')
                    ->execute([$current_user['username'], $ip, 'plan_order', "{$req_tier} ({$method})", time()]);
                $msg = "Upgrade order #ORD-{$oid} for {$req_tier} submitted. An administrator will verify payment and activate your tier.";
            }
        }
    }
}

$payload_count = (int)$pdo->query('SELECT COUNT(*) FROM payloads')->fetchColumn();
$ostmt = $pdo->prepare('SELECT id, requested_tier, payment_method, note, status, created_at FROM plan_orders WHERE user_id = ? ORDER BY id DESC LIMIT 20');
$ostmt->execute([(int)$current_user['id']]);
$orders = $ostmt->fetchAll();

nk_render_head('Plans & Billing — NexusKing');
nk_render_app_shell_start('plans', 'Plans & Billing', $payload_count);
?>
<?php if ($err): ?><div class="alert alert-err"><?= htmlspecialchars($err) ?></div><?php endif; ?>
<?php if ($msg): ?><div class="alert alert-ok"><?= htmlspecialchars($msg) ?></div><?php endif; ?>

<div class="kpi-grid">
  <div class="kpi">
    <div class="kpi-lbl">Current Plan</div>
    <div class="kpi-val" style="color:var(--gold);"><?= htmlspecialchars($current_user['tier']) ?></div>
  </div>
  <div class="kpi">
    <div class="kpi-lbl">License Key</div>
    <div class="kpi-val mono" style="font-size:15px;margin-top:10px;"><?= htmlspecialchars($current_user['license_key']) ?></div>
  </div>
  <div class="kpi">
    <div class="kpi-lbl">Total Orders</div>
    <div class="kpi-val"><?= count($orders) ?></div>
  </div>
</div>

<div class="grid-3" style="margin-bottom:24px;">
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
    <?php if ($current_user['tier'] === 'Standard'): ?>
      <span class="btn btn-outline" style="opacity:0.65;cursor:default;">Current Plan</span>
    <?php else: ?>
      <span class="btn btn-outline" style="opacity:0.55;cursor:default;">Included</span>
    <?php endif; ?>
  </div>

  <div class="card price-card featured">
    <div>
      <span class="pill pill-gold">Pro</span>
      <div class="price-num">$9 <span>/ month</span></div>
      <ul class="feat-list">
        <li>Full Lua reconstruction pipeline</li>
        <li>Encrypted AES-256-GCM bundles</li>
        <li>Multi-tab instance presets</li>
        <li>30-day audit telemetry retention</li>
      </ul>
    </div>
    <?php if ($current_user['tier'] === 'Pro'): ?>
      <span class="btn" style="opacity:0.75;cursor:default;">Current Plan</span>
    <?php elseif (nk_tier_rank_web($current_user['tier']) > 2): ?>
      <span class="btn btn-outline" style="opacity:0.55;cursor:default;">Included in <?= htmlspecialchars($current_user['tier']) ?></span>
    <?php else: ?>
      <button type="button" class="btn" onclick="nkSelectPlan('Pro')">Select Pro Plan</button>
    <?php endif; ?>
  </div>

  <div class="card price-card">
    <div>
      <span class="pill pill-ok">Ultimate</span>
      <div class="price-num">$20 <span>/ month</span></div>
      <ul class="feat-list">
        <li>All Pro &amp; Standard payloads unlocked</li>
        <li>Priority zero-queue cloud sync</li>
        <li>Full session &amp; tamper audit history</li>
        <li>Priority support &amp; fast HWID recovery</li>
      </ul>
    </div>
    <?php if (nk_tier_rank_web($current_user['tier']) >= 3): ?>
      <span class="btn btn-outline" style="opacity:0.75;cursor:default;">Current Plan</span>
    <?php else: ?>
      <button type="button" class="btn btn-outline" onclick="nkSelectPlan('Ultimate')">Select Ultimate Plan</button>
    <?php endif; ?>
  </div>
</div>

<div class="grid-2">
  <div class="card" id="orderFormCard">
    <h3>Submit Upgrade Order</h3>
    <p style="margin-bottom:12px;">Choose your target tier and payment method. Once verified, your existing license key upgrades automatically.</p>
    <form method="post" action="/client/user/plans/order">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="create_order">
      <label for="nkReqTier">Target Plan</label>
      <select id="nkReqTier" name="requested_tier">
        <option value="Pro">Pro ($9 / month)</option>
        <option value="Ultimate">Ultimate ($20 / month)</option>
      </select>
      <label for="nkPayMethod">Payment Method</label>
      <select id="nkPayMethod" name="payment_method">
        <option value="Bank Transfer / VietQR">Bank Transfer / VietQR</option>
        <option value="Crypto (USDT)">Crypto (USDT)</option>
        <option value="Card / PayPal">Card / PayPal</option>
      </select>
      <label for="nkOrderNote">Transaction ID / Contact Note (optional)</label>
      <input id="nkOrderNote" type="text" name="note" maxlength="200" placeholder="e.g. TXN-12345 or your Discord handle">
      <button type="submit" class="btn" style="margin-top:18px;width:100%;">Submit Upgrade Request</button>
    </form>
  </div>

  <div class="card">
    <h3>Your Order History</h3>
    <?php if (empty($orders)): ?>
      <p style="margin-top:12px;">No upgrade orders submitted yet.</p>
    <?php else: ?>
      <div class="table-wrap" style="margin-top:12px;">
        <table>
          <thead><tr><th>Order</th><th>Plan</th><th>Method</th><th>Status</th><th>Date</th></tr></thead>
          <tbody>
            <?php foreach ($orders as $o): ?>
            <tr>
              <td class="mono">#ORD-<?= (int)$o['id'] ?></td>
              <td><strong><?= htmlspecialchars($o['requested_tier']) ?></strong></td>
              <td><?= htmlspecialchars($o['payment_method']) ?></td>
              <td>
                <?php
                  $cls = $o['status'] === 'approved' ? 'pill-ok' : ($o['status'] === 'rejected' ? 'pill-warn' : 'pill-gold');
                ?>
                <span class="pill <?= $cls ?>" style="padding:2px 8px;font-size:11px;"><?= htmlspecialchars($o['status']) ?></span>
              </td>
              <td class="mono"><?= gmdate('Y-m-d', (int)$o['created_at']) ?></td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    <?php endif; ?>
  </div>
</div>

<script>
function nkSelectPlan(tier){
  var sel=document.getElementById('nkReqTier');
  var card=document.getElementById('orderFormCard');
  if(sel)sel.value=tier;
  if(card)card.scrollIntoView({behavior:'smooth',block:'center'});
}
</script>
<?php
nk_render_app_shell_end();
