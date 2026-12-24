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
      <span class="pill pill-gold">Pro &middot; Full Features</span>
      <div class="price-num">$9 <span>/ 1 month</span></div>
      <ul class="feat-list">
        <li>Full access to all features &amp; payloads</li>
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
      <button type="button" class="btn" onclick="nkSelectPlan('Pro')">Select Pro (1 Month)</button>
    <?php endif; ?>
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
    <?php if (nk_tier_rank_web($current_user['tier']) >= 3): ?>
      <span class="btn btn-outline" style="opacity:0.75;cursor:default;">Current Plan</span>
    <?php else: ?>
      <button type="button" class="btn btn-outline" onclick="nkSelectPlan('Ultimate')">Select Ultimate (3 Months)</button>
    <?php endif; ?>
  </div>
</div>

<div class="grid-2">
  <div class="card" id="orderFormCard">
    <h3>Submit Upgrade Order</h3>
    <p style="margin-bottom:14px;">Choose your target tier and scan the MB Bank VietQR below. Once verified, your license upgrades automatically.</p>
    <form method="post" action="/client/user/plans/order">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <input type="hidden" name="form_action" value="create_order">
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,210px),1fr));gap:12px;">
        <div>
          <label for="nkReqTier" style="margin-top:0;">Target Plan</label>
          <select id="nkReqTier" name="requested_tier" onchange="nkUpdateQr()">
            <option value="Pro">Pro — $9 (1 Month)</option>
            <option value="Ultimate">Ultimate — $20 (3 Months)</option>
          </select>
        </div>
        <div>
          <label for="nkPayMethod" style="margin-top:0;">Payment Method</label>
          <select id="nkPayMethod" name="payment_method" onchange="nkUpdateQr()">
            <option value="Bank Transfer / VietQR">VietQR (MB Bank)</option>
            <option value="Crypto (USDT)">Crypto (USDT)</option>
            <option value="Card / PayPal">Card / PayPal</option>
          </select>
        </div>
      </div>

      <div id="nkQrBox" style="margin-top:14px;padding:16px;border-radius:10px;background:var(--editor);border:1px solid var(--border);display:flex;gap:16px;align-items:center;justify-content:center;flex-wrap:wrap;">
        <img id="nkQrImg" src="https://img.vietqr.io/image/MB-0899256226-compact2.png?amount=230000&addInfo=NK-<?= urlencode($current_user['username']) ?>&accountName=HO%20DUC%20MINH" alt="MB Bank VietQR" style="width:184px;height:184px;max-width:100%;border-radius:10px;background:#fff;padding:6px;flex-shrink:0;">
        <div style="flex:1 1 240px;min-width:0;width:100%;">
          <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.08em;color:var(--gold);font-weight:700;margin-bottom:4px;">MB Bank Transfer</div>
          <div class="kv" style="padding:5px 0;"><span class="k">Account Name</span><span class="v" style="white-space:nowrap;">HO DUC MINH</span></div>
          <div class="kv" style="padding:5px 0;"><span class="k">Account No.</span><span class="v" style="color:var(--gold);white-space:nowrap;">0899256226</span></div>
          <div class="kv" style="padding:5px 0;"><span class="k">Amount</span><span class="v" id="nkQrAmt" style="white-space:nowrap;">230,000 VND</span></div>
          <div class="kv" style="padding:5px 0;border-bottom:none;"><span class="k">Memo</span><span class="v" id="nkQrMemo" style="color:var(--gold);white-space:nowrap;">NK-<?= htmlspecialchars($current_user['username']) ?></span></div>
        </div>
      </div>

      <label for="nkOrderNote">Transaction ID / Contact Note (optional)</label>
      <input id="nkOrderNote" type="text" name="note" maxlength="200" placeholder="e.g. TXN-12345 or your Discord handle">
      <button type="submit" class="btn" style="margin-top:16px;width:100%;">Submit Upgrade Request</button>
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
function nkUpdateQr(){
  var tier=document.getElementById('nkReqTier');
  var pm=document.getElementById('nkPayMethod');
  var box=document.getElementById('nkQrBox');
  var img=document.getElementById('nkQrImg');
  var amtEl=document.getElementById('nkQrAmt');
  if(!tier||!box)return;
  var isBank=!pm||pm.value.indexOf('VietQR')!==-1;
  box.style.display=isBank?'flex':'none';
  if(!isBank)return;
  var amt=tier.value==='Ultimate'?510000:230000;
  var amtFmt=tier.value==='Ultimate'?'510,000 VND':'230,000 VND';
  var memo='NK-<?= rawurlencode($current_user['username']) ?>';
  if(img)img.src='https://img.vietqr.io/image/MB-0899256226-compact2.png?amount='+amt+'&addInfo='+memo+'&accountName=HO%20DUC%20MINH';
  if(amtEl)amtEl.textContent=amtFmt;
}
function nkSelectPlan(tier){
  var sel=document.getElementById('nkReqTier');
  var card=document.getElementById('orderFormCard');
  if(sel){sel.value=tier;nkUpdateQr();}
  if(card)card.scrollIntoView({behavior:'smooth',block:'center'});
}
nkUpdateQr();
</script>
<?php
nk_render_app_shell_end();
