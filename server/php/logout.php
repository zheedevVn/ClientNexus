<?php
// NexusKing/server/logout.php
// Dedicated Sign Out action

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && nk_verify_csrf()) {
    $_SESSION = [];
    session_destroy();
}
header('Location: /client/auth/login');
exit;
