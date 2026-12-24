<?php
session_start();

// Not logged in -> login. ADMIN1 -> dashboard. Everyone else -> homepage.
if (!isset($_SESSION['workID'])) {
    $to = 'login.php';
} elseif ($_SESSION['workID'] === 'ADMIN1') {
    $to = 'dashboard.php';
} else {
    $to = 'homepage.php';
}
header("Location: " . $to);
exit();