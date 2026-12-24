<?php
// Counts every logged action (same filters as the dashboard table) for the pie chart.
// Returns JSON: { total: N, items: [ { action: "LOGIN", count: 49 }, ... ] }, biggest first.
session_start();
include 'conn.php';
include 'log_helpers.php';

header('Cache-Control: no-store');
header('Content-Type: application/json; charset=UTF-8');

// same rule as the dashboard: ADMIN1 only
if (!isset($_SESSION['workID']) || $_SESSION['workID'] !== 'ADMIN1') {
    http_response_code(403);
    echo json_encode(['error' => 'forbidden']);
    exit();
}
session_write_close();

$username = $_GET['username'] ?? '';
$action   = $_GET['action'] ?? '';
$filename = $_GET['filename'] ?? '';
$dateFrom = $_GET['date_from'] ?? '';
$dateTo   = $_GET['date_to'] ?? '';
$timeFrom = $_GET['time_from'] ?? '';
$timeTo   = $_GET['time_to'] ?? '';

$logs = getAuditLogs($username, $action, $filename, $dateFrom, $dateTo, $timeFrom, $timeTo);
$logs = array_filter($logs, 'isVisibleLog');   // same rows as the table (routine admin activity stays hidden)

$counts = [];
foreach ($logs as $log) {
    $a = (string)($log['action'] ?? '');
    if ($a === '') continue;
    $counts[$a] = ($counts[$a] ?? 0) + 1;
}
arsort($counts);

// Same names and colours as the bar graph (chart_data.php): known actions first, others get the palette in A-Z order.
$known = [
    'VIEW'            => ['View',                      '#2196F3'],
    'DOWNLOAD'        => ['Download',                  '#4CAF50'],
    'PRINT'           => ['Print',                     '#9C27B0'],
    'UPLOAD'          => ['Upload',                    '#00BCD4'],
    'REQUEST_ACCESS'  => ['Request Access',            '#795548'],
    'APPROVED_ACCESS' => ['Approved Access',           '#8BC34A'],
    'DENIED_ACCESS'   => ['Denied Access',             '#E91E63'],
    'REVOKED_ACCESS'  => ['Revoked Access',            '#607D8B'],
    'CAPTCHA_SHOW'    => ['Captcha Shown (Warning)',   '#f9a825'],
    'CAPTCHA_FAILED'  => ['Captcha Failed (Critical)', '#d32f2f'],
    'LOGIN'           => ['Login',                     '#3F51B5'],
];
$palette = ['#009688', '#CDDC39', '#FF5722', '#9E9E9E', '#673AB7', '#03A9F4'];

$extras = array_values(array_diff(array_keys($counts), array_keys($known)));
sort($extras);
$extraColor = [];
foreach ($extras as $i => $a) {
    $extraColor[$a] = $palette[$i % count($palette)];
}

$items = [];
foreach ($counts as $a => $c) {
    $a = (string)$a;
    if (isset($known[$a])) {
        $label = $known[$a][0];
        $color = $known[$a][1];
    } else {
        $label = ucwords(strtolower(str_replace('_', ' ', $a)));
        $color = $extraColor[$a];
    }
    $items[] = ['action' => $a, 'label' => $label, 'color' => $color, 'count' => $c];
}
echo json_encode(['total' => array_sum($counts), 'items' => $items]);