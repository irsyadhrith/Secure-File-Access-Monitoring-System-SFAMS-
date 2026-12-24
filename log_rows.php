<?php
// Returns only the <tr> rows for the report table (called by report_refresh.js)
session_start();
include 'conn.php';
include 'log_helpers.php';

if (($_SESSION['workID'] ?? '') !== 'ADMIN1') {
    http_response_code(403);
    exit;
}

header('Cache-Control: no-store');

$logs = getAuditLogs(
    $_GET['username']  ?? '',
    $_GET['action']    ?? '',
    $_GET['filename']  ?? '',
    $_GET['date_from'] ?? '',
    $_GET['date_to']   ?? '',
    $_GET['time_from'] ?? '',
    $_GET['time_to']   ?? ''
);
$logs = array_filter($logs, 'isVisibleLog');

echo renderLogRows($logs);