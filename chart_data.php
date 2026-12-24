<?php
session_start();
include 'conn.php';
include 'log_helpers.php';

// Same guard as the dashboard
if (($_SESSION['workID'] ?? '') !== 'ADMIN1') {
    http_response_code(403);
    exit;
}

// Same filters as the table (dashboard.php sends its query string here)
$username = $_GET['username'] ?? '';
$action   = $_GET['action'] ?? '';
$filename = $_GET['filename'] ?? '';
$dateFrom = $_GET['date_from'] ?? '';
$dateTo   = $_GET['date_to'] ?? '';
$timeFrom = $_GET['time_from'] ?? '';
$timeTo   = $_GET['time_to'] ?? '';

// Drill-down range (epoch seconds), sent when the user clicks a bar
$zs   = isset($_GET['zoom_start']) ? (int)$_GET['zoom_start'] : 0;
$ze   = isset($_GET['zoom_end'])   ? (int)$_GET['zoom_end']   : 0;
$zoom = ($zs > 0 && $ze > $zs);

function normTime($t) {
    return substr_count($t, ':') === 1 ? $t . ':00' : $t;   // "10:30" -> "10:30:00"
}

$now     = time();
$today   = date('Y-m-d', $now);
$noDate  = ($dateFrom === '' && $dateTo === '');
$hasTime = ($timeFrom !== '' || $timeTo !== '');
$live    = (!$zoom && $noDate && !$hasTime);
$res     = 'hour';

if ($zoom) {
    // Zoomed: clicked a day -> per hour, clicked an hour -> per minute
    $start = $zs;
    $end   = $ze;
    $span  = $ze - $zs;
    $res   = $span <= 3600 ? 'minute' : ($span <= 86400 ? 'hour' : 'day');
    $dateFrom = date('Y-m-d', $zs);     // narrow the query to the zoomed days
    $dateTo   = date('Y-m-d', $ze);
} elseif ($live) {
    // Default live view: last 24 hours, per hour
    $start    = strtotime(date('Y-m-d H:00:00', $now - 23 * 3600));
    $end      = $now;
    $dateFrom = date('Y-m-d', $start);  // keeps the query small
} else {
    if ($noDate) {                      // only a time window was set -> use today
        $dateFrom = $today;
        $dateTo   = $today;
    }
    $start = $dateFrom !== '' ? strtotime($dateFrom . ' 00:00:00') : false;
    $end   = $dateTo   !== '' ? strtotime($dateTo   . ' 23:59:59') : false;

    // One day + a time window (e.g. 10:00-13:00) -> the window itself is the range
    $singleDay = ($dateFrom !== '' && ($dateTo === $dateFrom || ($dateTo === '' && $dateFrom === $today)));
    if ($hasTime && $singleDay) {
        $tf = $timeFrom !== '' ? normTime($timeFrom) : '00:00:00';
        $tt = $timeTo   !== '' ? normTime($timeTo)   : '23:59:59';
        $start = strtotime($dateFrom . ' ' . $tf);
        $end   = strtotime($dateFrom . ' ' . $tt);
    }
}

// Reuse the table's query so chart and table can never disagree
$rows = getAuditLogs($username, $action, $filename, $dateFrom, $dateTo, $timeFrom, $timeTo);
$rows = array_filter($rows, 'isVisibleLog');

if ($zoom || $live) {
    $rows = array_filter($rows, function ($r) use ($start, $end) {
        $t = strtotime($r['time']);
        return $t >= $start && $t <= $end;
    });
}

if (!$zoom && !$live) {
    if ($start === false) {
        $times = array_map(function ($r) { return strtotime($r['time']); }, $rows);
        $start = $times ? min($times) : false;
    }
    if ($end === false) $end = $now;
    if ($start !== false) {
        // FIXED auto resolution: up to 3 hours -> per minute (max 181 bars),
        // up to 7 days -> per hour (max 168 bars), longer -> per day.
        // A whole day used to be per minute (1440 bars) and got cut off at 500.
        $len = $end - $start;
        $res = $len <= 3 * 3600 ? 'minute' : ($len <= 7 * 86400 ? 'hour' : 'day');
    }
}
if ($end !== false && $end > $now) $end = $now;

header('Content-Type: application/json');
header('Cache-Control: no-store');

// Nothing to plot
if ($start === false || $end === false || $start > $end) {
    echo json_encode(['title' => 'No data for this filter', 'res' => $res, 'starts' => [],
                      'labels' => [], 'series' => []]);
    exit;
}

$cfg = [
    'minute' => ['fmt' => 'H:i',      'step' => 60,    'align' => 'Y-m-d H:i:00'],
    'hour'   => ['fmt' => 'd M H:00', 'step' => 3600,  'align' => 'Y-m-d H:00:00'],
    'day'    => ['fmt' => 'Y-m-d',    'step' => 86400, 'align' => 'Y-m-d 00:00:00'],
][$res];

$start = strtotime(date($cfg['align'], $start));

$labels = [];
$starts = [];
// safety cap raised to 1000 so the end of the range is never cut off
for ($t = $start, $n = 0; $t <= $end && $n < 1000; $t += $cfg['step'], $n++) {
    $labels[] = date($cfg['fmt'], $t);
    $starts[] = $t;
}
$zero = array_fill_keys($labels, 0);

// Every action type from the dropdown (label, colour). Actions not listed here
// (e.g. DASHBOARD_ACCESS) are added automatically if they appear in the data.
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

// If one action is selected in the filter, chart only that one
$counts = [];
foreach (($action !== '' ? [$action] : array_keys($known)) as $a) {
    $counts[$a] = $zero;
}

foreach ($rows as $r) {
    $key = date($cfg['fmt'], strtotime($r['time']));
    if (!isset($zero[$key])) continue;
    $a = $r['action'];
    if (!isset($counts[$a])) $counts[$a] = $zero;
    $counts[$a][$key]++;
}

// Known actions first (dropdown order), then any extras alphabetically
$ordered = [];
foreach (array_keys($known) as $a) {
    if (isset($counts[$a])) $ordered[] = $a;
}
$extras = array_diff(array_keys($counts), $ordered);
sort($extras);
$ordered = array_merge($ordered, $extras);

$series = [];
$p = 0;
foreach ($ordered as $a) {
    if (isset($known[$a])) {
        $label = $known[$a][0];
        $color = $known[$a][1];
    } else {
        $label = ucwords(strtolower(str_replace('_', ' ', $a)));
        $color = $palette[$p++ % count($palette)];
    }
    $series[] = ['key' => $a, 'label' => $label, 'color' => $color, 'data' => array_values($counts[$a])];
}

$title = $live
    ? 'Events per hour (last 24 hours, live)'
    : 'Events per ' . $res . ': ' . date('d M Y H:i', $start) . ' to ' . date('d M Y H:i', $end);

echo json_encode([
    'title'  => $title,
    'res'    => $res,
    'starts' => $starts,
    'labels' => $labels,
    'series' => $series,
]);