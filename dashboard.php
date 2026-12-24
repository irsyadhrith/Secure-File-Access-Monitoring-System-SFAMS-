<?php
session_start();
include 'conn.php';
include 'log_helpers.php';

header('Cache-Control: no-store');   // stops the Back button showing the page after logout

// 1) Not logged in -> login page
if (!isset($_SESSION['workID'])) {
    header("Location: ../login.php");
    exit();
}

// 2) Logged in but not ADMIN1 -> blocked and logged
if ($_SESSION['workID'] !== 'ADMIN1') {
    logAction($_SESSION['workID'], 'dashboard.php', 'DASHBOARD_ACCESS', 'DENIED');
    http_response_code(403);
    exit('Access denied. This page is for ADMIN1 only.');
}
$workID = $_SESSION['workID'];

// 3) CSRF token for the revive action
if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

// 4) Revive a locked account (POST only, ADMIN1 only, CSRF-checked) - moved here from locked_accounts.php
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['revive_work_id'])) {
    if (!hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) {
        logAction($workID, 'dashboard.php', 'ACCOUNT_REVIVED', 'DENIED');
        http_response_code(403);
        exit('Invalid request.');
    }

    $target = strtoupper(trim($_POST['revive_work_id']));

    $s = $conn->prepare("UPDATE users
                         SET is_locked = 0, locked_at = NULL,
                             failed_login_count = 0, captcha_fail_count = 0
                         WHERE work_id = ? AND is_locked = 1");
    $s->bind_param('s', $target);
    $s->execute();
    $revived = $s->affected_rows > 0;
    $s->close();

    if ($revived) {
        // 5th argument = the account that was reactivated (own column in the audit log)
        logAction($workID, '-', 'ACCOUNT_REVIVED', 'SUCCESS', $target);
        $_SESSION['locked_notice'] = "Account " . $target . " has been reactivated.";
    }

    header("Location: dashboard.php?view=locked");   // PRG: refresh won't resubmit the form
    exit();
}

// ---- which view: dashboard (graph + logs), graph only, logs only, locked accounts ----
$view = $_GET['view'] ?? 'dashboard';
if (!in_array($view, ['dashboard', 'graph', 'logs', 'pie', 'locked'], true)) {
    $view = 'dashboard';
}

// ---- profile chip (top right): full name, Work ID, initials ----
$currentUser = function_exists('selectUserByWorkId') ? selectUserByWorkId($workID) : null;
$profileName = trim($currentUser['full_name'] ?? '') !== '' ? trim($currentUser['full_name']) : $workID;
$initials = '';
foreach (array_slice(preg_split('/\s+/', $profileName), 0, 2) as $part) {
    $initials .= mb_strtoupper(mb_substr($part, 0, 1));
}

// ---- Locked Accounts badge: accounts locked since the admin last opened that view (same idea as Archive / Access Requests) ----
$notifLocked = 0;
try {
    $conn->query("CREATE TABLE IF NOT EXISTS user_seen (
                      work_id VARCHAR(100) NOT NULL,
                      section VARCHAR(30)  NOT NULL,
                      seen_at DATETIME     NOT NULL,
                      PRIMARY KEY (work_id, section)
                  )");

    $stmt = $conn->prepare("SELECT COUNT(*) AS c FROM users
                            WHERE is_locked = 1
                              AND locked_at > COALESCE((SELECT seen_at FROM user_seen WHERE work_id = ? AND section = 'locked'), '1970-01-01 00:00:00')");
    $stmt->bind_param('s', $workID);
    $stmt->execute();
    $notifLocked = (int)($stmt->get_result()->fetch_assoc()['c'] ?? 0);
    $stmt->close();

    // opening the view = "checked": remember the time and clear the badge
    if ($view === 'locked') {
        $stmt = $conn->prepare("INSERT INTO user_seen (work_id, section, seen_at) VALUES (?, 'locked', NOW()) ON DUPLICATE KEY UPDATE seen_at = NOW()");
        $stmt->bind_param('s', $workID);
        $stmt->execute();
        $stmt->close();
        $notifLocked = 0;
    }
} catch (Throwable $e) {
    error_log('locked badge failed: ' . $e->getMessage());   // the badge is optional: never break the page
}

// ---- filters (shared by Dashboard, Graph and Logs) ----
$username = $_GET['username'] ?? '';
$action = $_GET['action'] ?? '';
$filename = $_GET['filename'] ?? '';
$dateFrom = $_GET['date_from'] ?? '';
$dateTo = $_GET['date_to'] ?? '';
$timeFrom = $_GET['time_from'] ?? '';
$timeTo = $_GET['time_to'] ?? '';

// keep the filters when switching between Dashboard / Graph / Logs
$filterQs = http_build_query(array_filter([
    'username' => $username, 'action' => $action, 'filename' => $filename,
    'date_from' => $dateFrom, 'date_to' => $dateTo, 'time_from' => $timeFrom, 'time_to' => $timeTo,
], function ($v) { return $v !== ''; }));
$navHref = function ($v) use ($filterQs) {
    return 'dashboard.php?view=' . $v . ($filterQs !== '' ? '&' . $filterQs : '');
};

$showChart = in_array($view, ['dashboard', 'graph'], true);
$showLogs  = in_array($view, ['dashboard', 'logs'], true);
$showPie   = ($view === 'pie');    // pie chart has its own page (sidebar > Pie Chart)

if ($showLogs) {
    $logs = getAuditLogs($username, $action, $filename, $dateFrom, $dateTo, $timeFrom, $timeTo);
    // Hide routine admin activity, but keep critical admin events (e.g. failed ADMIN1 login)
    $logs = array_filter($logs, 'isVisibleLog');
}

if ($view !== 'locked') {
    // Work ID dropdown includes ADMIN1 so its failed logins can be filtered
    $usernames = getInfoByUsername();
    $filenames = getInfoByFilename();

    // Action dropdown: only actions that really exist in the (visible) audit log
    $actionLabels = [
        'VIEW' => 'View', 'DOWNLOAD' => 'Download', 'PRINT' => 'Print', 'UPLOAD' => 'Upload',
        'REQUEST_ACCESS' => 'Request Access', 'APPROVED_ACCESS' => 'Approved Access',
        'DENIED_ACCESS' => 'Denied Access', 'REVOKED_ACCESS' => 'Revoked Access', 'LOGIN' => 'Login',
        'CAPTCHA_SHOW' => 'Captcha Shown (Warning)',
        'CAPTCHA_FAILED' => 'Captcha Failed - all (Critical)',
        'CAPTCHA FAILED, PASSWORD CORRECT' => 'Captcha Failed, Password Correct (Critical)',
        'CAPTCHA FAILED, PASSWORD WRONG' => 'Captcha Failed, Password Wrong (Critical)',
        'CAPTCHA PASSED, PASSWORD CORRECT' => 'Captcha Passed, Password Correct',
        'CAPTCHA PASSED, PASSWORD WRONG' => 'Captcha Passed, Password Wrong',
        'ACCOUNT_LOCKED' => 'Account Locked (Critical)', 'LOGIN_BLOCKED' => 'Login Blocked (Critical)',
        'ADMIN_COOLDOWN' => 'Admin Cooldown (Critical)', 'ACCOUNT_REVIVED' => 'Account Revived (Warning)',
        'INTEGRITY_FAIL' => 'Integrity Fail (Critical)', 'STORAGE_MISMATCH' => 'Storage Mismatch (Critical)',
    ];
    $present = [];
    foreach (array_filter(getAuditLogs(), 'isVisibleLog') as $row) {
        $a = (string)($row['action'] ?? '');
        if ($a === '') continue;
        $present[$a] = true;
        // "Captcha Failed - all" also covers the two detailed "CAPTCHA FAILED, ..." variants
        if (strpos($a, 'CAPTCHA FAILED,') === 0) $present['CAPTCHA_FAILED'] = true;
    }
    $actionOptions = [];
    foreach ($actionLabels as $val => $label) {
        if (isset($present[$val])) $actionOptions[$val] = $label;      // known actions, fixed order
    }
    $extra = array_diff(array_keys($present), array_keys($actionLabels));
    sort($extra);
    foreach ($extra as $val) {
        $actionOptions[$val] = ucwords(strtolower(str_replace('_', ' ', $val)));   // any new action type
    }
}

// Locked accounts waiting for admin action
$lockedAccounts = [];
$notice = '';
if ($view === 'locked') {
    $notice = $_SESSION['locked_notice'] ?? '';
    unset($_SESSION['locked_notice']);

    $lr = $conn->query("SELECT work_id, locked_at FROM users WHERE is_locked = 1 ORDER BY locked_at DESC");
    if ($lr) {
        while ($row = $lr->fetch_assoc()) {
            $lockedAccounts[] = $row;
        }
        $lr->free();
    }
}

$printTitle = ['dashboard' => 'Audit Log Report', 'graph' => 'Activity Graph Report', 'logs' => 'Audit Log Report', 'pie' => 'Action Share Report'][$view] ?? '';
?>
<!DOCTYPE html>
<html>
<head>
    <title>User Log Dashboard</title>
    <style>
        /* ---------- dark teal glass theme (same as homepage) ---------- */
        :root {
            --bg-1: #04090a; --bg-2: #0a1a1c;
            --glass: rgba(20, 54, 56, 0.42);
            --glass-strong: rgba(12, 36, 38, 0.72);
            --line: rgba(148, 226, 213, 0.14);
            --line-strong: rgba(148, 226, 213, 0.30);
            --text: #e4eeed; --muted: #8fa7a6;
            --accent: #5eead4; --gold: #e8c27a; --gold-soft: rgba(232, 194, 122, 0.10);
            --btn: #0f4a4c; --btn-hover: #14696a;
        }
        * { box-sizing: border-box; }
        html { color-scheme: dark; }
        body {
            font-family: "Segoe UI", Arial, sans-serif; margin: 0; color: var(--text);
            background:
                radial-gradient(1100px 700px at 12% 8%, rgba(45, 212, 191, 0.10), transparent 60%),
                radial-gradient(900px 600px at 92% 92%, rgba(232, 194, 122, 0.06), transparent 60%),
                linear-gradient(160deg, var(--bg-1), var(--bg-2) 55%, #06100f);
            background-attachment: fixed; height: 100vh; overflow: hidden;   /* page itself never scrolls */
        }
        ::-webkit-scrollbar { width: 8px; height: 8px; }
        ::-webkit-scrollbar-thumb { background: rgba(148, 226, 213, 0.22); border-radius: 8px; }
        ::-webkit-scrollbar-track { background: transparent; }

        /* ---- top bar ---- */
        .topbar { height: 72px; display: flex; align-items: center; padding: 0 20px 0 0; gap: 16px;
                  background: var(--glass-strong); border-bottom: 1px solid var(--line);
                  backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); position: relative; z-index: 20; }
        .topbar-left { width: 220px; flex-shrink: 0; display: flex; align-items: center; justify-content: center; height: 100%; }
        .logo-stamp { display: block; height: 60px; aspect-ratio: 163 / 240;
                      background: linear-gradient(135deg, #f6e2b0 0%, #d9ae62 38%, #b8893f 60%, #efd08e 100%);
                      -webkit-mask: url('logo.png') center / contain no-repeat; mask: url('logo.png') center / contain no-repeat;
                      filter: drop-shadow(0 -1px 0 rgba(0, 0, 0, 0.65)) drop-shadow(0 1px 0 rgba(255, 255, 255, 0.12)); opacity: 0.92; }
        .topbar-right { margin-left: auto; }

        /* ---- profile chip + dropdown (same as homepage) ---- */
        .profile-wrap { position: relative; }
        .profile { display: flex; align-items: center; gap: 12px; padding: 6px 14px 6px 8px; background: rgba(255, 255, 255, 0.05); border: 1px solid var(--line); border-radius: 30px; max-width: 280px; font-family: inherit; color: inherit; cursor: pointer; text-align: left; transition: .15s; }
        .profile:hover, .profile[aria-expanded="true"] { border-color: var(--accent); background: rgba(94, 234, 212, 0.10); }
        .profile-avatar { width: 38px; height: 38px; flex-shrink: 0; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 14px; font-weight: bold; color: #04201d; background: linear-gradient(135deg, var(--accent), var(--gold)); box-shadow: 0 0 0 2px rgba(94, 234, 212, 0.25); }
        .profile-text { display: flex; flex-direction: column; line-height: 1.25; min-width: 0; }
        .profile-name { font-size: 13px; font-weight: 600; color: #f2f7f6; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .profile-id { font-size: 11px; color: var(--muted); letter-spacing: .4px; }
        .profile-caret { color: var(--muted); font-size: 12px; margin-left: 2px; transition: transform .15s; }
        .profile[aria-expanded="true"] .profile-caret { transform: rotate(180deg); }
        .profile-menu { display: none; position: absolute; right: 0; top: calc(100% + 8px); min-width: 210px; padding: 6px; background: rgba(10, 30, 32, 0.96); border: 1px solid var(--line-strong); border-radius: 14px; box-shadow: 0 12px 32px rgba(0, 0, 0, 0.5); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); }
        .profile-menu.open { display: block; }
        .profile-menu a { display: block; padding: 10px 14px; border-radius: 10px; color: var(--text); text-decoration: none; font-size: 14px; }
        .profile-menu a.menu-logout:hover { background: rgba(248, 113, 113, 0.14); color: #fca5a5; }

        /* ---- layout: sidebar fixed, only the content area scrolls ---- */
        .layout { display: flex; height: calc(100vh - 72px); }
        .sidebar { width: 220px; background: var(--glass-strong); border-right: 1px solid var(--line); padding: 16px 12px; flex-shrink: 0; display: flex; flex-direction: column; gap: 3px; height: 100%; backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); }
        .dept-link { display: block; padding: 10px 14px; border-radius: 12px; border: 1px solid transparent; color: var(--muted); text-decoration: none; font-size: 14px; transition: .15s; }
        .dept-link:hover { background: rgba(255, 255, 255, 0.05); color: var(--text); }
        .dept-link.active { background: var(--gold-soft); border-color: rgba(232, 194, 122, 0.55); color: #f3dca6; font-weight: bold; box-shadow: 0 0 16px rgba(232, 194, 122, 0.10); }
        .dept-link .notif { float: right; background: #ef4444; color: #fff; font-size: 11px; font-weight: bold; padding: 1px 8px; border-radius: 10px; }
        .nav-sep { border-top: 1px solid var(--line); margin: 10px 0; }

        .content { flex: 1; min-width: 0; height: 100%; padding: 18px 30px 0; display: flex; flex-direction: column; }
        .view-body { flex: 1; min-height: 0; overflow-y: auto; padding: 0 2px 24px 0; }   /* the only part that scrolls */

        /* ---- filter bar: one line ---- */
        .filterbar { flex-shrink: 0; margin: 0 0 16px; display: flex; flex-wrap: nowrap; align-items: center; gap: 8px; padding: 8px 10px; background: var(--glass); border: 1px solid var(--line); border-radius: 16px; backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px); overflow-x: auto; }
        .filterbar select { flex: 1 1 0; min-width: 96px; text-overflow: ellipsis; }
        select, input { padding: 7px 10px; background: rgba(255, 255, 255, 0.05); border: 1px solid var(--line); border-radius: 10px; color: var(--text); font-size: 12.5px; outline: none; font-family: inherit; transition: .15s; }
        select:hover, input:hover { border-color: var(--line-strong); }
        select:focus, input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(94, 234, 212, 0.12); }
        select option { background: #0c2224; color: var(--text); }
        .range { flex: 0 0 auto; display: flex; align-items: center; gap: 2px; padding: 0 4px; background: rgba(255, 255, 255, 0.05); border: 1px solid var(--line); border-radius: 10px; transition: .15s; }
        .range:hover { border-color: var(--line-strong); }
        .range:focus-within { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(94, 234, 212, 0.12); }
        .range input { background: transparent; border: none; box-shadow: none; padding: 7px 4px; width: auto; }
        .range input[type="date"] { width: 118px; }
        .range input[type="time"] { width: 84px; }
        .range .sep { color: var(--muted); font-size: 12px; }
        .filterbar button { flex: 0 0 auto; padding: 8px 18px; background: linear-gradient(135deg, var(--btn), var(--btn-hover)); color: #eafffb; border: 1px solid var(--line-strong); border-radius: 10px; font-size: 13px; cursor: pointer; }
        .filterbar a.reset { flex: 0 0 auto; color: var(--muted); text-decoration: none; font-size: 13px; padding: 7px 8px; border-radius: 10px; }
        .filterbar a.reset:hover { color: var(--accent); background: rgba(255, 255, 255, 0.05); }

        /* ---- section header with Print button ---- */
        .sec-head { display: flex; justify-content: space-between; align-items: center; margin: 0 0 10px; }
        .sec-head + .chart-box, .sec-head + .table-wrap { margin-top: 0; }
        .sec-title { margin: 0; font-size: 15px; font-weight: 600; color: var(--accent); }
        .view-body > .sec-head:not(:first-child) { margin-top: 22px; }
        .print-btn { background: linear-gradient(135deg, var(--btn), var(--btn-hover)); color: #eafffb; border: 1px solid var(--line-strong); border-radius: 10px;
                     padding: 7px 16px; cursor: pointer; font-size: 13px; display: inline-flex; align-items: center; gap: 6px; }
        #printMeta { display: none; }

        /* ---- chart ---- */
        .chart-box { background: var(--glass); border: 1px solid var(--line); border-radius: 14px; padding: 14px; backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px); }
        .chart-wrap { position: relative; height: 300px; }
        .view-graph .chart-wrap { height: calc(100vh - 300px); min-height: 320px; }
        #chartPrintImg { display: none; }
        .chart-tools { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; font-size: 13px; color: var(--muted); min-height: 30px; }
        .zoom-back { background: rgba(255, 255, 255, 0.06); color: var(--text); border: 1px solid var(--line-strong); border-radius: 10px; padding: 5px 14px; cursor: pointer; font-size: 13px; }

        /* ---- pie chart: share of every action ---- */
        .pie-box { display: flex; flex-direction: column; gap: 22px; align-items: stretch; }
        .pie-wrap { position: relative; width: 340px; height: 340px; max-width: 100%; flex-shrink: 0; margin: 0 auto; }
        #pieImg { display: none; }
        .pie-list { width: 100%; padding: 0 6px; }   /* every action listed under the pie, no inner scroll */
        .pie-row { display: grid; grid-template-columns: 12px minmax(120px, 1.4fr) 2fr 56px 44px; align-items: center; gap: 10px; padding: 5px 8px; border-radius: 10px; font-size: 13px; cursor: default; transition: background .15s; }
        .pie-row:hover, .pie-row.hl { background: rgba(255, 255, 255, 0.06); }
        .pie-dot { width: 12px; height: 12px; border-radius: 4px; }
        .pie-name { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .pie-bar { height: 6px; border-radius: 6px; background: rgba(255, 255, 255, 0.08); overflow: hidden; }
        .pie-bar i { display: block; height: 100%; border-radius: 6px; transition: width .4s; }
        .pie-pct { text-align: right; font-weight: 600; color: #f2f7f6; }
        .pie-cnt { text-align: right; color: var(--muted); font-size: 12px; }
        .pie-total { margin: 0 0 8px 8px; font-size: 12px; color: var(--muted); }
        .pie-empty { color: var(--muted); font-size: 14px; padding: 30px 8px; }

        /* ---- log table ---- */
        .table-wrap { overflow-x: auto; background: var(--glass); border: 1px solid var(--line); border-radius: 14px; }
        table { width: 100%; border-collapse: collapse; }
        /* sideways scrollbar at the TOP of the table (easier to reach than scrolling to the bottom):
           the box is flipped upside down, which moves its scrollbar to the top, then the table is flipped back */
        .table-wrap { transform: rotateX(180deg); }
        .table-wrap > table { transform: rotateX(180deg); }
        .table-wrap::-webkit-scrollbar { height: 10px; }
        .table-wrap::-webkit-scrollbar-thumb { background: rgba(148, 226, 213, 0.35); }
        .table-wrap::-webkit-scrollbar-thumb:hover { background: rgba(94, 234, 212, 0.6); }
        .table-wrap td, .table-wrap th { white-space: nowrap; }   /* one thin line per row; scroll sideways for long values */
        th, td { padding: 4px 12px; border-bottom: 1px solid var(--line); text-align: left; font-size: 13px; line-height: 1.2; }
        th { background: rgba(20, 105, 106, 0.55); color: #eafffb; font-weight: 600; white-space: nowrap; padding: 6px 12px; border-bottom: 1px solid var(--line-strong); }
        tbody tr:nth-child(even) td { background: rgba(255, 255, 255, 0.025); }
        td:last-child { font-size: 12px; color: var(--muted); }
        /* !important so the badge colour wins over inline colours from log_helpers.php and the row tint text colour */
        .badge-success { color: #86efac !important; font-weight: bold; }
        .badge-failed  { color: #fca5a5 !important; font-weight: bold; }
        .badge-pending { color: #fde047 !important; font-weight: bold; }

        /* Severity rows (dark tints). !important also beats the inline colours set in log_helpers.php */
        /* Which rows are warning / critical is decided by getSeverity() in log_helpers.php */
        tr.sev-warning td  { background: rgba(250, 204, 21, 0.14) !important; color: #fde68a !important; }
        tr.sev-critical td { background: rgba(239, 68, 68, 0.20) !important; color: #fecaca !important; font-weight: bold; }
        tr.sev-critical td:first-child { border-left: 5px solid #ef4444 !important; }

        /* ---- Locked Accounts view ---- */
        .notice-ok { background: rgba(34, 197, 94, 0.12); border: 1px solid rgba(34, 197, 94, 0.40); color: #86efac; padding: 10px 14px; border-radius: 12px; font-size: 14px; margin-bottom: 14px; }
        .req-card { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 14px 18px; margin-bottom: 10px; background: var(--glass); border: 1px solid var(--line); border-radius: 14px; backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px); }
        .req-card .who { font-weight: 600; color: #f2f7f6; }
        .req-card .when { font-size: 12px; color: var(--muted); margin-top: 3px; }
        .req-card form { margin: 0; }
        .revive-btn { background: linear-gradient(135deg, var(--btn), var(--btn-hover)); color: #eafffb; border: 1px solid var(--line-strong); border-radius: 10px; padding: 8px 18px; cursor: pointer; font-size: 13px; }
        .req-empty { color: var(--muted); font-size: 14px; text-align: center; padding: 40px 0; }

        /* ---- printing: follows the dark theme (set PRINT_DARK = false in the script below for a plain white report) ---- */
        @page { margin: 10mm; }
        @media print {
            * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
            html { background: #04090a; }
            body { background: linear-gradient(160deg, var(--bg-1), var(--bg-2) 55%, #06100f); background-attachment: scroll; color: var(--text); height: auto; overflow: visible; }
            .topbar, .sidebar, .filterbar, .print-btn, .chart-tools, .logo-stamp, script { display: none !important; }
            .layout, .content, .view-body { display: block; height: auto; overflow: visible; padding: 0; }
            .sec-head .print-btn { display: none !important; }
            .chart-box, .table-wrap { backdrop-filter: none; -webkit-backdrop-filter: none; }
            .chart-box { margin-bottom: 12px; page-break-inside: avoid; }
            .chart-wrap, .pie-wrap canvas { display: none !important; }   /* !important: Chart.js sets display inline */
            #pieImg { display: block; width: 100%; max-height: 300px; object-fit: contain; }
            .pie-wrap { width: 300px; height: auto; }
            .pie-list { max-height: none; overflow: visible; }
            .chart-box.pie-card { page-break-inside: auto; break-inside: auto; }   /* the pie + list may be taller than one page */
            .pie-box { display: block; }
            .pie-wrap { margin: 0 auto 14px; }
            .pie-row { break-inside: avoid; page-break-inside: avoid; }
            #chartPrintImg { display: block; width: 100%; max-height: 330px; object-fit: contain; }
            .view-graph #chartPrintImg { max-height: 600px; }
            #printMeta { display: block; margin-bottom: 10px; font-size: 13px; color: var(--muted); }
            #printMeta strong { color: var(--text); font-size: 15px; }
            .table-wrap, .table-wrap > table { overflow: visible; transform: none; }
            table { width: 100%; }
            tr { page-break-inside: avoid; }
            th { white-space: normal; }

            /* plain white report instead (only when PRINT_DARK is false) */
            html.print-light { background: #fff; color-scheme: light; }
            html.print-light body { background: #fff !important; color: #000; }
            html.print-light .chart-box, html.print-light .table-wrap { background: none; border: none; padding: 0; }
            html.print-light #printMeta, html.print-light #printMeta strong { color: #333; }
            html.print-light th, html.print-light td { border: 1px solid #ddd; color: #000; }
            html.print-light th { background: #2196F3 !important; color: #fff; }
            html.print-light tbody tr:nth-child(even) td { background: #f9f9f9; }
            html.print-light td:last-child { color: #000; }
            html.print-light .pie-pct, html.print-light .pie-name { color: #000; }
            html.print-light .pie-cnt, html.print-light .pie-total { color: #444; }
            html.print-light .pie-bar { background: #e5e5e5; }
            html.print-light .badge-success { color: green !important; } html.print-light .badge-failed { color: red !important; } html.print-light .badge-pending { color: #f9a825 !important; }
            html.print-light tr.sev-warning td  { background: #ffe69c !important; color: #664d03 !important; }
            html.print-light tr.sev-critical td { background: #f1aeb5 !important; color: #842029 !important; }
            html.print-light tr.sev-critical td:first-child { border-left: 5px solid #d32f2f !important; }
        }
    </style>
</head>
<body>

<div class="topbar">
    <div class="topbar-left"><span class="logo-stamp" role="img" aria-label="Logo"></span></div>

    <div class="topbar-right">
        <div class="profile-wrap">
            <button type="button" class="profile" id="profileBtn" aria-haspopup="true" aria-expanded="false" title="<?= htmlspecialchars($profileName . ' (' . $workID . ')') ?>">
                <div class="profile-avatar"><?= htmlspecialchars($initials) ?></div>
                <div class="profile-text">
                    <span class="profile-name"><?= htmlspecialchars($profileName) ?></span>
                    <span class="profile-id"><?= htmlspecialchars($workID) ?></span>
                </div>
                <span class="profile-caret">▾</span>
            </button>
            <div class="profile-menu" id="profileMenu">
                <a class="menu-logout" href="logout.php" onclick="return confirm('Log out?');">⏻ Log Out</a>
            </div>
        </div>
    </div>
</div>

<div class="layout">
    <aside class="sidebar">
        <a class="dept-link <?= $view === 'dashboard' ? 'active' : '' ?>" href="<?= htmlspecialchars($navHref('dashboard')) ?>">📊 Dashboard</a>
        <a class="dept-link <?= $view === 'graph' ? 'active' : '' ?>" href="<?= htmlspecialchars($navHref('graph')) ?>">📈 Graph</a>
        <a class="dept-link <?= $view === 'logs' ? 'active' : '' ?>" href="<?= htmlspecialchars($navHref('logs')) ?>">📋 Logs</a>
        <a class="dept-link <?= $view === 'pie' ? 'active' : '' ?>" href="<?= htmlspecialchars($navHref('pie')) ?>">🥧 Pie Chart</a>
        <div class="nav-sep"></div>
        <a class="dept-link <?= $view === 'locked' ? 'active' : '' ?>" href="dashboard.php?view=locked">🔒 Locked Accounts<?php if ($notifLocked > 0): ?><span class="notif"><?= $notifLocked ?></span><?php endif; ?></a>
    </aside>

    <div class="content view-<?= $view ?>">

<?php if ($view !== 'locked'): ?>
        <!-- one-line filter: applies to Dashboard, Graph and Logs -->
        <form method="GET" class="filterbar">
            <input type="hidden" name="view" value="<?= htmlspecialchars($view) ?>">

            <select name="username" title="Work ID">
                <option value="">All Work IDs</option>
                <?php foreach ($usernames as $u): ?>
                    <option value="<?= htmlspecialchars($u['username']) ?>" <?= $username === $u['username'] ? 'selected' : '' ?>>
                        <?= htmlspecialchars($u['username']) ?><?= !empty($u['full_name']) ? ' — ' . htmlspecialchars($u['full_name']) : '' ?>
                    </option>
                <?php endforeach; ?>
            </select>

            <select name="action" title="Action">
                <option value="">All Actions</option>
                <?php foreach ($actionOptions as $val => $label): ?>
                    <option value="<?= htmlspecialchars($val) ?>" <?= $action === (string)$val ? 'selected' : '' ?>><?= htmlspecialchars($label) ?></option>
                <?php endforeach; ?>
            </select>

            <select name="filename" title="File">
                <option value="">All Files</option>
                <?php foreach ($filenames as $f): ?>
                    <option value="<?= htmlspecialchars($f['filename']) ?>" <?= $filename === $f['filename'] ? 'selected' : '' ?>>
                        <?= htmlspecialchars($f['filename']) ?>
                    </option>
                <?php endforeach; ?>
            </select>

            <div class="range" title="Date range">
                <input type="date" name="date_from" value="<?= htmlspecialchars($dateFrom) ?>">
                <span class="sep">–</span>
                <input type="date" name="date_to" value="<?= htmlspecialchars($dateTo) ?>">
            </div>
            <div class="range" title="Time range">
                <input type="time" name="time_from" value="<?= htmlspecialchars($timeFrom) ?>">
                <span class="sep">–</span>
                <input type="time" name="time_to" value="<?= htmlspecialchars($timeTo) ?>">
            </div>

            <button type="submit">Filter</button>
            <a class="reset" href="dashboard.php?view=<?= htmlspecialchars($view) ?>">Reset</a>
        </form>
<?php endif; ?>

        <div class="view-body">

<?php if ($view !== 'locked'): ?>
            <!-- Shown only when printing, summarizing the active filters -->
            <div id="printMeta">
                <strong><?= htmlspecialchars($printTitle) ?></strong><br>
                Generated: <?= date('Y-m-d H:i:s') ?><br>
                Filters —
                Work ID: <?= htmlspecialchars($username ?: 'All') ?>,
                Action: <?= htmlspecialchars($action ?: 'All') ?>,
                File: <?= htmlspecialchars($filename ?: 'All') ?>,
                Date: <?= htmlspecialchars($dateFrom ?: '...') ?> to <?= htmlspecialchars($dateTo ?: '...') ?>,
                Time: <?= htmlspecialchars($timeFrom ?: '...') ?> to <?= htmlspecialchars($timeTo ?: '...') ?>
            </div>
<?php endif; ?>

<?php if ($showChart): ?>
            <div class="sec-head">
                <h3 class="sec-title">Activity Graph</h3>
                <button type="button" class="print-btn" onclick="printPage()">🖨️ Print <?= $view === 'dashboard' ? 'Report' : 'Graph' ?></button>
            </div>
            <!-- Real-time chart: events over time, same filters as the logs -->
            <div class="chart-box">
                <div class="chart-tools">
                    <button type="button" id="zoomBack" class="zoom-back" style="display:none" onclick="zoomOut()">&larr; Back</button>
                    <span id="zoomHint"></span>
                </div>
                <div class="chart-wrap">
                    <canvas id="liveChart"></canvas>
                </div>
                <img id="chartPrintImg" alt="Activity chart">
            </div>
<?php endif; ?>

<?php if ($showLogs): ?>
            <div class="sec-head">
                <h3 class="sec-title">Audit Logs</h3>
                <?php if ($view === 'logs'): ?>
                    <button type="button" class="print-btn" onclick="printPage()">🖨️ Print Logs</button>
                <?php endif; ?>

            </div>
            <div class="table-wrap">
            <table>
                <tr>
                    <th>Work ID</th>
                    <th>Full Name</th>
                    <th>Filename</th>
                    <th>Action</th>
                    <th>Affected Account</th>
                    <th>Status</th>
                    <th>Time</th>
                    <th>IP Address</th>
                    <th>Device</th>
                </tr>
                <tbody id="logTableBody"><?= renderLogRows($logs) ?></tbody>
            </table>
            </div>
<?php endif; ?>

<?php if ($showPie): ?>
            <div class="sec-head">
                <h3 class="sec-title">Action Share (%)</h3>
                <button type="button" class="print-btn" onclick="printPage()">🖨️ Print Pie Chart</button>
            </div>
            <!-- every action that happened (same filters as the logs), as a share of the total -->
            <div class="chart-box pie-card">
                <div class="pie-box">
                    <div class="pie-wrap">
                        <canvas id="pieChart"></canvas>
                        <img id="pieImg" alt="Action share chart">
                    </div>
                    <div class="pie-list" id="pieList"><div class="pie-empty">Loading...</div></div>
                </div>
            </div>
<?php endif; ?>

<?php if ($view === 'locked'): ?>
            <?php if ($notice): ?>
                <div class="notice-ok"><?= htmlspecialchars($notice) ?></div>
            <?php endif; ?>

            <div class="sec-head"><h3 class="sec-title">Locked Accounts</h3></div>
            <?php if (empty($lockedAccounts)): ?>
                <p class="req-empty">No locked accounts.</p>
            <?php else: ?>
                <?php foreach ($lockedAccounts as $la): ?>
                    <div class="req-card">
                        <div>
                            <div class="who"><?= htmlspecialchars($la['work_id']) ?></div>
                            <div class="when">Locked at <?= htmlspecialchars($la['locked_at'] ?? '-') ?></div>
                        </div>
                        <form method="POST" action="dashboard.php?view=locked" onsubmit="return confirm('Reactivate this account?');">
                            <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
                            <input type="hidden" name="revive_work_id" value="<?= htmlspecialchars($la['work_id']) ?>">
                            <button type="submit" class="revive-btn">Revive</button>
                        </form>
                    </div>
                <?php endforeach; ?>
            <?php endif; ?>
<?php endif; ?>

        </div>
    </div>
</div>

<?php if ($showChart || $showPie): ?>
<!-- For offline demos, download chart.umd.js next to this file and use src="chart.umd.js" -->
<script src="https://cdn.jsdelivr.net/npm/chart.js@4"></script>
<?php endif; ?>
<?php if ($showLogs): ?>
<script src="refresh.js"></script>
<?php endif; ?>
<script>
    // Printing follows the dark theme. Set to false to print a plain white report instead.
    var PRINT_DARK = true;
    if (!PRINT_DARK) document.documentElement.classList.add('print-light');

    // ---------- Profile dropdown ----------
    (function () {
        var btn = document.getElementById('profileBtn');
        var menu = document.getElementById('profileMenu');
        if (!btn || !menu) return;
        function setOpen(open) {
            menu.classList.toggle('open', open);
            btn.setAttribute('aria-expanded', open ? 'true' : 'false');
        }
        btn.addEventListener('click', function (e) { e.stopPropagation(); setOpen(!menu.classList.contains('open')); });
        document.addEventListener('click', function (e) { if (!menu.contains(e.target)) setOpen(false); });
        document.addEventListener('keydown', function (e) { if (e.key === 'Escape') setOpen(false); });
    })();

    // Row colours (warning / critical) come from getSeverity() in log_helpers.php

    // ---------- Logs: auto-refresh (only when the log table is on this view) ----------
    var refreshId = null;
    function startRefresh() {
        if (!document.getElementById('logTableBody') || typeof reportrefresh !== 'function') return;
        reportrefresh();
        refreshId = setInterval(function() { reportrefresh(); }, 1000);
    }
    startRefresh();

    function printPage() {
        // Pause auto-refresh briefly so the table doesn't change mid-print
        if (refreshId) clearInterval(refreshId);
        window.print();
        if (refreshId) refreshId = setInterval(function() { reportrefresh(); }, 1000);
    }

<?php if ($showChart): ?>
    // ---- Real-time chart (click a day/hour to zoom in, Back to zoom out) ----
    var zoomStack = [];        // each item: { start, end } in epoch seconds
    var currentRes = 'hour';
    var currentStarts = [];

    function chartUrl() {
        var qs = new URLSearchParams(window.location.search);   // same filters as the table
        qs.delete('view');
        if (zoomStack.length) {
            var z = zoomStack[zoomStack.length - 1];
            qs.set('zoom_start', z.start);
            qs.set('zoom_end', z.end);
        }
        return 'chart_data.php?' + qs.toString();
    }

    function zoomOut() {
        zoomStack.pop();
        updateChart();
    }

    // dark theme: light chart text and faint grid lines
    Chart.defaults.color = '#9db8b6';
    Chart.defaults.borderColor = 'rgba(148, 226, 213, 0.12)';

    var liveChart = new Chart(document.getElementById('liveChart'), {
        type: 'bar',
        data: { labels: [], datasets: [] },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: false,
            plugins: {
                title: { display: true, text: 'Loading...' },
                legend: { position: 'bottom', labels: { boxWidth: 12, font: { size: 11 } } },
                tooltip: { filter: function(item) { return item.raw > 0; } }   // hide zero rows
            },
            interaction: { mode: 'index', intersect: false },
            onClick: function(evt, els, chart) {
                var pts = chart.getElementsAtEventForMode(evt, 'index', { intersect: false }, true);
                if (!pts.length) return;
                var t = currentStarts[pts[0].index];
                if (t === undefined) return;
                if (currentRes === 'day')       zoomStack.push({ start: t, end: t + 86399 });
                else if (currentRes === 'hour') zoomStack.push({ start: t, end: t + 3599 });
                else return;                     // already per minute
                updateChart();
            },
            scales: {
                x: { stacked: true, title: { display: true, text: 'Time', font: { size: 12, weight: 'bold' } }, ticks: { autoSkip: true, maxTicksLimit: 24, maxRotation: 0 } },
                y: { stacked: true, beginAtZero: true, title: { display: true, text: 'Number of events (count)', font: { size: 12, weight: 'bold' } }, ticks: { precision: 0 } }
            }
        }
    });

    // the printed report is on white paper, so the print copy of the chart is drawn with dark text, then the dark theme is restored
    function chartPrintImage() {
        if (PRINT_DARK) return liveChart.toBase64Image();   // dark report: the chart keeps its dark-theme colours
        var c = Chart.defaults, oldColor = c.color, oldBorder = c.borderColor;
        c.color = '#333'; c.borderColor = 'rgba(0, 0, 0, 0.12)';
        liveChart.update('none');
        var img = liveChart.toBase64Image();
        c.color = oldColor; c.borderColor = oldBorder;
        liveChart.update('none');
        return img;
    }

    function updateChart() {
        fetch(chartUrl(), { cache: 'no-store' })
            .then(function(r) { return r.ok ? r.json() : null; })
            .then(function(d) {
                if (!d) return;
                currentRes = d.res;
                currentStarts = d.starts;
                document.getElementById('zoomBack').style.display = zoomStack.length ? 'inline-block' : 'none';
                document.getElementById('zoomHint').textContent =
                    d.res === 'day'  ? 'Click a day to see its hours' :
                    d.res === 'hour' ? 'Click an hour to see its minutes' : 'Per-minute detail';
                document.getElementById('liveChart').style.cursor = d.res === 'minute' ? 'default' : 'pointer';

                // remember which legend items the user switched off
                var hidden = {};
                liveChart.data.datasets.forEach(function(ds, i) { hidden[ds.label] = !liveChart.isDatasetVisible(i); });

                liveChart.options.plugins.title.text = d.title;
                liveChart.data.labels = d.labels;
                liveChart.data.datasets = d.series.map(function(sr) {
                    return {
                        label: sr.label, data: sr.data, backgroundColor: sr.color,
                        borderWidth: 0, barPercentage: 0.95, categoryPercentage: 1,
                        hidden: !!hidden[sr.label]
                    };
                });
                liveChart.update();
                // keep the print image ready so it's loaded before the print dialog opens
                document.getElementById('chartPrintImg').src = chartPrintImage();
            })
            .catch(function() {});
    }
    updateChart();
    setInterval(updateChart, 3000);

    // Printing: copy the chart canvas into an <img> so it prints sharp
    window.addEventListener('beforeprint', function() {
        document.getElementById('chartPrintImg').src = chartPrintImage();
    });
<?php endif; ?>
<?php if ($showPie): ?>
    // dark theme chart text (the bar chart block sets this too, but it is not on the Logs view)
    Chart.defaults.color = '#9db8b6';
    Chart.defaults.borderColor = 'rgba(148, 226, 213, 0.12)';

    // ---- Pie chart: percentage of every action (same filters as the logs) ----

    // writes the % on each big slice
    var piePctLabels = { id: 'pctLabels', afterDatasetsDraw: function (chart) {
        var ds = chart.data.datasets[0]; if (!ds) return;
        var total = ds.data.reduce(function (a, b) { return a + b; }, 0); if (!total) return;
        var ctx = chart.ctx; ctx.save();
        ctx.fillStyle = '#fff'; ctx.font = 'bold 11px "Segoe UI", Arial'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        chart.getDatasetMeta(0).data.forEach(function (arc, i) {
            var pct = ds.data[i] / total * 100;
            if (pct < 4) return;
            var p = arc.tooltipPosition(); ctx.fillText(pct.toFixed(1) + '%', p.x, p.y);
        });
        ctx.restore();
    } };

    var pieChart = new Chart(document.getElementById('pieChart'), {
        type: 'pie',
        data: { labels: [], datasets: [{ data: [], backgroundColor: [], borderWidth: 0, hoverOffset: 10 }] },
        options: {
            responsive: true, maintainAspectRatio: false, animation: false,   // no animation, so the print image is always the finished chart
            plugins: {
                legend: { display: false },
                tooltip: { callbacks: { label: function (c) {
                    var total = c.dataset.data.reduce(function (a, b) { return a + b; }, 0);
                    return ' ' + c.label + ': ' + c.raw + ' (' + (total ? (c.raw / total * 100).toFixed(1) : 0) + '%)';
                } } }
            },
            onHover: function (evt, els) {
                var rows = document.querySelectorAll('.pie-row');
                rows.forEach(function (r) { r.classList.remove('hl'); });
                if (els.length && rows[els[0].index]) rows[els[0].index].classList.add('hl');
            }
        },
        plugins: [piePctLabels]
    });

    function pieUrl() {
        var qs = new URLSearchParams(window.location.search);
        qs.delete('view');
        return 'pie_data.php?' + qs.toString();
    }

    var lastPie = '';
    function updatePie() {
        fetch(pieUrl(), { cache: 'no-store' })
            .then(function (r) { return r.ok ? r.text() : null; })
            .then(function (txt) {
                if (txt === null || txt === lastPie) return;   // nothing new
                lastPie = txt;
                var d = JSON.parse(txt), list = document.getElementById('pieList');
                var total = d.total || 0;

                pieChart.data.labels = d.items.map(function (i) { return i.label; });
                pieChart.data.datasets[0].data = d.items.map(function (i) { return i.count; });
                pieChart.data.datasets[0].backgroundColor = d.items.map(function (i) { return i.color; });
                pieChart.update();

                if (!total) { list.innerHTML = '<div class="pie-empty">No activity for the selected filters.</div>'; return; }
                var html = '<div class="pie-total">' + total + ' events in total</div>';
                d.items.forEach(function (i, idx) {
                    var pct = i.count / total * 100;
                    html += '<div class="pie-row" data-i="' + idx + '">'
                          + '<span class="pie-dot" style="background:' + i.color + '"></span>'
                          + '<span class="pie-name" title="' + i.label.replace(/"/g, '&quot;') + '">' + i.label.replace(/</g, '&lt;') + '</span>'
                          + '<span class="pie-bar"><i style="width:' + pct.toFixed(1) + '%;background:' + i.color + '"></i></span>'
                          + '<span class="pie-pct">' + pct.toFixed(1) + '%</span>'
                          + '<span class="pie-cnt">' + i.count + '</span></div>';
                });
                list.innerHTML = html;
                // hovering a row pops out its slice
                list.querySelectorAll('.pie-row').forEach(function (row) {
                    row.addEventListener('mouseenter', function () {
                        var idx = +row.dataset.i;
                        pieChart.setActiveElements([{ datasetIndex: 0, index: idx }]);
                        pieChart.tooltip.setActiveElements([{ datasetIndex: 0, index: idx }], { x: 150, y: 150 });
                        pieChart.update();
                    });
                    row.addEventListener('mouseleave', function () {
                        pieChart.setActiveElements([]); pieChart.tooltip.setActiveElements([], { x: 0, y: 0 }); pieChart.update();
                    });
                });
                document.getElementById('pieImg').src = pieChart.toBase64Image();
            })
            .catch(function () {});
    }
    updatePie();
    setInterval(updatePie, 3000);

    window.addEventListener('beforeprint', function() {
        pieChart.update('none');
        document.getElementById('pieImg').src = pieChart.toBase64Image();
    });
<?php endif; ?>
</script>
</body>
</html>