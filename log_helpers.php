<?php
// Shared by dashboard.php, chart_data.php and log_rows.php.
// One place to change what counts as "warning" or "critical".

function isAdminUser($username) {
    return stripos($username, 'admin') === 0;
}

// The detailed login actions written by login.php once the CAPTCHA is required:
//   "CAPTCHA FAILED, PASSWORD CORRECT" / "CAPTCHA FAILED, PASSWORD WRONG"
//   "CAPTCHA PASSED, PASSWORD CORRECT" / "CAPTCHA PASSED, PASSWORD WRONG"
function isCaptchaFailedAction($action) {
    return $action === 'CAPTCHA_FAILED' || strpos($action, 'CAPTCHA FAILED,') === 0;
}
function isCaptchaPassedAction($action) {
    return strpos($action, 'CAPTCHA PASSED,') === 0;
}

// Any login-type event (no real file involved)
function isLoginEvent($action) {
    return in_array($action, ['LOGIN', 'CAPTCHA_FAILED', 'CAPTCHA_SHOW', 'ACCOUNT_LOCKED', 'LOGIN_BLOCKED', 'ACCOUNT_REVIVED', 'ADMIN_COOLDOWN'], true)
        || isCaptchaFailedAction($action)
        || isCaptchaPassedAction($action);
}

// Returns 'critical', 'warning' or '' (normal)
function getSeverity($log) {
    $action  = $log['action'];
    $status  = $log['status'];
    $isAdmin = isAdminUser($log['username']);

    // Any CAPTCHA failure is critical (old "CAPTCHA_FAILED" rows and the new "CAPTCHA FAILED, PASSWORD ..." rows)
    if (isCaptchaFailedAction($action)) return 'critical';

    // Account lockout events are critical (account locked, or a locked account tried to log in)
    if ($action === 'ACCOUNT_LOCKED' || $action === 'LOGIN_BLOCKED') return 'critical';

    // ADMIN1 login paused for 15 minutes after a failure once the CAPTCHA is showing
    if ($action === 'ADMIN_COOLDOWN') return 'critical';

    // File tampering: content changed (INTEGRITY_FAIL) or file missing from storage (STORAGE_MISMATCH)
    if ($action === 'INTEGRITY_FAIL' || $action === 'STORAGE_MISMATCH') return 'critical';

    // Admin reactivated an account: warning if it worked, critical if it was rejected (e.g. bad CSRF token)
    if ($action === 'ACCOUNT_REVIVED') return $status === 'SUCCESS' ? 'warning' : 'critical';

    // Any failure after the CAPTCHA appeared is critical (it counts toward the 3-strike lock),
    // so "CAPTCHA PASSED, PASSWORD WRONG" is red for every account
    if (isCaptchaPassedAction($action) && $status !== 'SUCCESS') return 'critical';
    // CAPTCHA shown = warning for every account (ADMIN1 included)
    if ($action === 'CAPTCHA_SHOW') return 'warning';

    return '';
}

// Normal users: every row is shown.
// Admin accounts: routine activity (view, download...) stays hidden, but login-related
// events, account revives and anything critical (including INTEGRITY_FAIL / STORAGE_MISMATCH) are always shown.
function isVisibleLog($log) {
    if (!isAdminUser($log['username'])) return true;
    return isLoginEvent($log['action']) || getSeverity($log) === 'critical';
}

// Builds the <tr> rows for the report table.
// Used by dashboard.php (first load) AND log_rows.php (auto-refresh),
// so the row colours are always the same.
// Colours are INLINE styles on every cell (dark theme tints), so the whole row is coloured even if
// the page CSS is old or cached. The white print report overrides them through the sev-* classes.
function renderLogRows($logs) {
    if (empty($logs)) {
        return '<tr><td colspan="9">No logs found.</td></tr>';
    }
    $h = function ($v) { return htmlspecialchars((string)$v, ENT_QUOTES); };

    $print = '-webkit-print-color-adjust:exact;print-color-adjust:exact;';
    $rowStyle = [
        'critical' => 'background-color:rgba(239,68,68,0.20);color:#fecaca;font-weight:bold;' . $print,   // dark red tint
        'warning'  => 'background-color:rgba(250,204,21,0.14);color:#fde68a;' . $print,                   // dark yellow tint
    ];

    $out = '';
    foreach ($logs as $log) {
        $sev   = getSeverity($log);
        $style = $sev ? $rowStyle[$sev] : '';
        $td    = $style ? ' style="' . $style . '"' : '';
        $tdFirst = $style
            ? ' style="' . $style . ($sev === 'critical' ? 'border-left:5px solid #ef4444;' : '') . '"'
            : '';

        // login-type events have no real file, so show '-' in the Filename column
        $fileCell = isLoginEvent($log['action']) ? '-' : $h($log['filename']);

        // Target User = the account an admin action was done to (e.g. who was revived)
        $targetCell = (($log['target_work_id'] ?? '') !== '') ? $h($log['target_work_id']) : '-';
        // older revive rows saved the target in the Filename column (e.g. "Account Revived: FIN1")
        if ($targetCell === '-' && $log['action'] === 'ACCOUNT_REVIVED' && ($log['filename'] ?? '') !== '' && $log['filename'] !== '-') {
            $targetCell = $h(trim(preg_replace('/^Account Revived:\s*/i', '', $log['filename'])));
        }

        $statusClass = $log['status'] === 'SUCCESS' ? 'badge-success'
                     : ($log['status'] === 'PENDING' ? 'badge-pending' : 'badge-failed');

        $out .= '<tr class="' . ($sev ? 'sev-' . $sev : '') . '">'
              . '<td' . $tdFirst . '>' . $h($log['username']) . '</td>'
              . '<td' . $td . '>' . $h($log['full_name'] ?? '-') . '</td>'
              . '<td' . $td . '>' . $fileCell . '</td>'
              . '<td' . $td . '>' . $h($log['action']) . '</td>'
              . '<td' . $td . '>' . $targetCell . '</td>'
              . '<td class="' . $statusClass . '"' . $td . '>' . $h($log['status']) . '</td>'
              . '<td' . $td . '>' . $h($log['time']) . '</td>'
              . '<td' . $td . '>' . $h($log['ip_address']) . '</td>'
              . '<td' . $td . '>' . $h($log['device']) . '</td>'
              . '</tr>';
    }
    return $out;
}