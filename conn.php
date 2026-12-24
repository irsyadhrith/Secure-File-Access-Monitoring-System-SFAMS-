<?php
// hide errors from visitors, log them instead
ini_set('display_errors', '0');
ini_set('log_errors', '1');

$servername = "db";
$username = "root";
$password = "YOUR_DB_PASSWORD_HERE";
$dbname = "fyp";

$conn = new mysqli($servername, $username, $password, $dbname);
$conn->set_charset('utf8mb4');
$conn->query("SET time_zone = '+08:00'");   // make NOW() and column defaults use Malaysia time
date_default_timezone_set('Asia/Kuala_Lumpur');

function register($workId, $hashedPassword) {
    global $conn;
    $sql = "INSERT INTO users (work_id, password) VALUES (?, ?)";
    $stmt = $conn->prepare($sql);
    $stmt->bind_param("ss", $workId, $hashedPassword);
    $stmt->execute();
}

function login($workId, $hashedPassword) {
    global $conn;
    $sql = "SELECT * FROM users WHERE work_id=? AND password=?";
    $stmt = $conn->prepare($sql);
    $stmt->bind_param("ss", $workId, $hashedPassword);
    $stmt->execute();
    $result = $stmt->get_result();
    return $result->fetch_assoc();
}

function selectUserByWorkId($workId) {
    global $conn;
    $sql = "SELECT * FROM users WHERE work_id=?";
    $stmt = $conn->prepare($sql);
    $stmt->bind_param("s", $workId);
    $stmt->execute();
    $result = $stmt->get_result();
    return $result->fetch_assoc();
}

/*
 * Can this user open this file?
 * Allowed when: file is for all departments, OR the user is in the uploader's department,
 * OR the file was shared with the user's department (file_departments),
 * OR the user has an approved access request.
 * Used by viewfile.php and actions.php (and should be used by homepage.php too).
 */
function canAccessFile($fileId, $record, $workId) {
    global $conn;
    if (!$record) return false;
    if ($record['visibility'] === 'all') return true;

    $me = selectUserByWorkId($workId);
    $myDeptId = (int)($me['department_id'] ?? 0);

    // 1) uploader's own department
    if ($myDeptId > 0 && $myDeptId === (int)$record['department_id']) return true;

    // 2) a department the file was shared with
    if ($record['visibility'] === 'selected' && $myDeptId > 0) {
        $q = $conn->prepare("SELECT 1 FROM file_departments WHERE file_id = ? AND department_id = ?");
        $q->bind_param('ii', $fileId, $myDeptId);
        $q->execute();
        $found = (bool)$q->get_result()->fetch_row();
        $q->close();
        if ($found) return true;
    }

    // 3) an approved access request
    $q = $conn->prepare("SELECT id FROM access_requests WHERE file_id = ? AND requested_by = ? AND status = 'approved'");
    $q->bind_param('is', $fileId, $workId);
    $q->execute();
    $approved = (bool)$q->get_result()->fetch_assoc();
    $q->close();
    return $approved;
}

/*
 * ---------- Roles + archive / revive rules ----------
 * Needs users.role ('staff','manager','admin') and files.archived_at / archived_by.
 */
if (!function_exists('isManagerOfDepartment')) {
    // manager of THIS department only
    function isManagerOfDepartment($workId, $deptId) {
        $u = selectUserByWorkId($workId);
        return ($u['role'] ?? '') === 'manager'
            && (int)$deptId > 0
            && (int)($u['department_id'] ?? 0) === (int)$deptId;
    }
}

// Archive: the file's uploader only.
// (To let the department manager archive too, add:  || isManagerOfDepartment($workId, $record['department_id']) )
function canArchiveFile($workId, $record) {
    return $record && $record['uploaded_by'] === $workId;
}

// Revive: the uploader, or the manager of the file's department.
function canReviveFile($workId, $record) {
    if (!$record) return false;
    if ($record['uploaded_by'] === $workId) return true;
    return isManagerOfDepartment($workId, $record['department_id']);
}

// Un-archive a file and close every pending revive request for it (all or nothing).
function reviveFileNow($fileId, $workId) {
    global $conn;
    try {
        $conn->begin_transaction();

        $stmt = $conn->prepare("UPDATE files SET archived_at = NULL, archived_by = NULL WHERE id = ? AND archived_at IS NOT NULL");
        $stmt->bind_param('i', $fileId);
        $stmt->execute();
        $changed = $stmt->affected_rows;
        $stmt->close();

        $stmt = $conn->prepare("UPDATE revive_requests SET status = 'approved', resolved_by = ?, resolved_at = NOW() WHERE file_id = ? AND status = 'pending'");
        $stmt->bind_param('si', $workId, $fileId);
        $stmt->execute();
        $stmt->close();

        $conn->commit();
        return $changed > 0;
    } catch (Throwable $e) {
        $conn->rollback();
        error_log('reviveFileNow failed: ' . $e->getMessage());
        return false;
    }
}

// ---------- Real visitor IP behind the Cloudflare tunnel ----------
// Name of the cloudflared service in docker-compose.yml
const TRUSTED_PROXY_HOST = 'cloudflared';

// Returns the visitor's real IP.
// CF-Connecting-IP is only trusted when the request really came from our cloudflared container,
// otherwise anyone hitting Apache directly (port 8080) could send a fake header and hide their IP.
function getClientIp(): string {
    $remote = $_SERVER['REMOTE_ADDR'] ?? 'unknown';

    $proxyIp    = gethostbyname(TRUSTED_PROXY_HOST);   // Docker DNS -> e.g. 172.18.0.5
    $fromTunnel = ($proxyIp !== TRUSTED_PROXY_HOST && $remote === $proxyIp);

    if ($fromTunnel && !empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
        $cfIp = trim($_SERVER['HTTP_CF_CONNECTING_IP']);
        if (filter_var($cfIp, FILTER_VALIDATE_IP)) {
            return $cfIp;                                // real visitor (IPv4 or IPv6)
        }
    }
    return $remote;                                      // direct access, e.g. localhost:8080 testing
}

function logAction($username, $filename, $action, $status, $target = null) {
    global $conn;

    // Cut values so they always fit the columns (prevents "Data too long" crash)
    $username = mb_substr(trim((string)$username), 0, 100);   // work_id (match ALTER below)
    $filename = mb_substr((string)$filename, 0, 255);
    $action   = mb_substr((string)$action, 0, 50);
    $status   = mb_substr((string)$status, 0, 50);
    $ip       = mb_substr(getClientIp(), 0, 45);   // real visitor IP, not the tunnel's Docker IP
    $device   = mb_substr($_SERVER['HTTP_USER_AGENT'] ?? 'unknown', 0, 255);
    $time     = date('Y-m-d H:i:s');
    $target   = ($target === null || $target === '') ? null : mb_substr(trim((string)$target), 0, 100);   // account an admin action was done to

    try {
        $sql = "INSERT INTO users_log (work_id, filename, action, status, time, ip_address, device, target_work_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
        $stmt = $conn->prepare($sql);
        $stmt->bind_param("ssssssss", $username, $filename, $action, $status, $time, $ip, $device, $target);
        $stmt->execute();
    } catch (mysqli_sql_exception $e) {
        // Logging must never crash the page
        error_log('logAction failed: ' . $e->getMessage());
    }
}

/*
 * !!! TEMPORARY STUB !!!
 * Replace the body with your real per-file access-control logic.
 * Returning false means "never denied", so this check does nothing until you do.
 */
if (!function_exists('isAccessDenied')) {
    function isAccessDenied($workId, $filename) {
        global $conn;
        // TODO: paste your real access-control logic here
        return false;
    }
}

function getAuditLogs($username = '', $action = '', $filename = '', $dateFrom = '', $dateTo = '', $timeFrom = '', $timeTo = '') {
    global $conn;
    $sql = "SELECT ul.*, ul.work_id AS username, u.full_name 
            FROM users_log ul
            LEFT JOIN users u ON ul.work_id = u.work_id
            WHERE 1=1";
    $types = "";
    $params = [];
    if (!empty($username)) {
        $sql .= " AND ul.work_id = ?";
        $types .= "s";
        $params[] = $username;
    }
    if (!empty($action)) {
        if ($action === 'CAPTCHA_FAILED') {
            // old rows "CAPTCHA_FAILED" + new rows "CAPTCHA FAILED, PASSWORD CORRECT/WRONG"
            $sql .= " AND (ul.action = 'CAPTCHA_FAILED' OR ul.action LIKE 'CAPTCHA FAILED,%')";
        } else {
            $sql .= " AND ul.action = ?";
            $types .= "s";
            $params[] = $action;
        }
    }
    if (!empty($filename)) {
        $sql .= " AND ul.filename = ?";
        $types .= "s";
        $params[] = $filename;
    }
    if (!empty($dateFrom)) {
        $sql .= " AND ul.time >= ?";
        $types .= "s";
        $params[] = $dateFrom . " 00:00:00";
    }
    if (!empty($dateTo)) {
        $sql .= " AND ul.time <= ?";
        $types .= "s";
        $params[] = $dateTo . " 23:59:59";
    }
    if (!empty($timeFrom)) {
        $sql .= " AND TIME(ul.time) >= ?";
        $types .= "s";
        $params[] = $timeFrom;
    }
    if (!empty($timeTo)) {
        $sql .= " AND TIME(ul.time) <= ?";
        $types .= "s";
        $params[] = $timeTo;
    }
    // same second (e.g. 3rd LOGIN FAILED + CAPTCHA_SHOW): the row written later shows on top
    $sql .= " ORDER BY ul.time DESC, ul.id DESC";
    $stmt = $conn->prepare($sql);
    if (!empty($params)) {
        $stmt->bind_param($types, ...$params);
    }
    $stmt->execute();
    $result = $stmt->get_result();
    return $result->fetch_all(MYSQLI_ASSOC);
}

// Filter dropdowns on the admin dashboard: only REAL accounts and REAL files.
// Typed-in junk from failed logins (e.g. "' OR '1'='1", "ADM") stays in the audit log but is not offered in the filter.
function getInfoByUsername() {
    global $conn;
    $result = $conn->query(
        "SELECT DISTINCT u.work_id AS username, u.full_name
         FROM users_log ul
         JOIN users u ON ul.work_id = u.work_id
         ORDER BY u.work_id"
    );
    return $result->fetch_all(MYSQLI_ASSOC);
}

function getInfoByFilename() {
    global $conn;
    $result = $conn->query(
        "SELECT original_name AS filename
         FROM files
         WHERE deleted_at IS NULL
         ORDER BY uploaded_at DESC"
    );
    return $result ? $result->fetch_all(MYSQLI_ASSOC) : [];
}

?>