<?php
session_start();
include 'conn.php';

if (!isset($_SESSION['workID'])) {
    header("Location: login.php");
    exit();
}
$workID = $_SESSION['workID'];

// ADMIN1 is not a file user: the admin always works in the dashboard
if ($workID === 'ADMIN1') {
    header("Location: dashboard.php");
    exit();
}

// ---- current user's own department ----
$currentUser = selectUserByWorkId($workID);
$myDeptId = (int)($currentUser['department_id'] ?? 0);

// ---- profile chip (top right): full name, Work ID, and initials for the avatar ----
$profileName = trim($currentUser['full_name'] ?? '') !== '' ? trim($currentUser['full_name']) : $workID;
$initials = '';
foreach (array_slice(preg_split('/\s+/', $profileName), 0, 2) as $part) {
    $initials .= mb_strtoupper(mb_substr($part, 0, 1));
}

// ---- manager check: users.role = 'manager' (set by an admin, see the ALTER TABLE) ----
$isManager = ($currentUser['role'] ?? '') === 'manager';

// ---- access-request review (managers only): approve / deny / revoke, then back to the Access Requests view ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['review_request'])) {
    if (!$isManager || $myDeptId <= 0) {
        http_response_code(403);
        die('Access denied: only a department manager can review access requests.');
    }

    $requestId = (int)($_POST['request_id'] ?? 0);
    $decision  = $_POST['decision'] ?? '';

    if (in_array($decision, ['approved', 'denied', 'revoked'], true) && $requestId > 0) {
        $requiredStatus = $decision === 'revoked' ? 'approved' : 'pending';

        // only requests for files that belong to MY department
        $stmt = $conn->prepare(
            "SELECT ar.id, ar.requested_by, f.original_name FROM access_requests ar
             JOIN files f ON f.id = ar.file_id
             WHERE ar.id = ? AND f.department_id = ? AND ar.status = ?"
        );
        $stmt->bind_param('iis', $requestId, $myDeptId, $requiredStatus);
        $stmt->execute();
        $valid = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        if ($valid) {
            $stmt = $conn->prepare("UPDATE access_requests SET status = ?, resolved_at = NOW(), resolved_by = ? WHERE id = ?");
            $stmt->bind_param('ssi', $decision, $workID, $requestId);
            $stmt->execute();
            $stmt->close();

            logAction(
                $workID,
                $valid['original_name'] . " (requested by " . $valid['requested_by'] . ")",
                strtoupper($decision) . '_ACCESS',
                'SUCCESS'
            );
        }
    }
    header("Location: homepage.php?mode=requests");
    exit();
}

// ---- filters ----
$search = isset($_GET['q']) ? trim($_GET['q']) : '';
$deptFilter = isset($_GET['dept']) ? (int)$_GET['dept'] : 0;
$sort = isset($_GET['sort']) && $_GET['sort'] === 'oldest' ? 'oldest' : 'newest';
$orderSql = $sort === 'oldest' ? 'ASC' : 'DESC';
$view = isset($_GET['view']) && $_GET['view'] === 'grid' ? 'grid' : 'list';
$mode = $_GET['mode'] ?? '';
if (!in_array($mode, ['bookmarks', 'history', 'archived', 'requests'], true)) $mode = '';
if ($mode === 'requests' && !$isManager) $mode = '';   // only managers have an Access Requests view

$browsingAll = $deptFilter === 0 && $search === '' && $mode === '';

// ---- departments for sidebar ----
// exclude the ADMIN department — it's not a file department, just admin's label
$deptResult = $conn->query("SELECT id, name FROM departments WHERE name != 'Administration' ORDER BY name ASC");
$departments = $deptResult ? $deptResult->fetch_all(MYSQLI_ASSOC) : [];

$myRequests = [];

// ---- build file query ----
$params = [];
$types = '';
$joinSql = '';

if ($mode === 'bookmarks') {
    $joinSql = " JOIN bookmarks bm ON bm.file_id = f.id AND bm.work_id = ?";
    $params[] = $workID; $types .= 's';
} elseif ($mode === 'history') {
    $joinSql = " JOIN (SELECT file_id, MAX(viewed_at) AS last_viewed
                       FROM file_views WHERE work_id = ? GROUP BY file_id) v ON v.file_id = f.id";
    $params[] = $workID; $types .= 's';
}

// shared_names = the departments a 'selected' file was shared with (shown in the lock tooltip)
$sql = "SELECT f.id, f.original_name, f.stored_name, f.uploaded_by, f.uploaded_at, f.visibility, f.archived_at, f.archived_by,
               d.name AS department_name, d.id AS department_id,
               u.full_name AS uploaded_by_name,
               TIMESTAMPDIFF(SECOND, f.uploaded_at, NOW()) AS age_sec,
               (SELECT GROUP_CONCAT(dd.name ORDER BY dd.name SEPARATOR ', ')
                  FROM file_departments fd JOIN departments dd ON dd.id = fd.department_id
                 WHERE fd.file_id = f.id) AS shared_names
        FROM files f
        JOIN departments d ON d.id = f.department_id
        LEFT JOIN users u ON u.work_id = f.uploaded_by
        $joinSql
        WHERE f.deleted_at IS NULL" . ($mode === 'archived' ? " AND f.archived_at IS NOT NULL" : " AND f.archived_at IS NULL");

if ($search !== '') {
    $sql .= " AND f.original_name LIKE ?";
    $params[] = '%' . $search . '%'; $types .= 's';
}
if ($deptFilter > 0) {
    $sql .= " AND d.id = ?";
    $params[] = $deptFilter; $types .= 'i';
}
$sql .= $mode === 'history' ? " ORDER BY v.last_viewed DESC" : " ORDER BY f.uploaded_at $orderSql";

$stmt = $conn->prepare($sql);
if ($params) $stmt->bind_param($types, ...$params);
$stmt->execute();
$files = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
$stmt->close();

// ---- files shared with MY department (visibility = 'selected') ----
$sharedWithMe = [];
if ($myDeptId > 0) {
    $stmt = $conn->prepare("SELECT file_id FROM file_departments WHERE department_id = ?");
    $stmt->bind_param('i', $myDeptId);
    $stmt->execute();
    foreach ($stmt->get_result()->fetch_all(MYSQLI_ASSOC) as $r) {
        $sharedWithMe[(int)$r['file_id']] = true;
    }
    $stmt->close();
}

// ---- my access requests ----
$stmt = $conn->prepare("SELECT file_id, status FROM access_requests WHERE requested_by = ? ORDER BY requested_at ASC");
$stmt->bind_param('s', $workID);
$stmt->execute();
foreach ($stmt->get_result()->fetch_all(MYSQLI_ASSOC) as $r) {
    $myRequests[$r['file_id']] = $r['status'];
}
$stmt->close();

// ---- my bookmarks (for star state) ----
$bookmarked = [];
$stmt = $conn->prepare("SELECT file_id FROM bookmarks WHERE work_id = ?");
$stmt->bind_param('s', $workID);
$stmt->execute();
foreach ($stmt->get_result()->fetch_all(MYSQLI_ASSOC) as $r) {
    $bookmarked[(int)$r['file_id']] = true;
}
$stmt->close();

// ---- is this file locked for me (department rules)? ----
$isLocked = function ($f) use ($myDeptId, $sharedWithMe) {
    if ($f['visibility'] === 'all') return false;
    $own = (int)$f['department_id'] === $myDeptId;
    if ($f['visibility'] === 'selected') return !$own && !isset($sharedWithMe[(int)$f['id']]);
    return !$own;   // 'department'
};

// ---- my own revive requests (latest status per file) ----
$myReviveRequests = [];
$stmt = $conn->prepare("SELECT file_id, status FROM revive_requests WHERE requested_by = ? ORDER BY requested_at ASC");
$stmt->bind_param('s', $workID);
$stmt->execute();
foreach ($stmt->get_result()->fetch_all(MYSQLI_ASSOC) as $r) {
    $myReviveRequests[(int)$r['file_id']] = $r['status'];
}
$stmt->close();

// ---- notification badges (red numbers in the sidebar) ----
// A number = requests that arrived since you last opened that view. Opening the view marks it as seen, so the number goes away.
// The "seen" marker table is created automatically the first time.
$notifRequests = 0;   // Access Requests: new pending requests for my department (managers)
$notifArchive  = 0;   // Archive: new revive requests waiting for me
try {
    $conn->query("CREATE TABLE IF NOT EXISTS user_seen (
                      work_id VARCHAR(100) NOT NULL,
                      section VARCHAR(30)  NOT NULL,
                      seen_at DATETIME     NOT NULL,
                      PRIMARY KEY (work_id, section)
                  )");

    if ($isManager && $myDeptId > 0) {
        $stmt = $conn->prepare(
            "SELECT COUNT(*) AS c
             FROM access_requests ar JOIN files f ON f.id = ar.file_id
             WHERE f.department_id = ? AND f.deleted_at IS NULL AND ar.status = 'pending'
               AND ar.requested_at > COALESCE((SELECT seen_at FROM user_seen WHERE work_id = ? AND section = 'requests'), '1970-01-01 00:00:00')"
        );
        $stmt->bind_param('is', $myDeptId, $workID);
        $stmt->execute();
        $notifRequests = (int)($stmt->get_result()->fetch_assoc()['c'] ?? 0);
        $stmt->close();
    }

    // revive requests I can answer: my own files, or my department's files if I am a manager
    $sqlN = "SELECT COUNT(*) AS c
             FROM revive_requests rr JOIN files f ON f.id = rr.file_id
             WHERE rr.status = 'pending' AND f.deleted_at IS NULL AND f.archived_at IS NOT NULL
               AND (f.uploaded_by = ?" . ($isManager ? " OR f.department_id = ?" : "") . ")
               AND rr.requested_at > COALESCE((SELECT seen_at FROM user_seen WHERE work_id = ? AND section = 'archive'), '1970-01-01 00:00:00')";
    $stmt = $conn->prepare($sqlN);
    if ($isManager) { $stmt->bind_param('sis', $workID, $myDeptId, $workID); }
    else            { $stmt->bind_param('ss', $workID, $workID); }
    $stmt->execute();
    $notifArchive = (int)($stmt->get_result()->fetch_assoc()['c'] ?? 0);
    $stmt->close();

    // opening a view = "checked": remember the time and clear that badge
    if ($mode === 'requests' || $mode === 'archived') {
        $section = $mode === 'requests' ? 'requests' : 'archive';
        $stmt = $conn->prepare("INSERT INTO user_seen (work_id, section, seen_at) VALUES (?, ?, NOW()) ON DUPLICATE KEY UPDATE seen_at = NOW()");
        $stmt->bind_param('ss', $workID, $section);
        $stmt->execute();
        $stmt->close();
        if ($mode === 'requests') { $notifRequests = 0; } else { $notifArchive = 0; }
    }
} catch (Throwable $e) {
    error_log('notification badges failed: ' . $e->getMessage());   // badges are optional: never break the page
}

// ---- Access Requests view: pending list + who currently has approved access (managers only) ----
$pendingReqs = [];
$approvedReqs = [];
if ($mode === 'requests') {
    $stmt = $conn->prepare(
        "SELECT ar.id, ar.requested_by, ar.requested_at, f.original_name, u.full_name AS requester_name
         FROM access_requests ar
         JOIN files f ON f.id = ar.file_id
         LEFT JOIN users u ON u.work_id = ar.requested_by
         WHERE f.department_id = ? AND f.deleted_at IS NULL AND ar.status = 'pending'
         ORDER BY ar.requested_at ASC"
    );
    $stmt->bind_param('i', $myDeptId);
    $stmt->execute();
    $pendingReqs = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();

    $stmt = $conn->prepare(
        "SELECT ar.id, ar.requested_by, ar.resolved_at, f.original_name, u.full_name AS requester_name
         FROM access_requests ar
         JOIN files f ON f.id = ar.file_id
         LEFT JOIN users u ON u.work_id = ar.requested_by
         WHERE f.department_id = ? AND f.deleted_at IS NULL AND ar.status = 'approved'
         ORDER BY ar.resolved_at DESC"
    );
    $stmt->bind_param('i', $myDeptId);
    $stmt->execute();
    $approvedReqs = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();
}

// ---- pending revive requests I can answer (my own files, or my department if I am its manager) ----
$reviveRequests = [];
if ($mode === 'archived') {
    $sqlRR = "SELECT rr.id, rr.requested_by, rr.requested_at, f.original_name, u.full_name AS requester_name
              FROM revive_requests rr
              JOIN files f ON f.id = rr.file_id
              LEFT JOIN users u ON u.work_id = rr.requested_by
              WHERE rr.status = 'pending' AND f.deleted_at IS NULL AND f.archived_at IS NOT NULL
                AND (f.uploaded_by = ?" . ($isManager ? " OR f.department_id = ?" : "") . ")
              ORDER BY rr.requested_at ASC";
    $stmt = $conn->prepare($sqlRR);
    if ($isManager) { $stmt->bind_param('si', $workID, $myDeptId); }
    else            { $stmt->bind_param('s', $workID); }
    $stmt->execute();
    $reviveRequests = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();
}

// ---- my activity feed (uploads + my requests + requests I resolved as manager) ----
$sqlAct = "(SELECT 'UPLOAD' AS action, original_name AS detail, uploaded_at AS event_time, NULL AS status, NULL AS actor
            FROM files WHERE uploaded_by = ? AND deleted_at IS NULL)
           UNION ALL
           (SELECT 'REQUEST', f.original_name, r.requested_at, r.status, NULL
            FROM access_requests r JOIN files f ON f.id = r.file_id
            WHERE r.requested_by = ?)
           UNION ALL
           (SELECT 'RESOLVED', f.original_name, r.resolved_at, r.status, r.requested_by
            FROM access_requests r JOIN files f ON f.id = r.file_id
            WHERE r.resolved_by = ? AND r.status IN ('approved','denied','revoked'))
           ORDER BY event_time DESC LIMIT 8";
$stmt = $conn->prepare($sqlAct);
$stmt->bind_param('sss', $workID, $workID, $workID);
$stmt->execute();
$activities = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
$stmt->close();

// ---- my todos ----
$stmt = $conn->prepare("SELECT id, task, done FROM todos WHERE work_id = ? ORDER BY done ASC, id DESC");
$stmt->bind_param('s', $workID);
$stmt->execute();
$todos = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
$stmt->close();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title></title>
    <style>
        /* ---------- dark teal glass theme ---------- */
        :root {
            --bg-1: #04090a; --bg-2: #0a1a1c;
            --glass: rgba(20, 54, 56, 0.42);
            --glass-strong: rgba(12, 36, 38, 0.72);
            --line: rgba(148, 226, 213, 0.14);
            --line-strong: rgba(148, 226, 213, 0.30);
            --text: #e4eeed; --muted: #8fa7a6;
            --accent: #5eead4; --accent-dk: #14b8a6;
            --gold: #e8c27a; --gold-soft: rgba(232, 194, 122, 0.10);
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
        .topbar { height: 72px; flex-shrink: 0; display: flex; align-items: center; padding: 0 20px 0 0; gap: 16px;
                  background: var(--glass-strong); border-bottom: 1px solid var(--line);
                  backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); position: relative; z-index: 20; }
        .topbar-left { width: 220px; flex-shrink: 0; display: flex; align-items: center; justify-content: center; height: 100%; padding-left: 0; }   /* no divider, so the logo blends into the top bar */
        .logo-link { display: flex; align-items: center; justify-content: center; height: 100%; }
        /* foil-stamp look: the logo is used as a mask over a metallic gradient, with a pressed-in (debossed) edge */
        .logo-stamp {
            display: block; height: 60px; aspect-ratio: 163 / 240;
            background: linear-gradient(135deg, #f6e2b0 0%, #d9ae62 38%, #b8893f 60%, #efd08e 100%);
            -webkit-mask: url('logo.png') center / contain no-repeat;
                    mask: url('logo.png') center / contain no-repeat;
            filter: drop-shadow(0 -1px 0 rgba(0, 0, 0, 0.65)) drop-shadow(0 1px 0 rgba(255, 255, 255, 0.12));
            opacity: 0.92;
        }
        .topbar h1 { font-size: 18px; margin: 0; color: var(--accent); white-space: nowrap; letter-spacing: .3px; }
        .topbar-search { flex: 1; display: flex; align-items: center; max-width: 600px; padding-left: 20px; }
        #searchForm { display: flex; align-items: center; background: rgba(255, 255, 255, 0.05); border: 1px solid var(--line); border-radius: 24px; padding: 10px 16px; gap: 10px; width: 100%; }
        #searchForm:focus-within { background: rgba(255, 255, 255, 0.08); border-color: var(--accent); box-shadow: 0 0 0 3px rgba(94, 234, 212, 0.12); }
        #searchForm .search-icon { font-size: 16px; color: var(--muted); }
        #searchForm input[type="text"] { border: none; background: transparent; outline: none; flex: 1; font-size: 14px; color: var(--text); }
        #searchForm input[type="text"]::placeholder { color: var(--muted); }
        #searchForm button { border: none; background: none; cursor: pointer; font-size: 13px; color: var(--accent); font-weight: bold; }
        .topbar-right { display: flex; gap: 10px; margin-left: auto; }
        .nav-link { background: rgba(255, 255, 255, 0.05); color: var(--text); border: 1px solid var(--line); padding: 8px 16px; border-radius: 20px; cursor: pointer; text-decoration: none; font-size: 13px; white-space: nowrap; transition: .15s; }
        .nav-link:hover { background: rgba(94, 234, 212, 0.12); border-color: var(--accent); color: var(--accent); }
        .logout-link:hover { background: rgba(248, 113, 113, 0.14); border-color: #f87171; color: #fca5a5; }

        /* ---- profile chip ---- */
        .profile { display: flex; align-items: center; gap: 12px; padding: 6px 14px 6px 8px; margin-left: 6px; background: rgba(255, 255, 255, 0.05); border: 1px solid var(--line); border-radius: 30px; max-width: 280px; }
        .profile-avatar { width: 38px; height: 38px; flex-shrink: 0; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 14px; font-weight: bold; color: #04201d; background: linear-gradient(135deg, var(--accent), var(--gold)); box-shadow: 0 0 0 2px rgba(94, 234, 212, 0.25); }
        .profile-text { display: flex; flex-direction: column; line-height: 1.25; min-width: 0; }
        .profile-name { font-size: 13px; font-weight: 600; color: #f2f7f6; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .profile-id { font-size: 11px; color: var(--muted); letter-spacing: .4px; }
        .profile-wrap { position: relative; margin-left: 6px; }
        .profile-wrap .profile { margin-left: 0; }
        button.profile { font-family: inherit; color: inherit; cursor: pointer; text-align: left; transition: .15s; }
        button.profile:hover, button.profile[aria-expanded="true"] { border-color: var(--accent); background: rgba(94, 234, 212, 0.10); }
        .profile-caret { color: var(--muted); font-size: 12px; margin-left: 2px; transition: transform .15s; }
        button.profile[aria-expanded="true"] .profile-caret { transform: rotate(180deg); }
        .profile-menu { display: none; position: absolute; right: 0; top: calc(100% + 8px); min-width: 210px; padding: 6px; background: rgba(10, 30, 32, 0.96); border: 1px solid var(--line-strong); border-radius: 14px; box-shadow: 0 12px 32px rgba(0, 0, 0, 0.5); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); }
        .profile-menu.open { display: block; }
        .profile-menu a { display: block; padding: 10px 14px; border-radius: 10px; color: var(--text); text-decoration: none; font-size: 14px; }
        .profile-menu a:hover { background: rgba(94, 234, 212, 0.12); color: var(--accent); }
        .profile-menu a + a { margin-top: 4px; border-top: 1px solid var(--line); border-radius: 0 0 10px 10px; }
        .profile-menu a.menu-logout:hover { background: rgba(248, 113, 113, 0.14); color: #fca5a5; }

        /* ---- layout ---- */
        .layout { display: flex; height: calc(100vh - 72px); }
        .sidebar, .content, .rightbar { min-height: 0; }

        /* ---- left sidebar ---- */
        .sidebar { width: 220px; background: var(--glass-strong); border-right: 1px solid var(--line); padding: 16px 12px; flex-shrink: 0; display: flex; flex-direction: column; height: 100%; overflow: hidden; backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); }
        .upload-btn { display: flex; align-items: center; justify-content: center; gap: 10px; background: linear-gradient(135deg, var(--btn), var(--btn-hover)); color: var(--text); text-decoration: none; padding: 14px 22px; border-radius: 22px; font-size: 15px; font-weight: 500; border: 1px solid var(--line-strong); box-shadow: 0 4px 18px rgba(20, 184, 166, 0.18); margin-bottom: 20px; transition: .15s; }
        .upload-btn:hover { box-shadow: 0 4px 18px rgba(20, 184, 166, 0.18); border-color: var(--line-strong); }   /* same as normal: no shine on hover */
        .upload-btn .plus-icon { font-size: 22px; color: var(--accent); line-height: 1; }
        .dept-nav { display: flex; flex-direction: column; gap: 3px; flex: 1; min-height: 0; overflow-y: auto; }
        .dept-link { display: block; padding: 10px 14px; border-radius: 12px; border: 1px solid transparent; color: var(--muted); text-decoration: none; font-size: 14px; transition: .15s; }
        .dept-link:hover { background: rgba(255, 255, 255, 0.05); color: var(--text); }
        .dept-link.active { background: var(--gold-soft); border-color: rgba(232, 194, 122, 0.55); color: #f3dca6; font-weight: bold; box-shadow: 0 0 16px rgba(232, 194, 122, 0.10); }
        .nav-sep { border-top: 1px solid var(--line); margin: 10px 0; }

        /* ---- center content ---- */
        .content { flex: 1; padding: 24px 30px; min-width: 0; height: 100%; overflow-y: auto; }   /* the only part that scrolls */
        h2 { margin: 0 0 20px; font-size: 22px; font-weight: 600; color: var(--text); }
        .toolbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
        .toolbar select { padding: 7px 10px; border-radius: 10px; border: 1px solid var(--line-strong); background: rgba(255, 255, 255, 0.05); color: var(--text); outline: none; }
        .toolbar select option { background: #0c2224; color: var(--text); }
        .view-toggle { display: flex; gap: 6px; }
        .view-toggle a { padding: 6px 14px; border-radius: 20px; border: 1px solid var(--line); text-decoration: none; color: var(--muted); font-size: 13px; transition: .15s; }
        .view-toggle a:hover { color: var(--text); border-color: var(--line-strong); }
        .view-toggle a.active { background: var(--gold-soft); color: #f3dca6; border-color: rgba(232, 194, 122, 0.55); }

        .file-card { display: flex; justify-content: space-between; align-items: center; width: 100%; padding: 14px 18px; margin-bottom: 10px; background: var(--glass); border: 1px solid var(--line); border-radius: 14px; backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px); transition: .15s; }
        .file-card:hover { border-color: var(--line-strong); box-shadow: 0 6px 24px rgba(0, 0, 0, 0.35); }
        .file-info { display: flex; flex-direction: column; }
        .file-name { font-weight: 600; color: #f2f7f6; }
        .file-meta { font-size: 12px; color: var(--muted); margin-top: 3px; }
        .file-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
        .file-btn { background: linear-gradient(135deg, var(--btn), var(--btn-hover)); color: #eafffb; text-decoration: none; padding: 8px 16px; border-radius: 10px; font-size: 14px; border: 1px solid var(--line-strong); transition: .15s; }
        .file-btn:hover { border-color: var(--accent); box-shadow: 0 0 14px rgba(94, 234, 212, 0.25); }
        .bm-btn { background: none; border: none; font-size: 20px; cursor: pointer; color: var(--gold); padding: 0 4px; }
        .undo-btn { background: rgba(251, 146, 60, 0.12); color: #fdba74; border: 1px solid rgba(251, 146, 60, 0.45); border-radius: 10px; padding: 7px 12px; font-size: 13px; cursor: pointer; }
        .undo-btn:hover { background: rgba(251, 146, 60, 0.22); }

        .file-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(190px, 1fr)); gap: 14px; }
        .file-grid .file-card { flex-direction: column; align-items: flex-start; gap: 10px; margin-bottom: 0; }
        .file-grid .file-icon { font-size: 34px; }
        .file-grid .file-actions { width: 100%; }
        .file-grid .file-btn { flex: 1; text-align: center; }

        .empty { text-align: center; color: var(--muted); margin-top: 80px; font-size: 15px; }

        /* ---- right sidebar ---- */
        .rightbar { width: 300px; background: var(--glass-strong); border-left: 1px solid var(--line); padding: 16px; flex-shrink: 0; height: 100%; overflow-y: auto; backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); }
        .widget { margin-bottom: 24px; padding: 14px; background: var(--glass); border: 1px solid var(--line); border-radius: 14px; }
        .widget h3 { margin: 0 0 10px; font-size: 14px; color: var(--accent); font-weight: 600; }

        .cal-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
        .cal-head button { border: 1px solid var(--line); background: rgba(255, 255, 255, 0.05); color: var(--text); border-radius: 8px; cursor: pointer; padding: 4px 10px; }
        .cal-head button:hover { border-color: var(--accent); color: var(--accent); }
        #calTitle { font-size: 13px; font-weight: bold; }
        #calGrid { display: grid; grid-template-columns: repeat(7, 1fr); gap: 2px; text-align: center; font-size: 12px; }
        .cal-h { color: var(--muted); font-weight: bold; padding: 4px 0; }
        .cal-d { padding: 6px 0; border-radius: 50%; }
        .cal-d.today { background: var(--accent); color: #04201d; font-weight: bold; box-shadow: 0 0 12px rgba(94, 234, 212, 0.45); }

        #todoForm { display: flex; gap: 6px; margin-bottom: 8px; }
        #todoForm input { flex: 1; padding: 7px 10px; border: 1px solid var(--line-strong); background: rgba(255, 255, 255, 0.05); color: var(--text); border-radius: 8px; font-size: 13px; outline: none; }
        #todoForm input:focus { border-color: var(--accent); }
        #todoForm input::placeholder { color: var(--muted); }
        #todoForm button { border: 1px solid var(--line-strong); background: linear-gradient(135deg, var(--btn), var(--btn-hover)); color: #eafffb; border-radius: 8px; padding: 6px 12px; cursor: pointer; }
        #todoForm button:hover { background: linear-gradient(135deg, var(--btn), var(--btn-hover)); border-color: var(--line-strong); box-shadow: none; }   /* no shine on hover */
        #todoList { list-style: none; padding: 0; margin: 0; max-height: 200px; overflow-y: auto; }
        #todoList li { display: flex; align-items: center; gap: 8px; padding: 6px 0; font-size: 13px; border-bottom: 1px solid var(--line); }
        #todoList li span { flex: 1; word-break: break-word; }
        #todoList li span.done { text-decoration: line-through; color: var(--muted); }
        #todoList li button { border: none; background: none; color: #f87171; cursor: pointer; }
        #todoList li input[type="checkbox"] { accent-color: var(--accent); }

        .act-item { font-size: 12px; padding: 7px 0; border-bottom: 1px solid var(--line); color: var(--text); }
        .act-item small { display: block; color: var(--muted); }
        .badge { font-size: 11px; padding: 1px 8px; border-radius: 10px; background: rgba(255, 255, 255, 0.10); color: var(--text); }
        .badge.approved { background: rgba(74, 222, 128, 0.18); color: #86efac; }
        .badge.pending { background: rgba(250, 204, 21, 0.16); color: #fde047; }
        .badge.denied, .badge.revoked { background: rgba(248, 113, 113, 0.18); color: #fca5a5; }

        .arch-btn { background: rgba(255, 255, 255, 0.05); color: var(--text); border: 1px solid var(--line-strong); border-radius: 10px; padding: 7px 12px; font-size: 13px; cursor: pointer; transition: .15s; }
        .arch-btn:hover { border-color: var(--gold); color: #f3dca6; }
        .rr-panel { background: var(--gold-soft); border: 1px solid rgba(232, 194, 122, 0.40); border-radius: 14px; padding: 12px 16px; margin-bottom: 16px; }
        .rr-panel h3 { margin: 0 0 8px; font-size: 14px; color: #f3dca6; }
        .rr-item { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 8px 0; font-size: 13px; border-top: 1px solid rgba(232, 194, 122, 0.25); }
        .rr-item small { color: var(--muted); margin-left: 6px; }
        .rr-ok, .rr-no { border: none; border-radius: 8px; padding: 6px 12px; color: white; cursor: pointer; font-size: 13px; }
        .rr-ok { background: #1f7a4d; } .rr-no { background: #a32626; }
        .dept-link .count { float: right; background: rgba(255, 255, 255, 0.10); color: var(--text); font-size: 11px; font-weight: bold; padding: 1px 8px; border-radius: 10px; }
        .dept-link .notif { float: right; background: #ef4444; color: #fff; font-size: 11px; font-weight: bold; padding: 1px 8px; border-radius: 10px; }

        /* ---- Access Requests view ---- */
        .sec-title { margin: 22px 0 12px; font-size: 15px; font-weight: 600; color: var(--accent); }
        .sec-title:first-of-type { margin-top: 0; }
        .req-card { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 14px 18px; margin-bottom: 10px; background: var(--glass); border: 1px solid var(--line); border-radius: 14px; backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px); }
        .req-name { display: block; font-weight: 600; color: #f2f7f6; }
        .req-meta { display: block; font-size: 12px; color: var(--muted); margin-top: 3px; }
        .req-actions { display: flex; gap: 8px; flex-shrink: 0; }
        .req-actions form { margin: 0; }
        .approve-btn, .deny-btn, .revoke-btn { border: none; border-radius: 10px; padding: 8px 14px; color: #fff; cursor: pointer; font-size: 14px; }
        .approve-btn { background: #1f7a4d; } .deny-btn { background: #a32626; } .revoke-btn { background: #4b5b5c; }
        .req-empty { color: var(--muted); font-size: 14px; text-align: center; margin: 4px 0 0; padding: 18px 0; }
        .arch-tag { font-size: 10px; font-weight: bold; color: var(--muted); background: rgba(255, 255, 255, 0.06); border: 1px solid var(--line-strong); border-radius: 6px; padding: 1px 6px; margin-left: 6px; vertical-align: middle; }
    </style>
</head>
<body>

    <div class="topbar">
        <div class="topbar-left">
            <a href="homepage.php" class="logo-link" title="Home"><span class="logo-stamp" role="img" aria-label="Logo"></span></a>
        </div>

        <div class="topbar-search">
            <form id="searchForm" method="get" action="homepage.php">
                <span class="search-icon">🔍</span>
                <?php if ($deptFilter): ?><input type="hidden" name="dept" value="<?= $deptFilter ?>"><?php endif; ?>
                <?php if ($mode && $mode !== 'requests'): ?><input type="hidden" name="mode" value="<?= $mode ?>"><?php endif; ?>
                <?php if ($sort === 'oldest'): ?><input type="hidden" name="sort" value="oldest"><?php endif; ?>
                <input type="text" name="q" placeholder="Search files" value="<?= htmlspecialchars($search) ?>">
                <button type="submit">Search</button>
            </form>
        </div>

        <div class="topbar-right">
            <?php
            $profileInner = '<div class="profile-avatar">' . htmlspecialchars($initials) . '</div>'
                          . '<div class="profile-text"><span class="profile-name">' . htmlspecialchars($profileName) . '</span>'
                          . '<span class="profile-id">' . htmlspecialchars($workID) . '</span></div>';
            $profileTitle = htmlspecialchars($profileName . ' (' . $workID . ')');
            ?>
            <div class="profile-wrap">
                <button type="button" class="profile" id="profileBtn" aria-haspopup="true" aria-expanded="false" title="<?= $profileTitle ?>">
                    <?= $profileInner ?><span class="profile-caret">▾</span>
                </button>
                <div class="profile-menu" id="profileMenu">
                    <a class="menu-logout" href="logout.php" onclick="return confirm('Log out?');">⏻ Log Out</a>
                </div>
            </div>
        </div>
    </div>

    <div class="layout">
        <aside class="sidebar">
            <a class="upload-btn" href="upload.php"><span class="plus-icon">+</span> Upload</a>

            <nav class="dept-nav">
                <a class="dept-link <?= $browsingAll ? 'active' : '' ?>" href="homepage.php">All Files</a>
                <a class="dept-link <?= $mode === 'bookmarks' ? 'active' : '' ?>" href="homepage.php?mode=bookmarks">★ Bookmarks</a>
                <a class="dept-link <?= $mode === 'history' ? 'active' : '' ?>" href="homepage.php?mode=history">🕘 History</a>
                <?php if ($isManager): ?>
                    <a class="dept-link <?= $mode === 'requests' ? 'active' : '' ?>" href="homepage.php?mode=requests">🔒 Access Requests<?php if ($notifRequests > 0): ?><span class="notif"><?= $notifRequests ?></span><?php endif; ?></a>
                <?php endif; ?>
                <a class="dept-link <?= $mode === 'archived' ? 'active' : '' ?>" href="homepage.php?mode=archived">📦 Archive<?php if ($notifArchive > 0): ?><span class="notif"><?= $notifArchive ?></span><?php endif; ?></a>
                <div class="nav-sep"></div>
                <?php foreach ($departments as $d): ?>
                    <a class="dept-link <?= $deptFilter == $d['id'] ? 'active' : '' ?>"
                       href="homepage.php?dept=<?= $d['id'] ?><?= $search !== '' ? '&q=' . urlencode($search) : '' ?>">
                        <?= htmlspecialchars($d['name']) ?>
                    </a>
                <?php endforeach; ?>
            </nav>
        </aside>

        <div class="content">
            <h2>
                <?php if ($mode === 'bookmarks'): ?>
                    Bookmarked Files
                <?php elseif ($mode === 'history'): ?>
                    Recently Viewed
                <?php elseif ($mode === 'archived'): ?>
                    Archive
                <?php elseif ($mode === 'requests'): ?>
                    Access Requests
                <?php elseif ($browsingAll): ?>
                    All Files
                <?php elseif ($deptFilter > 0): ?>
                    <?php
                    $activeDeptName = '';
                    foreach ($departments as $d) {
                        if ($d['id'] == $deptFilter) { $activeDeptName = $d['name']; break; }
                    }
                    ?>
                    <?= htmlspecialchars($activeDeptName) ?> Files
                <?php else: ?>
                    Search Results
                <?php endif; ?>
            </h2>

            <?php if ($mode === 'archived' && !empty($reviveRequests)): ?>
                <div class="rr-panel">
                    <h3>Revive requests waiting for you</h3>
                    <?php foreach ($reviveRequests as $rr): ?>
                        <div class="rr-item">
                            <span>
                                <b><?= htmlspecialchars($rr['requester_name'] ?: $rr['requested_by']) ?></b>
                                asked to revive <b><?= htmlspecialchars($rr['original_name']) ?></b>
                                <small><?= date('d M Y, H:i', strtotime($rr['requested_at'])) ?></small>
                            </span>
                            <span>
                                <button type="button" class="rr-ok" onclick="resolveRevive(<?= (int)$rr['id'] ?>, 'approve')">Approve</button>
                                <button type="button" class="rr-no" onclick="resolveRevive(<?= (int)$rr['id'] ?>, 'deny')">Deny</button>
                            </span>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>

            <?php if ($mode === 'requests'): ?>
                <h3 class="sec-title">Pending requests</h3>
                <?php if (empty($pendingReqs)): ?>
                    <p class="req-empty">No pending requests.</p>
                <?php else: ?>
                    <?php foreach ($pendingReqs as $r): ?>
                        <div class="req-card">
                            <div>
                                <span class="req-name"><?= htmlspecialchars($r['original_name']) ?></span>
                                <span class="req-meta">
                                    Requested by <?= htmlspecialchars($r['requester_name'] ?: $r['requested_by']) ?>
                                    (<?= htmlspecialchars($r['requested_by']) ?>) ·
                                    <?= date('d M Y, H:i', strtotime($r['requested_at'])) ?>
                                </span>
                            </div>
                            <div class="req-actions">
                                <form method="post" action="homepage.php?mode=requests">
                                    <input type="hidden" name="review_request" value="1">
                                    <input type="hidden" name="request_id" value="<?= (int)$r['id'] ?>">
                                    <input type="hidden" name="decision" value="approved">
                                    <button type="submit" class="approve-btn">Approve</button>
                                </form>
                                <form method="post" action="homepage.php?mode=requests">
                                    <input type="hidden" name="review_request" value="1">
                                    <input type="hidden" name="request_id" value="<?= (int)$r['id'] ?>">
                                    <input type="hidden" name="decision" value="denied">
                                    <button type="submit" class="deny-btn">Deny</button>
                                </form>
                            </div>
                        </div>
                    <?php endforeach; ?>
                <?php endif; ?>

                <h3 class="sec-title">Approved access</h3>
                <?php if (empty($approvedReqs)): ?>
                    <p class="req-empty">No one currently has approved access to a restricted file.</p>
                <?php else: ?>
                    <?php foreach ($approvedReqs as $r): ?>
                        <div class="req-card">
                            <div>
                                <span class="req-name"><?= htmlspecialchars($r['original_name']) ?></span>
                                <span class="req-meta">
                                    Granted to <?= htmlspecialchars($r['requester_name'] ?: $r['requested_by']) ?>
                                    (<?= htmlspecialchars($r['requested_by']) ?>)
                                    <?php if ($r['resolved_at']): ?>· since <?= date('d M Y, H:i', strtotime($r['resolved_at'])) ?><?php endif; ?>
                                </span>
                            </div>
                            <div class="req-actions">
                                <form method="post" action="homepage.php?mode=requests">
                                    <input type="hidden" name="review_request" value="1">
                                    <input type="hidden" name="request_id" value="<?= (int)$r['id'] ?>">
                                    <input type="hidden" name="decision" value="revoked">
                                    <button type="submit" class="revoke-btn" onclick="return confirm('Revoke access for <?= htmlspecialchars($r['requested_by'], ENT_QUOTES) ?>?');">Revoke</button>
                                </form>
                            </div>
                        </div>
                    <?php endforeach; ?>
                <?php endif; ?>
            <?php else: ?>

            <?php if (!empty($files)): ?>
                <?php
                $qs = [];
                if ($search !== '') $qs['q'] = $search;
                if ($deptFilter) $qs['dept'] = $deptFilter;
                if ($mode) $qs['mode'] = $mode;
                $qsListUrl = '?' . http_build_query(array_merge($qs, ['view' => 'list']));
                $qsGridUrl = '?' . http_build_query(array_merge($qs, ['view' => 'grid']));
                ?>
                <div class="toolbar">
                    <div class="view-toggle">
                        <a href="homepage.php<?= $qsListUrl ?>" class="<?= $view === 'list' ? 'active' : '' ?>">☰ List</a>
                        <a href="homepage.php<?= $qsGridUrl ?>" class="<?= $view === 'grid' ? 'active' : '' ?>">▦ Grid</a>
                    </div>
                    <?php if ($mode !== 'history'): ?>
                    <form method="get" action="homepage.php">
                        <?php foreach ($qs as $k => $v): ?>
                            <input type="hidden" name="<?= $k ?>" value="<?= htmlspecialchars($v) ?>">
                        <?php endforeach; ?>
                        <input type="hidden" name="view" value="<?= $view ?>">
                        <select name="sort" onchange="this.form.submit()">
                            <option value="newest" <?= $sort === 'newest' ? 'selected' : '' ?>>Newest first</option>
                            <option value="oldest" <?= $sort === 'oldest' ? 'selected' : '' ?>>Oldest first</option>
                        </select>
                    </form>
                    <?php endif; ?>
                </div>
            <?php endif; ?>

            <?php if (empty($files)): ?>
                <p class="empty">
                    <?= $mode === 'bookmarks' ? 'No bookmarks yet.' : ($mode === 'history' ? 'No viewing history yet.' : ($mode === 'archived' ? 'No archived files.' : 'No files found.')) ?>
                </p>
            <?php else: ?>
                <div class="<?= $view === 'grid' ? 'file-grid' : '' ?>">
                    <?php foreach ($files as $f): ?>
                        <?php
                        // locked = department rules (own dept / shared dept / all); an approved request unlocks it below
                        $locked = $isLocked($f);
                        $canArchive = $f['uploaded_by'] === $workID;
                        $canRevive  = $f['uploaded_by'] === $workID
                                      || ($isManager && (int)$f['department_id'] === $myDeptId);
                        $canUndo = $f['uploaded_by'] === $workID && (int)$f['age_sec'] < 30;
                        ?>
                        <div class="file-card">
                            <div class="file-info">
                                <?php if ($view === 'grid'): ?><span class="file-icon">📄</span><?php endif; ?>
                                <span class="file-name">
                                    <?= htmlspecialchars($f['original_name']) ?>
                                    <?php if ($mode === 'archived'): ?><span class="arch-tag">ARCHIVED</span><?php endif; ?>
                                    <?php if ($f['visibility'] === 'department'): ?>
                                        <span title="Restricted to <?= htmlspecialchars($f['department_name']) ?>">🔒</span>
                                    <?php elseif ($f['visibility'] === 'selected'): ?>
                                        <span title="Shared with: <?= htmlspecialchars($f['department_name'] . ($f['shared_names'] ? ', ' . $f['shared_names'] : '')) ?>">🔒</span>
                                    <?php endif; ?>
                                </span>
                                <span class="file-meta">
                                    <?= htmlspecialchars($f['department_name']) ?> ·
                                    <?= date('d M Y, H:i', strtotime($f['uploaded_at'])) ?> ·
                                    by <?= htmlspecialchars($f['uploaded_by_name'] ?: $f['uploaded_by']) ?>
                                    <?php if ($mode === 'archived' && !empty($f['archived_at'])): ?>
                                        · archived <?= date('d M Y, H:i', strtotime($f['archived_at'])) ?> by <?= htmlspecialchars($f['archived_by']) ?>
                                    <?php endif; ?>
                                </span>
                            </div>

                            <div class="file-actions">
                                <?php if ($canUndo): ?>
                                    <button type="button" class="undo-btn"
                                            data-id="<?= $f['id'] ?>"
                                            data-left="<?= max(1, 30 - (int)$f['age_sec']) ?>">↩ Undo</button>
                                <?php endif; ?>

                                <button type="button" class="bm-btn"
                                        title="Bookmark"
                                        onclick="toggleBookmark(<?= $f['id'] ?>, this)">
                                    <?= isset($bookmarked[(int)$f['id']]) ? '★' : '☆' ?>
                                </button>

                                <?php if ($canArchive && $mode !== 'archived'): ?>
                                    <button type="button" class="arch-btn" onclick="archiveFile(<?= $f['id'] ?>)">📦 Archive</button>
                                <?php endif; ?>

                                <?php if ($mode === 'archived'): ?>
                                    <?php $rv = $myReviveRequests[(int)$f['id']] ?? null; ?>
                                    <?php if ($canRevive): ?>
                                        <button type="button" class="file-btn" style="background:#2e7d32;border:none;cursor:pointer;" onclick="reviveFile(<?= $f['id'] ?>)">♻ Revive</button>
                                    <?php elseif ($rv === 'pending'): ?>
                                        <span class="file-btn" style="background:#f9a825;cursor:default;">⏳ Revive requested</span>
                                    <?php else: ?>
                                        <button type="button" class="file-btn" style="border:none;cursor:pointer;" onclick="requestRevive(<?= $f['id'] ?>)">
                                            <?= $rv === 'denied' ? 'Request Again' : 'Request Revive' ?>
                                        </button>
                                    <?php endif; ?>
                                <?php elseif ($locked): ?>
                                    <?php $reqStatus = $myRequests[$f['id']] ?? null; ?>
                                    <?php if ($reqStatus === 'approved'): ?>
                                        <a class="file-btn" href="viewfile.php?id=<?= $f['id'] ?>" target="_blank">Open</a>
                                    <?php elseif ($reqStatus === 'pending'): ?>
                                        <span class="file-btn" style="background: #f9a825; cursor: default;">⏳ Requested</span>
                                    <?php elseif ($reqStatus === 'revoked'): ?>
                                        <span style="display: flex; align-items: center; gap: 8px;">
                                            <span class="file-btn" style="background: #616161; cursor: default;" title="Your access was revoked">🔁 Access Revoked</span>
                                            <form method="post" action="request_access.php">
                                                <input type="hidden" name="file_id" value="<?= $f['id'] ?>">
                                                <button type="submit" class="file-btn" style="background: #757575; border: none; cursor: pointer;">Request Again</button>
                                            </form>
                                        </span>
                                    <?php elseif ($reqStatus === 'denied'): ?>
                                        <span style="display: flex; align-items: center; gap: 8px;">
                                            <span class="file-btn" style="background: #b71c1c; cursor: default;" title="Your access request was denied">🚫 Denied</span>
                                            <form method="post" action="request_access.php">
                                                <input type="hidden" name="file_id" value="<?= $f['id'] ?>">
                                                <button type="submit" class="file-btn" style="background: #757575; border: none; cursor: pointer;">Request Again</button>
                                            </form>
                                        </span>
                                    <?php else: ?>
                                        <form method="post" action="request_access.php">
                                            <input type="hidden" name="file_id" value="<?= $f['id'] ?>">
                                            <button type="submit" class="file-btn" style="border: none; cursor: pointer;">🔒 Request Access</button>
                                        </form>
                                    <?php endif; ?>
                                <?php else: ?>
                                    <a class="file-btn" href="viewfile.php?id=<?= $f['id'] ?>" target="_blank">Open</a>
                                <?php endif; ?>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
            <?php endif; /* end: requests view / files view */ ?>
        </div>

        <!-- ================= RIGHT SIDEBAR ================= -->
        <aside class="rightbar">
            <div class="widget">
                <h3>📅 Calendar</h3>
                <div class="cal-head">
                    <button type="button" onclick="changeMonth(-1)">‹</button>
                    <span id="calTitle"></span>
                    <button type="button" onclick="changeMonth(1)">›</button>
                </div>
                <div id="calGrid"></div>
            </div>

            <div class="widget">
                <h3>✅ To-do</h3>
                <form id="todoForm">
                    <input type="text" id="todoInput" maxlength="255" placeholder="Add a task" required>
                    <button type="submit">Add</button>
                </form>
                <ul id="todoList"></ul>
            </div>

            <div class="widget">
                <h3>🕒 My Activity</h3>
                <?php if (empty($activities)): ?>
                    <p style="font-size:12px;color:#888;">No activity yet.</p>
                <?php endif; ?>
                <?php foreach ($activities as $a): ?>
                    <div class="act-item">
                        <?php if ($a['action'] === 'UPLOAD'): ?>
                            ⬆ Uploaded <b><?= htmlspecialchars($a['detail']) ?></b>
                        <?php elseif ($a['action'] === 'REQUEST'): ?>
                            🔑 Requested <b><?= htmlspecialchars($a['detail']) ?></b>
                            <span class="badge <?= htmlspecialchars($a['status']) ?>"><?= htmlspecialchars($a['status']) ?></span>
                        <?php else: ?>
                            🛡
                            <?php if ($a['status'] === 'approved'): ?>
                                Approved
                            <?php elseif ($a['status'] === 'denied'): ?>
                                Denied
                            <?php else: ?>
                                Revoked
                            <?php endif; ?>
                            <b><?= htmlspecialchars($a['actor']) ?></b>'s request for
                            <b><?= htmlspecialchars($a['detail']) ?></b>
                        <?php endif; ?>
                        <small><?= date('d M Y, H:i', strtotime($a['event_time'])) ?></small>
                    </div>
                <?php endforeach; ?>
            </div>
        </aside>
    </div>

<script>
// ---------- Undo upload (30s) ----------
document.querySelectorAll('.undo-btn').forEach(btn => {
    let left = parseInt(btn.dataset.left, 10);
    const label = () => btn.textContent = '↩ Undo (' + left + 's)';
    label();
    const timer = setInterval(() => {
        left--;
        if (left <= 0) { clearInterval(timer); btn.remove(); return; }
        label();
    }, 1000);
    btn.addEventListener('click', () => {
        if (!confirm('Delete this upload?')) return;
        fetch('undo_upload.php', {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'file_id=' + btn.dataset.id
        }).then(r => r.json()).then(d => {
            if (d.success) { btn.closest('.file-card').remove(); }
            else { alert(d.message || 'Undo window has expired.'); btn.remove(); }
        });
    });
});

// ---------- Bookmark ----------
function toggleBookmark(id, btn) {
    fetch('toggle_bookmark.php', {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: 'file_id=' + id
    }).then(r => r.json()).then(d => {
        if (d.error) return;
        btn.textContent = d.bookmarked ? '★' : '☆';
    });
}

// ---------- Archive / Revive ----------
function postAction(url, data, confirmMsg) {
    if (confirmMsg && !confirm(confirmMsg)) return;
    fetch(url, {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: new URLSearchParams(data)
    })
    .then(r => r.json())
    .then(d => { if (d.success) location.reload(); else alert(d.message || 'Action failed.'); })
    .catch(() => alert('Action failed.'));
}
function archiveFile(id)  { postAction('archive_file.php',  {file_id: id}, 'Archive this file? It will be hidden until the uploader or manager revives it.'); }
function reviveFile(id)   { postAction('revive_file.php',   {file_id: id}, 'Revive this file?'); }
function requestRevive(id){ postAction('request_revive.php',{file_id: id}, 'Ask the uploader or manager to revive this file?'); }
function resolveRevive(id, decision) { postAction('resolve_revive.php', {request_id: id, decision: decision}); }

// ---------- Calendar ----------
let calDate = new Date();
function changeMonth(step) { calDate.setMonth(calDate.getMonth() + step); renderCal(); }
function renderCal() {
    const y = calDate.getFullYear(), m = calDate.getMonth();
    document.getElementById('calTitle').textContent =
        calDate.toLocaleString('en-GB', {month: 'long', year: 'numeric'});
    const firstDay = new Date(y, m, 1).getDay();
    const days = new Date(y, m + 1, 0).getDate();
    const now = new Date();
    let html = '';
    ['S','M','T','W','T','F','S'].forEach(d => html += '<div class="cal-h">' + d + '</div>');
    for (let i = 0; i < firstDay; i++) html += '<div></div>';
    for (let d = 1; d <= days; d++) {
        const isToday = d === now.getDate() && m === now.getMonth() && y === now.getFullYear();
        html += '<div class="cal-d' + (isToday ? ' today' : '') + '">' + d + '</div>';
    }
    document.getElementById('calGrid').innerHTML = html;
}
renderCal();

// ---------- To-do ----------
let todos = <?= json_encode($todos, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;

function renderTodos() {
    const ul = document.getElementById('todoList');
    ul.innerHTML = '';
    todos.forEach(t => {
        const li = document.createElement('li');
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.checked = t.done == 1;
        cb.onchange = () => todoAction('toggle', {id: t.id});
        const span = document.createElement('span');
        span.textContent = t.task;
        if (t.done == 1) span.className = 'done';
        const del = document.createElement('button');
        del.textContent = '✕';
        del.onclick = () => todoAction('delete', {id: t.id});
        li.append(cb, span, del);
        ul.append(li);
    });
}
function todoAction(action, data) {
    const body = new URLSearchParams(Object.assign({action: action}, data));
    fetch('todos.php', {method: 'POST', body: body})
        .then(r => r.json())
        .then(d => { if (d.todos) { todos = d.todos; renderTodos(); } });
}
document.getElementById('todoForm').addEventListener('submit', e => {
    e.preventDefault();
    const input = document.getElementById('todoInput');
    if (input.value.trim() === '') return;
    todoAction('add', {task: input.value});
    input.value = '';
});
renderTodos();

// ---------- Profile dropdown ----------
(function () {
    const btn = document.getElementById('profileBtn');
    const menu = document.getElementById('profileMenu');
    if (!btn || !menu) return;
    const setOpen = open => {
        menu.classList.toggle('open', open);
        btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    };
    btn.addEventListener('click', e => { e.stopPropagation(); setOpen(!menu.classList.contains('open')); });
    document.addEventListener('click', e => { if (!menu.contains(e.target)) setOpen(false); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') setOpen(false); });
})();
</script>
</body>
</html>