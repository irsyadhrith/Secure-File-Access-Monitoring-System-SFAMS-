<?php
session_start();
include 'conn.php';   // must also contain canAccessFile() (see snippet)

if (!isset($_SESSION['workID'])) {
    header("Location: login.php");
    exit();
}

$fileId = (int)($_GET['id'] ?? 0);

// "AND deleted_at IS NULL" so undone uploads can't be opened
$stmt = $conn->prepare("SELECT original_name, stored_name, department_id, visibility, archived_at FROM files WHERE id = ? AND deleted_at IS NULL");
$stmt->bind_param('i', $fileId);
$stmt->execute();
$record = $stmt->get_result()->fetch_assoc();
$stmt->close();

// original_name is what your access-control / logging already key on
$filename = $record['original_name'] ?? basename($_GET['file'] ?? '');
// stored_name includes the department subfolder, e.g. "Customs_Operations/file_abc123.pdf"
$storedName = $record['stored_name'] ?? '';
$filepath = $storedName !== '' ? "uploads/" . $storedName : '';

if (isAccessDenied($_SESSION['workID'], $filename)) {
    logAction($_SESSION['workID'], $filename, 'VIEW', 'ACCESS_DENIED');
    die("Access denied: you do not have permission to access this file.");
}

// ---- ONE access check: own department, selected departments, all, or an approved request ----
if ($record && !canAccessFile($fileId, $record, $_SESSION['workID'])) {
    logAction($_SESSION['workID'], $filename, 'VIEW', 'ACCESS_DENIED');
    die("Access denied: this file is restricted to its own department or the departments it was shared with.");
}

// archived files cannot be opened until they are revived
if ($record && !empty($record['archived_at'])) {
    logAction($_SESSION['workID'], $filename, 'VIEW', 'FAILED');
    die("This file is archived. Ask the uploader or your department manager to revive it.");
}

// missing record or missing file: hand over to actions.php, which writes the real reason to the log
// (STORAGE_MISMATCH when the record exists but the file is gone from uploads/)
// and shows the same formal "Unable to open file" page as an integrity failure
if ($filepath === '' || !is_file($filepath)) {
    header('Location: actions.php?id=' . $fileId . '&mode=view');
    exit();
}

logAction($_SESSION['workID'], $filename, 'VIEW', 'SUCCESS');

// record in view history (only reached when access was granted and the file exists)
$h = $conn->prepare("INSERT INTO file_views (work_id, file_id) VALUES (?, ?)");
$h->bind_param('si', $_SESSION['workID'], $fileId);
$h->execute();
$h->close();
?>
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Viewing <?= htmlspecialchars($filename) ?></title>
    <style>
        :root {
            --bg-1: #04090a; --bg-2: #0a1a1c;
            --glass-strong: rgba(12, 36, 38, 0.72);
            --line: rgba(148, 226, 213, 0.14);
            --line-strong: rgba(148, 226, 213, 0.30);
            --text: #e4eeed; --muted: #8fa7a6;
            --accent: #5eead4; --gold: #e8c27a;
            --btn: #0f4a4c; --btn-hover: #14696a;
        }
        * { box-sizing: border-box; }
        html { color-scheme: dark; }
        body {
            margin: 0; height: 100vh; overflow: hidden; font-family: "Segoe UI", Arial, sans-serif; color: var(--text);
            background:
                radial-gradient(1100px 700px at 12% 8%, rgba(45, 212, 191, 0.10), transparent 60%),
                radial-gradient(900px 600px at 92% 92%, rgba(232, 194, 122, 0.06), transparent 60%),
                linear-gradient(160deg, var(--bg-1), var(--bg-2) 55%, #06100f);
            background-attachment: fixed;
        }

        .toolbar {
            height: 60px; padding: 0 20px 0 12px; display: flex; justify-content: space-between; align-items: center; gap: 16px;
            background: var(--glass-strong); border-bottom: 1px solid var(--line);
            backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px);
        }
        .tb-left { display: flex; align-items: center; gap: 14px; min-width: 0; }
        .logo-stamp { flex-shrink: 0; display: block; height: 42px; aspect-ratio: 163 / 240;
                      background: linear-gradient(135deg, #f6e2b0 0%, #d9ae62 38%, #b8893f 60%, #efd08e 100%);
                      -webkit-mask: url('logo.png') center / contain no-repeat; mask: url('logo.png') center / contain no-repeat;
                      filter: drop-shadow(0 -1px 0 rgba(0, 0, 0, 0.65)) drop-shadow(0 1px 0 rgba(255, 255, 255, 0.12)); opacity: 0.92; }
        .back { flex-shrink: 0; padding: 7px 14px; border-radius: 20px; border: 1px solid var(--line); background: rgba(255, 255, 255, 0.05);
                color: var(--text); text-decoration: none; font-size: 13px; transition: .15s; }
        .back:hover { border-color: var(--accent); color: var(--accent); }
        .fname { font-weight: 600; font-size: 15px; color: #f2f7f6; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

        .tb-right { display: flex; gap: 10px; flex-shrink: 0; }
        .tb-right a {
            padding: 8px 18px; border-radius: 12px; text-decoration: none; font-size: 14px; border: 1px solid var(--line-strong);
            background: rgba(255, 255, 255, 0.06); color: var(--text); transition: .15s;
        }
        .tb-right a:hover { border-color: var(--accent); color: var(--accent); }
        .tb-right a.primary { background: linear-gradient(135deg, var(--btn), var(--btn-hover)); color: #eafffb; }
        .tb-right a.primary:hover { color: #eafffb; border-color: var(--line-strong); }   /* no shine on hover */

        embed { display: block; width: 100%; height: calc(100vh - 60px); border: none; }
        @media (max-width: 640px) { .back { display: none; } .tb-right a { padding: 8px 12px; } }
    </style>
</head>
<body>
<div class="toolbar">
    <div class="tb-left">
        <span class="logo-stamp" role="img" aria-label="Logo"></span>
        <a class="back" href="homepage.php">&larr; Back</a>
        <span class="fname" title="<?= htmlspecialchars($filename) ?>"><?= htmlspecialchars($filename) ?></span>
    </div>
    <div class="tb-right">
        <a href="#" onclick="printFile(); return false;">🖨 Print</a>
        <a class="primary" href="actions.php?id=<?= $fileId ?>&mode=download">⬇ Download</a>
    </div>
</div>

<embed src="actions.php?id=<?= $fileId ?>&mode=view#toolbar=0" type="application/pdf">
<script>
function printFile() {
    const fileId = <?= json_encode($fileId) ?>;
    const win = window.open('actions.php?id=' + fileId + '&mode=print', '_blank');
    win.onload = function() {
        win.print();
    };
}
</script>
</body>
</html>