<?php
session_start();
include 'conn.php';
include 'file_helpers.php';

if (!isset($_SESSION['workID'])) {
    header("Location: login.php");
    exit();
}
$workID = $_SESSION['workID'];

$currentUser = selectUserByWorkId($workID);
$myDeptId = (int)($currentUser['department_id'] ?? 0);

// ---- department name (used for the storage subfolder) ----
$stmt = $conn->prepare("SELECT name FROM departments WHERE id = ?");
$stmt->bind_param('i', $myDeptId);
$stmt->execute();
$deptRow = $stmt->get_result()->fetch_assoc();
$stmt->close();
$deptName = $deptRow['name'] ?? 'General';
$deptFolder = preg_replace('/[^A-Za-z0-9_-]/', '_', $deptName);

$MAX_SIZE = MAX_UPLOAD_BYTES; // 10MB (set in file_helpers.php)

// ================= POST: handle upload/replace =================
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json');

    $replaceId = (int)($_POST['replace_id'] ?? 0);

    // FIXED: 'selected' used to be turned into 'all' here (which made the file public)
    $allowedVis = ['department', 'selected', 'all'];
    $visibility = in_array($_POST['visibility'] ?? '', $allowedVis, true) ? $_POST['visibility'] : 'department';

    $file = $_FILES['pdf'] ?? null;      // field name kept as 'pdf' so your homepage code still works
    $originalName = $file ? cleanFileName($file['name'] ?? '') : '';

    // every rejected upload is logged, then answered with JSON
    $fail = function ($message) use ($workID, &$originalName) {
        logAction($workID, $originalName !== '' ? $originalName : '-', 'UPLOAD', 'FAILED');
        echo json_encode(['success' => false, 'message' => $message]);
        exit();
    };

    if (empty($_POST) && empty($_FILES) && (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 0) {
        $fail('The file is bigger than the server limit (post_max_size in php.ini).');
    }
    if (!$file || $file['error'] !== UPLOAD_ERR_OK) {
        $fail(($file && $file['error'] === UPLOAD_ERR_INI_SIZE)
            ? 'The file is bigger than the server limit (upload_max_filesize in php.ini).'
            : 'Invalid file.');
    }
    if ($file['size'] > $MAX_SIZE) {
        $fail('File is too large (max 10MB).');
    }
    if (!is_uploaded_file($file['tmp_name'])) {
        $fail('Invalid upload.');
    }

    // ---- NEW: validate the chosen departments BEFORE anything is stored ----
    $deptIds = [];
    if ($visibility === 'selected') {
        $posted = array_unique(array_map('intval', (array)($_POST['dept_ids'] ?? [])));
        $posted = array_values(array_diff($posted, [$myDeptId]));   // own department is always allowed
        if ($posted) {
            $in = implode(',', array_fill(0, count($posted), '?'));
            $stmt = $conn->prepare("SELECT id FROM departments WHERE id IN ($in) AND LOWER(name) <> 'administration'");   // only real departments, never Administration
            $stmt->bind_param(str_repeat('i', count($posted)), ...$posted);
            $stmt->execute();
            foreach ($stmt->get_result()->fetch_all(MYSQLI_ASSOC) as $d) {
                $deptIds[] = (int)$d['id'];
            }
            $stmt->close();
        }
        if (!$deptIds) {
            $fail('Choose at least one other department to share with.');
        }
    }

    // ---- real content check (PDF, Word .docx, Excel .xlsx; macros rejected) ----
    list($ext, $problem) = detectFileType($file['tmp_name'], $originalName);
    if ($problem) {
        $fail($problem);
    }
    if ($ext === 'pdf') {
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $mime = finfo_file($finfo, $file['tmp_name']);
        finfo_close($finfo);
        if ($mime !== 'application/pdf') {
            $fail('File content is not a valid PDF.');
        }
    }

    // ---- if this is a replace, validate the 30s window on the OLD file first ----
    if ($replaceId > 0) {
        $stmt = $conn->prepare(
            "SELECT id, stored_name FROM files
             WHERE id = ? AND uploaded_by = ? AND deleted_at IS NULL
             AND uploaded_at >= (NOW() - INTERVAL 30 SECOND)"
        );
        $stmt->bind_param('is', $replaceId, $workID);
        $stmt->execute();
        $oldFile = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        if (!$oldFile) {
            $fail('Replace window has expired.');
        }
    }

    // ---- store the new file: uploads/<Department>/<random>.<ext> ----
    $storedName = $deptFolder . '/' . bin2hex(random_bytes(16)) . '.' . $ext;
    $destPath   = UPLOAD_DIR . '/' . $storedName;
    $destDir    = dirname($destPath);
    if (!is_dir($destDir)) {
        mkdir($destDir, 0755, true);
    }

    if (!move_uploaded_file($file['tmp_name'], $destPath)) {
        $fail('Failed to save file.');
    }

    $hash    = hash_file('sha256', $destPath);   // fingerprint of the original, checked on every view/download
    $preview = null;
    $note    = '';

    // Word/Excel cannot be shown by a browser: make a PDF copy for viewing (the original stays as uploaded)
    if ($ext !== 'pdf') {
        set_time_limit(120);
        $pdf = convertToPdf($destPath, $destDir);
        if ($pdf) {
            $preview = $deptFolder . '/' . basename($pdf);
        } else {
            $note = 'No preview could be created, so this file can only be downloaded.';
        }
    }

    // ---- AES-256-GCM: encrypt the original and its preview; only encrypted files stay on disk ----
    try {
        encryptFileInPlace($destPath, $storedName);
        if ($preview) {
            encryptFileInPlace(UPLOAD_DIR . '/' . $preview, $preview);
        }
    } catch (Throwable $e) {
        @unlink($destPath);
        @unlink($destPath . '.enc');
        if ($preview) {
            @unlink(UPLOAD_DIR . '/' . $preview);
            @unlink(UPLOAD_DIR . '/' . $preview . '.enc');
        }
        $fail('Could not encrypt the file: ' . $e->getMessage());
    }

    // ---- database: file row + shared departments saved together (all or nothing) ----
    try {
        $conn->begin_transaction();

        $stmt = $conn->prepare(
            "INSERT INTO files (original_name, stored_name, department_id, uploaded_by, visibility, sha256, preview_name)
             VALUES (?, ?, ?, ?, ?, ?, ?)"
        );
        $stmt->bind_param('ssissss', $originalName, $storedName, $myDeptId, $workID, $visibility, $hash, $preview);
        $stmt->execute();
        $newId = $stmt->insert_id;
        $stmt->close();

        if ($visibility === 'selected') {
            $ins = $conn->prepare("INSERT INTO file_departments (file_id, department_id) VALUES (?, ?)");
            foreach ($deptIds as $d) {
                $ins->bind_param('ii', $newId, $d);
                $ins->execute();
            }
            $ins->close();
        }

        if ($replaceId > 0) {
            // soft-delete the old row only after the new one is saved
            // (old physical file kept on disk for forensic purposes, not unlinked)
            $stmt = $conn->prepare("UPDATE files SET deleted_at = NOW() WHERE id = ?");
            $stmt->bind_param('i', $replaceId);
            $stmt->execute();
            $stmt->close();
        }

        $conn->commit();
    } catch (Throwable $e) {
        $conn->rollback();
        @unlink($destPath);
        if ($preview) {
            @unlink(UPLOAD_DIR . '/' . $preview);
        }
        error_log('upload DB error: ' . $e->getMessage());
        $fail('Could not save the file record. Did you create the file_departments table and update the visibility column?');
    }

    logAction($workID, $originalName, $replaceId > 0 ? 'UPLOAD_REPLACE' : 'UPLOAD', 'SUCCESS');
    echo json_encode(['success' => true, 'file_id' => $newId, 'replaced' => $replaceId > 0, 'note' => $note]);
    exit();
}

// ---- other departments, for the "Selected departments" checkboxes ----
$stmt = $conn->prepare("SELECT id, name FROM departments WHERE id <> ? AND LOWER(name) <> 'administration' ORDER BY name");
$stmt->bind_param('i', $myDeptId);
$stmt->execute();
$otherDepts = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
$stmt->close();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Upload File</title>
    <style>
        /* ---------- dark teal glass theme (same as homepage) ---------- */
        :root {
            --bg-1: #04090a; --bg-2: #0a1a1c;
            --glass: rgba(20, 54, 56, 0.42);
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
            font-family: "Segoe UI", Arial, sans-serif; margin: 0; color: var(--text);
            min-height: 100vh; display: flex; justify-content: center; align-items: flex-start; padding: 48px 16px;
            background:
                radial-gradient(1100px 700px at 12% 8%, rgba(45, 212, 191, 0.10), transparent 60%),
                radial-gradient(900px 600px at 92% 92%, rgba(232, 194, 122, 0.06), transparent 60%),
                linear-gradient(160deg, var(--bg-1), var(--bg-2) 55%, #06100f);
            background-attachment: fixed;
        }
        .box { background: var(--glass-strong); border: 1px solid var(--line); border-radius: 18px; padding: 32px 30px; width: 100%; max-width: 430px;
               box-shadow: 0 16px 48px rgba(0, 0, 0, 0.45); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); }

        /* foil-stamp logo (same as homepage) */
        .logo-stamp { display: block; height: 64px; aspect-ratio: 163 / 240; margin: 0 auto 10px;
                      background: linear-gradient(135deg, #f6e2b0 0%, #d9ae62 38%, #b8893f 60%, #efd08e 100%);
                      -webkit-mask: url('logo.png') center / contain no-repeat; mask: url('logo.png') center / contain no-repeat;
                      filter: drop-shadow(0 -1px 0 rgba(0, 0, 0, 0.65)) drop-shadow(0 1px 0 rgba(255, 255, 255, 0.12)); opacity: 0.92; }

        h2 { margin: 0 0 6px; font-size: 22px; font-weight: 600; color: var(--text); text-align: center; }
        label { display: block; font-size: 13px; margin: 18px 0 6px; color: var(--muted); }
        .hint { font-size: 12px; color: var(--muted); margin-top: 8px; line-height: 1.45; }

        input[type="file"] { width: 100%; padding: 14px; background: rgba(255, 255, 255, 0.04); border: 1px dashed var(--line-strong); border-radius: 12px; color: var(--muted); font-size: 13px; cursor: pointer; }
        input[type="file"]::file-selector-button { margin-right: 12px; padding: 8px 14px; border: 1px solid var(--line-strong); border-radius: 10px; background: linear-gradient(135deg, var(--btn), var(--btn-hover)); color: #eafffb; font-size: 13px; cursor: pointer; }

        select { width: 100%; padding: 10px 12px; background: rgba(255, 255, 255, 0.05); border: 1px solid var(--line-strong); border-radius: 10px; color: var(--text); font-size: 14px; outline: none; }
        select:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(94, 234, 212, 0.12); }
        select option { background: #0c2224; color: var(--text); }

        #deptBox { display: none; margin-top: 12px; padding: 12px 14px; background: var(--glass); border: 1px solid var(--line); border-radius: 12px; }
        #deptBox label.opt { display: flex; align-items: center; gap: 10px; margin: 8px 0; font-size: 14px; color: var(--text); cursor: pointer; }
        #deptBox input[type="checkbox"] { accent-color: var(--accent); width: 16px; height: 16px; }

        button { margin-top: 24px; width: 100%; padding: 12px; background: linear-gradient(135deg, var(--btn), var(--btn-hover)); color: #eafffb; border: 1px solid var(--line-strong); border-radius: 12px; font-size: 15px; font-weight: 500; cursor: pointer; }

        #msg { margin-top: 14px; font-size: 13px; text-align: center; min-height: 18px; color: var(--muted); }
        #msg.error { color: #fca5a5; }
        #msg.success { color: #86efac; }

        a.back { display: block; width: fit-content; margin: 18px auto 0; padding: 8px 18px; font-size: 13px; color: var(--text); text-decoration: none; background: rgba(255, 255, 255, 0.05); border: 1px solid var(--line); border-radius: 20px; }
        a.back:hover { border-color: var(--accent); color: var(--accent); }
    </style>
</head>
<body>
    <div class="box">
        <span class="logo-stamp" role="img" aria-label="Logo"></span>
        <h2>Upload File</h2>
        <form id="uploadForm" enctype="multipart/form-data">
            <label>File (PDF, Word or Excel)</label>
            <input type="file" name="pdf" accept=".pdf,.docx,.xlsx" required>
            <div class="hint">.pdf, .docx or .xlsx, max 10 MB. Files with macros are rejected.</div>

            <label for="vis">Visibility</label>
            <select name="visibility" id="vis">
                <option value="department">My department only (<?= htmlspecialchars($deptName) ?>)</option>
                <option value="selected">Selected departments</option>
                <option value="all">All departments</option>
            </select>

            <div id="deptBox">
                <div class="hint" style="margin:0 0 6px">Your own department (<?= htmlspecialchars($deptName) ?>) always has access. Also share with:</div>
                <?php foreach ($otherDepts as $d): ?>
                    <label class="opt">
                        <input type="checkbox" name="dept_ids[]" value="<?= (int)$d['id'] ?>">
                        <?= htmlspecialchars($d['name']) ?>
                    </label>
                <?php endforeach; ?>
                <?php if (!$otherDepts): ?>
                    <div class="hint">There are no other departments.</div>
                <?php endif; ?>
            </div>

            <button type="submit">Upload</button>
        </form>
        <div id="msg"></div>
        <a class="back" href="homepage.php">← Back to homepage</a>
    </div>

<script>
const vis = document.getElementById('vis');
const deptBox = document.getElementById('deptBox');
function toggleDepts() { deptBox.style.display = vis.value === 'selected' ? 'block' : 'none'; }
vis.addEventListener('change', toggleDepts);
toggleDepts();

document.getElementById('uploadForm').addEventListener('submit', function (e) {
    e.preventDefault();
    const msg = document.getElementById('msg');

    if (vis.value === 'selected' && !deptBox.querySelector('input:checked')) {
        msg.textContent = 'Choose at least one department to share with.';
        msg.className = 'error';
        return;
    }

    msg.textContent = 'Uploading...';
    msg.className = '';

    fetch('upload.php', { method: 'POST', body: new FormData(this) })
        .then(r => r.text())
        .then(t => {
            try { return JSON.parse(t); }
            catch (e) { console.error('Server replied:', t); throw new Error('bad json'); }
        })
        .then(d => {
            if (d.success) {
                msg.textContent = 'Uploaded successfully.' + (d.note ? ' ' + d.note : '') + ' Redirecting...';
                msg.className = 'success';
                setTimeout(() => window.location.href = 'homepage.php', d.note ? 3500 : 800);
            } else {
                msg.textContent = d.message || 'Upload failed.';
                msg.className = 'error';
            }
        })
        .catch(err => {
            msg.textContent = err.message === 'bad json'
                ? 'The server sent an error instead of a result. Press F12 > Console to see it.'
                : 'Upload failed. Please try again.';
            msg.className = 'error';
        });
});
</script>
</body>
</html>