<?php
session_start();
include 'conn.php';   // must also contain canAccessFile()
include 'file_helpers.php';

if (!isset($_SESSION['workID'])) {
    header("Location: login.php");
    exit();
}

// one formal message for every "cannot open" case (missing file, tampered file).
// The real reason is still written to the log, so only the admin can tell them apart.
const CANNOT_OPEN_TITLE = 'Unable to open file';
const CANNOT_OPEN_MSG   = 'This file cannot be opened at this time. Please contact the system administrator for assistance.';

// ---- themed message page (replaces the plain-text die() messages; same HTTP codes as before) ----
function errorPage($title, $message, $icon = '⚠', $code = null, $extraHref = '', $extraLabel = '') {
    if ($code) {
        http_response_code($code);
    }
    header('Content-Type: text/html; charset=UTF-8');
    header('X-Content-Type-Options: nosniff');
    $t = htmlspecialchars($title);
    $m = htmlspecialchars($message);
    $extra = $extraHref !== ''
        ? '<a class="btn primary" href="' . htmlspecialchars($extraHref) . '">' . htmlspecialchars($extraLabel) . '</a>'
        : '';
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
       . '<title>' . $t . '</title><style>'
       . ':root{--bg-1:#04090a;--bg-2:#0a1a1c;--glass-strong:rgba(12,36,38,.72);--line:rgba(148,226,213,.14);--line-strong:rgba(148,226,213,.30);--text:#e4eeed;--muted:#8fa7a6;--accent:#5eead4;--btn:#0f4a4c;--btn-hover:#14696a}'
       . '*{box-sizing:border-box}html{color-scheme:dark}'
       . 'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px 16px;font-family:"Segoe UI",Arial,sans-serif;color:var(--text);'
       . 'background:radial-gradient(1100px 700px at 12% 8%,rgba(45,212,191,.10),transparent 60%),radial-gradient(900px 600px at 92% 92%,rgba(232,194,122,.06),transparent 60%),linear-gradient(160deg,var(--bg-1),var(--bg-2) 55%,#06100f);background-attachment:fixed}'
       . '.box{width:100%;max-width:440px;padding:30px 32px 28px;text-align:center;background:var(--glass-strong);border:1px solid var(--line);border-radius:22px;box-shadow:0 20px 60px rgba(0,0,0,.5);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px)}'
       . '.logo-stamp{display:block;height:60px;aspect-ratio:163/240;margin:0 auto 12px;background:linear-gradient(135deg,#f6e2b0 0%,#d9ae62 38%,#b8893f 60%,#efd08e 100%);'
       . '-webkit-mask:url(logo.png) center/contain no-repeat;mask:url(logo.png) center/contain no-repeat;filter:drop-shadow(0 -1px 0 rgba(0,0,0,.65)) drop-shadow(0 1px 0 rgba(255,255,255,.12));opacity:.92}'
       . '.icon{width:54px;height:54px;margin:0 auto 14px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:24px;background:rgba(248,113,113,.12);border:1px solid rgba(248,113,113,.4)}'
       . 'h1{margin:0 0 10px;font-size:20px;font-weight:600}p{margin:0 0 22px;font-size:14px;line-height:1.6;color:var(--muted)}'
       . '.btns{display:flex;gap:10px;justify-content:center;flex-wrap:wrap}'
       . '.btn{padding:10px 20px;border-radius:12px;text-decoration:none;font-size:14px;color:var(--text);background:rgba(255,255,255,.06);border:1px solid var(--line-strong);transition:.15s}'
       . '.btn:hover{border-color:var(--accent);color:var(--accent)}.btn.primary{background:linear-gradient(135deg,var(--btn),var(--btn-hover));color:#eafffb}.btn.primary:hover{color:#eafffb;border-color:var(--line-strong)}'
       . '</style></head><body><div class="box"><span class="logo-stamp" role="img" aria-label="Logo"></span>'
       . '<div class="icon">' . $icon . '</div><h1>' . $t . '</h1><p>' . $m . '</p>'
       . '<div class="btns">' . $extra . '<a class="btn" href="homepage.php">&larr; Back to files</a></div></div></body></html>';
    exit();
}

$fileId = (int)($_GET['id'] ?? 0);
$mode = $_GET['mode'] ?? 'view';

if (!in_array($mode, ['view', 'download', 'print'])) {
    $mode = 'view';
}

// "AND deleted_at IS NULL" so undone uploads can't be fetched by direct URL
// sha256 = fingerprint of the original, preview_name = PDF copy of Word/Excel
$stmt = $conn->prepare("SELECT original_name, stored_name, department_id, visibility, sha256, preview_name, archived_at FROM files WHERE id = ? AND deleted_at IS NULL");
$stmt->bind_param('i', $fileId);
$stmt->execute();
$record = $stmt->get_result()->fetch_assoc();
$stmt->close();

// when the record is missing/deleted, log the file id instead of "unknown"
$filename = $record['original_name'] ?? ('file_id ' . $fileId);

if (!$record) {
    logAction($_SESSION['workID'], $filename, strtoupper($mode), 'FAILED');
    errorPage(CANNOT_OPEN_TITLE, CANNOT_OPEN_MSG, '🛡');
}

if (isAccessDenied($_SESSION['workID'], $filename)) {
    logAction($_SESSION['workID'], $filename, strtoupper($mode), 'ACCESS_DENIED');
    errorPage('Access denied', 'Access denied: you do not have permission to access this file.', '🔒');
}

// ---- ONE access check (same rule as viewfile.php): own department, selected departments,
// all departments, or an approved access request. Runs before anything is read or decrypted. ----
if (!canAccessFile($fileId, $record, $_SESSION['workID'])) {
    logAction($_SESSION['workID'], $filename, strtoupper($mode), 'ACCESS_DENIED');
    errorPage('Access denied', 'Access denied: this file is restricted to its own department or the departments it was shared with.', '🔒', 403);
}

// archived files cannot be viewed, downloaded or printed until they are revived
if (!empty($record['archived_at'])) {
    logAction($_SESSION['workID'], $filename, strtoupper($mode), 'FAILED');
    errorPage('File archived', 'This file is archived. Ask the uploader or your department manager to revive it.', '📦', 403);
}

// ---- resolve a stored name to a real path inside uploads/ (from the DB record only, never from the URL) ----
function resolveUpload($name) {
    $base = realpath('uploads');
    if ($base === false || $name === null || $name === '') {
        return false;
    }
    $path = realpath('uploads/' . $name);
    if ($path === false
        || strncmp($path, $base . DIRECTORY_SEPARATOR, strlen($base) + 1) !== 0
        || !is_file($path)) {
        return false;
    }
    return $path;
}

// ways a file can be refused after the access checks
function keyMissing($mode, $filename) {
    logAction($_SESSION['workID'], $filename, strtoupper($mode), 'FAILED');
    errorPage('Cannot open file', 'The encryption key is missing or invalid. Please contact the administrator.', '🔑');
}
function integrityFailed($filename) {
    // log keeps the real reason (INTEGRITY_FAIL) for the admin dashboard; the user only sees the formal message
    logAction($_SESSION['workID'], $filename, 'INTEGRITY_FAIL', 'FAILED');
    errorPage(CANNOT_OPEN_TITLE, CANNOT_OPEN_MSG, '🛡', 500);
}
function storageMismatch($filename) {
    // the database still has the record, but the encrypted file is gone from uploads/
    // (renamed, moved or deleted outside the system). Log the real reason; the user sees the formal message.
    logAction($_SESSION['workID'], $filename, 'STORAGE_MISMATCH', 'FAILED');
    errorPage(CANNOT_OPEN_TITLE, CANNOT_OPEN_MSG, '🛡', 500);
}

$filepath = resolveUpload($record['stored_name']);

if ($filepath === false) {
    storageMismatch($filename);
}

// ---- read the original. If it is encrypted (AES) this also verifies that it was not changed ----
$original = readStoredFile($filepath, $record['stored_name']);

if ($original === null) {
    keyMissing($mode, $filename);
}
// false = decryption/authentication failed; otherwise it must still match the SHA-256 taken at upload
// (files uploaded before the fingerprint existed have none and are skipped)
if ($original === false
    || (!empty($record['sha256']) && !hash_equals($record['sha256'], hash('sha256', $original)))) {
    integrityFailed($filename);
}

// strip characters that could break the Content-Disposition header
$safeName = str_replace(['"', "\r", "\n", '\\'], '', $filename);
$ext = strtolower(pathinfo($record['stored_name'], PATHINFO_EXTENSION));

// ---- decide what to send ----
if ($mode === 'download') {
    // the ORIGINAL file, decrypted and exactly as uploaded (users may edit their own copy on their device)
    $data = $original;
    $types = [
        'pdf'  => 'application/pdf',
        'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'xlsx' => 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    ];
    $mime = $types[$ext] ?? 'application/octet-stream';
    $disposition = 'attachment';
    $outName = $safeName;
} else {
    // view / print: browsers can only show PDFs, so Word/Excel use the PDF copy made at upload
    if ($ext === 'pdf') {
        $data = $original;
        $outName = $safeName;
    } else {
        $previewPath = resolveUpload($record['preview_name'] ?? '');
        // a preview was made at upload but its file is now missing = storage mismatch
        if ($previewPath === false && !empty($record['preview_name'])) {
            storageMismatch($filename);
        }
        // no preview was ever made (conversion failed at upload) = normal message
        if ($previewPath === false) {
            logAction($_SESSION['workID'], $filename, strtoupper($mode), 'FAILED');
            errorPage('No preview available', 'No preview is available for this file. Please use Download.', '📄', null, 'actions.php?id=' . $fileId . '&mode=download', '⬇ Download instead');
        }
        $data = readStoredFile($previewPath, $record['preview_name']);
        if ($data === null) {
            keyMissing($mode, $filename);
        }
        if ($data === false) {
            integrityFailed($filename);
        }
        $outName = pathinfo($safeName, PATHINFO_FILENAME) . '.pdf';
    }
    $mime = 'application/pdf';
    $disposition = 'inline';
}

logAction($_SESSION['workID'], $filename, strtoupper($mode), 'SUCCESS');

session_write_close();   // don't lock the session while a big file is being sent

header('Content-Type: ' . $mime);
header('Content-Disposition: ' . $disposition . '; filename="' . $outName . '"; filename*=UTF-8\'\'' . rawurlencode($outName));
header('X-Content-Type-Options: nosniff');
header('Content-Length: ' . strlen($data));
echo $data;
exit();