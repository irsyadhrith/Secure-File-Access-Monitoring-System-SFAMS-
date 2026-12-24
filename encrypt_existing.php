<?php
// ADMIN1-only. Run ONCE to encrypt files that were uploaded before AES existed.
// BACK UP the uploads folder first. DELETE this file afterwards.
session_start();
include 'conn.php';
include 'file_helpers.php';

if (($_SESSION['workID'] ?? '') !== 'ADMIN1') {
    http_response_code(403);
    exit('ADMIN1 only.');
}

header('Content-Type: text/plain; charset=utf-8');
set_time_limit(300);

$run = ($_GET['run'] ?? '') === 'yes';
echo $run
    ? "ENCRYPTING...\n\n"
    : "DRY RUN: nothing is changed. Add ?run=yes to the address to really encrypt.\n\n";

function safeUploadPath($name) {
    $name = str_replace('\\', '/', (string)$name);
    if ($name === '' || $name[0] === '/' || strpos($name, '..') !== false || strpos($name, ':') !== false) {
        return null;
    }
    return UPLOAD_DIR . '/' . $name;
}

function migrateOne($name, $run) {
    if ($name === null || $name === '') return 'none';
    $path = safeUploadPath($name);
    if ($path === null) return 'BAD NAME';
    if (!is_file($path)) return 'missing on disk';
    $blob = file_get_contents($path);
    if ($blob === false) return 'unreadable';
    if (isEncryptedData($blob)) return 'already encrypted';
    if (!$run) return 'would encrypt';
    try {
        encryptFileInPlace($path, $name);
    } catch (Throwable $e) {
        return 'FAILED: ' . $e->getMessage();
    }
    $check = readStoredFile($path, $name);          // read it back to be sure it can be decrypted
    return ($check === false || $check === null) ? 'ENCRYPTED BUT VERIFY FAILED' : 'encrypted';
}

$rows = $conn->query("SELECT id, stored_name, preview_name, sha256 FROM files ORDER BY id")->fetch_all(MYSQLI_ASSOC);

foreach ($rows as $r) {
    $note = '';
    $path = safeUploadPath($r['stored_name']);

    // old files have no fingerprint: take one now (while still plaintext) so they get the integrity check too
    if ($run && $path && is_file($path) && empty($r['sha256'])) {
        $blob = file_get_contents($path);
        if ($blob !== false && !isEncryptedData($blob)) {
            $h = hash('sha256', $blob);
            $stmt = $conn->prepare("UPDATE files SET sha256 = ? WHERE id = ?");
            $stmt->bind_param('si', $h, $r['id']);
            $stmt->execute();
            $stmt->close();
            $note = ' (fingerprint added)';
        }
    }

    echo '#' . $r['id'] . ' original: ' . migrateOne($r['stored_name'], $run) . $note . "\n";
    echo '#' . $r['id'] . ' preview:  ' . migrateOne($r['preview_name'], $run) . "\n";
}

echo "\nDone. Delete encrypt_existing.php now.\n";