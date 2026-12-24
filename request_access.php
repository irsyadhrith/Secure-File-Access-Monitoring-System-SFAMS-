<?php
session_start();
include 'conn.php';

if (!isset($_SESSION['workID'])) {
    header("Location: login.php");
    exit();
}

$fileId = (int)($_POST['file_id'] ?? 0);
$workId = $_SESSION['workID']; // CHANGED: was $_SESSION['username'], which doesn't exist

if ($fileId > 0) {
    // don't create a duplicate pending request for the same file+user
    $stmt = $conn->prepare("SELECT id FROM access_requests WHERE file_id = ? AND requested_by = ? AND status = 'pending'");
    $stmt->bind_param('is', $fileId, $workId);
    $stmt->execute();
    $existing = $stmt->get_result()->fetch_assoc();
    $stmt->close();

    if (!$existing) {
        $stmt = $conn->prepare("INSERT INTO access_requests (file_id, requested_by) VALUES (?, ?)");
        $stmt->bind_param('is', $fileId, $workId);
        $stmt->execute();
        $stmt->close();

        // look up the filename for the audit log
        $stmt = $conn->prepare("SELECT original_name FROM files WHERE id = ?");
        $stmt->bind_param('i', $fileId);
        $stmt->execute();
        $fileRow = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        logAction($workId, $fileRow['original_name'] ?? "file #$fileId", 'REQUEST_ACCESS', 'PENDING');
    }
}

header("Location: homepage.php");
exit();