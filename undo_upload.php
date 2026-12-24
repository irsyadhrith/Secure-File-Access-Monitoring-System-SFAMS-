<?php
session_start();
include 'conn.php';
header('Content-Type: application/json');

if (!isset($_SESSION['workID'])) {
    http_response_code(401);
    echo json_encode(['success' => false, 'message' => 'Not logged in.']);
    exit();
}

$workID = $_SESSION['workID'];
$id = (int)($_POST['file_id'] ?? 0);

// get the filename first so the log uses original_name like the rest of your logs
$stmt = $conn->prepare("SELECT original_name FROM files WHERE id = ? AND uploaded_by = ?");
$stmt->bind_param('is', $id, $workID);
$stmt->execute();
$row = $stmt->get_result()->fetch_assoc();
$stmt->close();

$filename = $row['original_name'] ?? ('file_id ' . $id);

$stmt = $conn->prepare("UPDATE files SET deleted_at = NOW()
    WHERE id = ? AND uploaded_by = ? AND deleted_at IS NULL
    AND uploaded_at >= (NOW() - INTERVAL 30 SECOND)");
$stmt->bind_param('is', $id, $workID);
$stmt->execute();
$ok = $stmt->affected_rows > 0;
$stmt->close();

logAction($workID, $filename, 'UNDO_UPLOAD', $ok ? 'SUCCESS' : 'FAILED');

// CHANGED: key is now 'success' (matches homepage.php's JS check d.success)
echo json_encode([
    'success' => $ok,
    'message' => $ok ? null : 'Undo window has expired or file not found.'
]);