<?php
session_start();
include 'conn.php';
header('Content-Type: application/json');

function respond($ok, $msg = '') {
    echo json_encode(['success' => $ok, 'message' => $msg]);
    exit();
}

if (!isset($_SESSION['workID'])) { http_response_code(401); respond(false, 'Please log in.'); }
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); respond(false, 'Invalid request.'); }

$workID = $_SESSION['workID'];
$fileId = (int)($_POST['file_id'] ?? 0);

$stmt = $conn->prepare("SELECT id, original_name, uploaded_by, department_id, archived_at FROM files WHERE id = ? AND deleted_at IS NULL");
$stmt->bind_param('i', $fileId);
$stmt->execute();
$rec = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$rec) respond(false, 'File not found.');

// rule: only the uploader can archive (checked on the server, not just by hiding the button)
if (!canArchiveFile($workID, $rec)) {
    logAction($workID, $rec['original_name'], 'ARCHIVE', 'ACCESS_DENIED');
    http_response_code(403);
    respond(false, 'Only the uploader can archive this file.');
}
if ($rec['archived_at'] !== null) respond(false, 'This file is already archived.');

$stmt = $conn->prepare("UPDATE files SET archived_at = NOW(), archived_by = ? WHERE id = ? AND archived_at IS NULL");
$stmt->bind_param('si', $workID, $fileId);
$stmt->execute();
$stmt->close();

logAction($workID, $rec['original_name'], 'ARCHIVE', 'SUCCESS');
respond(true, 'File archived.');