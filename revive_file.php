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

// rule: the uploader, or the manager of the file's department
if (!canReviveFile($workID, $rec)) {
    logAction($workID, $rec['original_name'], 'REVIVE', 'ACCESS_DENIED');
    http_response_code(403);
    respond(false, 'Only the uploader or the department manager can revive this file.');
}
if ($rec['archived_at'] === null) respond(false, 'This file is not archived.');

if (!reviveFileNow($fileId, $workID)) {
    logAction($workID, $rec['original_name'], 'REVIVE', 'FAILED');
    respond(false, 'Could not revive the file.');
}

logAction($workID, $rec['original_name'], 'REVIVE', 'SUCCESS');
respond(true, 'File revived.');