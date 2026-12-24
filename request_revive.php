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

$stmt = $conn->prepare("SELECT id, original_name, uploaded_by, department_id, visibility, archived_at FROM files WHERE id = ? AND deleted_at IS NULL");
$stmt->bind_param('i', $fileId);
$stmt->execute();
$rec = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$rec || $rec['archived_at'] === null) respond(false, 'This file is not archived.');

// the uploader / manager do not need to ask
if (canReviveFile($workID, $rec)) respond(false, 'You can revive this file directly.');

$stmt = $conn->prepare("SELECT id FROM revive_requests WHERE file_id = ? AND requested_by = ? AND status = 'pending'");
$stmt->bind_param('is', $fileId, $workID);
$stmt->execute();
$already = $stmt->get_result()->fetch_assoc();
$stmt->close();
if ($already) respond(false, 'You already asked for this file to be revived.');

$stmt = $conn->prepare("INSERT INTO revive_requests (file_id, requested_by) VALUES (?, ?)");
$stmt->bind_param('is', $fileId, $workID);
$stmt->execute();
$stmt->close();

logAction($workID, $rec['original_name'], 'REVIVE_REQUEST', 'PENDING');
respond(true, 'Request sent.');