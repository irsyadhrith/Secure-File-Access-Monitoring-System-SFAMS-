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

$workID    = $_SESSION['workID'];
$requestId = (int)($_POST['request_id'] ?? 0);
$decision  = $_POST['decision'] ?? '';
if (!in_array($decision, ['approve', 'deny'], true)) respond(false, 'Invalid decision.');

$stmt = $conn->prepare(
    "SELECT rr.id, rr.status, rr.file_id, f.original_name, f.uploaded_by, f.department_id, f.archived_at
     FROM revive_requests rr
     JOIN files f ON f.id = rr.file_id
     WHERE rr.id = ? AND f.deleted_at IS NULL"
);
$stmt->bind_param('i', $requestId);
$stmt->execute();
$req = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$req) respond(false, 'Request not found.');
if ($req['status'] !== 'pending') respond(false, 'This request was already answered.');

// rule: only the uploader or the manager of the file's department can answer
if (!canReviveFile($workID, $req)) {
    logAction($workID, $req['original_name'], 'REVIVE_' . strtoupper($decision), 'ACCESS_DENIED');
    http_response_code(403);
    respond(false, 'Only the uploader or the department manager can answer this request.');
}

if ($decision === 'approve') {
    if ($req['archived_at'] !== null && !reviveFileNow($req['file_id'], $workID)) {
        logAction($workID, $req['original_name'], 'REVIVE_APPROVED', 'FAILED');
        respond(false, 'Could not revive the file.');
    }
    // make sure this exact request is closed even if the file was already revived
    $stmt = $conn->prepare("UPDATE revive_requests SET status = 'approved', resolved_by = ?, resolved_at = NOW() WHERE id = ? AND status = 'pending'");
    $stmt->bind_param('si', $workID, $requestId);
    $stmt->execute();
    $stmt->close();
    logAction($workID, $req['original_name'] . ' (requested by ' . $req['requested_by'] . ')', 'REVIVE_APPROVED', 'SUCCESS');
    respond(true, 'File revived.');
}

$stmt = $conn->prepare("UPDATE revive_requests SET status = 'denied', resolved_by = ?, resolved_at = NOW() WHERE id = ? AND status = 'pending'");
$stmt->bind_param('si', $workID, $requestId);
$stmt->execute();
$stmt->close();
logAction($workID, $req['original_name'], 'REVIVE_DENIED', 'SUCCESS');
respond(true, 'Request denied.');