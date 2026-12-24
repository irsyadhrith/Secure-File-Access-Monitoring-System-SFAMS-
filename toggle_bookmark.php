<?php
session_start();
include 'conn.php';
header('Content-Type: application/json');

if (!isset($_SESSION['workID'])) { http_response_code(401); echo json_encode(['error' => true]); exit; }

$wid = $_SESSION['workID'];
$fid = (int)($_POST['file_id'] ?? 0);

$del = $conn->prepare("DELETE FROM bookmarks WHERE work_id = ? AND file_id = ?");
$del->bind_param('si', $wid, $fid);
$del->execute();

if ($del->affected_rows > 0) {
    echo json_encode(['bookmarked' => false]);
} else {
    $chk = $conn->prepare("SELECT id FROM files WHERE id = ? AND deleted_at IS NULL");
    $chk->bind_param('i', $fid);
    $chk->execute();
    if ($chk->get_result()->num_rows === 0) { echo json_encode(['error' => true]); exit; }

    $ins = $conn->prepare("INSERT INTO bookmarks (work_id, file_id) VALUES (?, ?)");
    $ins->bind_param('si', $wid, $fid);
    $ins->execute();
    echo json_encode(['bookmarked' => true]);
}