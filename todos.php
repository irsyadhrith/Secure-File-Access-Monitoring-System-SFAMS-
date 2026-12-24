<?php
session_start();
include 'conn.php';
header('Content-Type: application/json');

if (!isset($_SESSION['workID'])) { http_response_code(401); echo json_encode(['error' => true]); exit; }

$wid = $_SESSION['workID'];
$action = $_POST['action'] ?? '';
$id = (int)($_POST['id'] ?? 0);

if ($action === 'add') {
    $task = mb_substr(trim($_POST['task'] ?? ''), 0, 255);
    if ($task !== '') {
        $s = $conn->prepare("INSERT INTO todos (work_id, task) VALUES (?, ?)");
        $s->bind_param('ss', $wid, $task);
        $s->execute();
    }
} elseif ($action === 'toggle') {
    $s = $conn->prepare("UPDATE todos SET done = 1 - done WHERE id = ? AND work_id = ?");
    $s->bind_param('is', $id, $wid);
    $s->execute();
} elseif ($action === 'delete') {
    $s = $conn->prepare("DELETE FROM todos WHERE id = ? AND work_id = ?");
    $s->bind_param('is', $id, $wid);
    $s->execute();
}

$s = $conn->prepare("SELECT id, task, done FROM todos WHERE work_id = ? ORDER BY done ASC, id DESC");
$s->bind_param('s', $wid);
$s->execute();
echo json_encode(['todos' => $s->get_result()->fetch_all(MYSQLI_ASSOC)]);