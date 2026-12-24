<?php
$file = $_GET['file'] ?? '';
$file = basename($file);
$path = __DIR__ . '/' . $file;

if (file_exists($path) && pathinfo($path, PATHINFO_EXTENSION) === 'pdf') {
    header('Content-Type: application/pdf');
    header('Content-Disposition: inline; filename="' . $file . '"');
    readfile($path);
} else {
    echo 'File not found.';
}
?>