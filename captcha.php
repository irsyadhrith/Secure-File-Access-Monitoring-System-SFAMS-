<?php
session_start();

header('Content-Type: image/png');
header('Cache-Control: no-store, no-cache, must-revalidate');

// ---- generate random code (avoid confusing chars: 0/O, 1/I/l) ----
$chars = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
$code = '';
for ($i = 0; $i < 5; $i++) {
    $code .= $chars[random_int(0, strlen($chars) - 1)];
}
$_SESSION['captcha_code'] = $code;

// ---- draw the image ----
$width = 150;
$height = 50;
$img = imagecreatetruecolor($width, $height);

$bg = imagecolorallocate($img, 245, 245, 245);
imagefill($img, 0, 0, $bg);

// noise lines
for ($i = 0; $i < 6; $i++) {
    $lineColor = imagecolorallocate($img, random_int(150, 200), random_int(150, 200), random_int(150, 200));
    imageline($img, random_int(0, $width), random_int(0, $height), random_int(0, $width), random_int(0, $height), $lineColor);
}

// noise dots
for ($i = 0; $i < 80; $i++) {
    $dotColor = imagecolorallocate($img, random_int(180, 220), random_int(180, 220), random_int(180, 220));
    imagesetpixel($img, random_int(0, $width), random_int(0, $height), $dotColor);
}

// draw each character with random angle/position
$textColor = imagecolorallocate($img, 30, 60, 114);
$x = 15;
for ($i = 0; $i < strlen($code); $i++) {
    $angle = random_int(-20, 20);
    $y = random_int(30, 38);
    imagestring($img, 5, $x, random_int(8, 16), $code[$i], $textColor);
    $x += 24;
}

imagepng($img);
imagedestroy($img);