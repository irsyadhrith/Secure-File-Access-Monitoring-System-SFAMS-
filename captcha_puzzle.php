<?php
// Slider-puzzle CAPTCHA generator.
// Returns JSON: background image (with a hole), puzzle piece image, and the piece's vertical position.
// The correct horizontal position is stored ONLY in the session (never sent to the browser).
session_start();
header('Content-Type: application/json');
header('Cache-Control: no-store');

$W  = 296;   // background width  (matches the login box inner width)
$H  = 150;   // background height
$PW = 40;    // piece square size
$PH = 40;
$KR = 9;     // knob radius (the little jigsaw bump on the right)
$PCW = $PW + $KR;   // full piece width including the knob

$x = random_int(100, $W - $PCW - 20);   // correct left position of the piece
$y = random_int(20, $H - $PH - 20);

$_SESSION['puzzle_x'] = $x;

// is (px,py) inside the piece shape?
function inMask($px, $py) {
    global $PW, $PH, $KR;
    if ($px >= 0 && $px < $PW && $py >= 0 && $py < $PH) return true;
    $dx = $px - $PW;
    $dy = $py - $PH / 2;
    return ($dx * $dx + $dy * $dy) <= $KR * $KR;
}
function isEdge($px, $py) {
    return !(inMask($px - 1, $py) && inMask($px + 1, $py) && inMask($px, $py - 1) && inMask($px, $py + 1));
}
function pngB64($im) {
    ob_start();
    imagepng($im);
    $data = ob_get_clean();
    return 'data:image/png;base64,' . base64_encode($data);
}

// ---- background: soft pastel gradient + translucent circles ----
$palettes = [
    [[226, 232, 245], [200, 214, 240]],
    [[245, 228, 236], [225, 210, 235]],
    [[226, 243, 238], [205, 230, 225]],
    [[247, 238, 222], [240, 222, 205]],
];
[$c1, $c2] = $palettes[array_rand($palettes)];

$bg = imagecreatetruecolor($W, $H);
for ($i = 0; $i < $H; $i++) {
    $t = $i / ($H - 1);
    $col = imagecolorallocate(
        $bg,
        (int)($c1[0] + ($c2[0] - $c1[0]) * $t),
        (int)($c1[1] + ($c2[1] - $c1[1]) * $t),
        (int)($c1[2] + ($c2[2] - $c1[2]) * $t)
    );
    imageline($bg, 0, $i, $W, $i, $col);
}
imagealphablending($bg, true);
for ($i = 0; $i < 8; $i++) {
    $col = imagecolorallocatealpha($bg, random_int(120, 230), random_int(120, 230), random_int(120, 230), random_int(70, 100));
    $d = random_int(30, 80);
    imagefilledellipse($bg, random_int(0, $W), random_int(0, $H), $d, $d, $col);
}

// ---- piece: copy the pixels under the hole, transparent elsewhere ----
$piece = imagecreatetruecolor($PCW, $PH);
imagealphablending($piece, false);
imagesavealpha($piece, true);
imagefill($piece, 0, 0, imagecolorallocatealpha($piece, 0, 0, 0, 127));
$white = imagecolorallocate($piece, 255, 255, 255);
for ($py = 0; $py < $PH; $py++) {
    for ($px = 0; $px < $PCW; $px++) {
        if (inMask($px, $py)) {
            imagesetpixel($piece, $px, $py, isEdge($px, $py) ? $white : imagecolorat($bg, $x + $px, $y + $py));
        }
    }
}

// ---- hole: darken the same shape on the background ----
imagealphablending($bg, true);
$shade = imagecolorallocatealpha($bg, 40, 50, 70, 60);
$edge  = imagecolorallocatealpha($bg, 255, 255, 255, 55);
for ($py = 0; $py < $PH; $py++) {
    for ($px = 0; $px < $PCW; $px++) {
        if (inMask($px, $py)) {
            imagesetpixel($bg, $x + $px, $y + $py, isEdge($px, $py) ? $edge : $shade);
        }
    }
}

echo json_encode([
    'bg'    => pngB64($bg),
    'piece' => pngB64($piece),
    'y'     => $y,
    'pw'    => $PCW,
]);