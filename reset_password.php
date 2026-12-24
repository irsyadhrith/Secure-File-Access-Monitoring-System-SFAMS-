<?php
session_start();
include 'conn.php';

// only reachable after a correct OTP (set in verify_otp.php)
$workId = $_SESSION['reset_verified'] ?? null;
if (!$workId) {
    header("Location: forgot_password.php");
    exit();
}

$err = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $pw      = $_POST['password'] ?? '';
    $confirm = $_POST['confirm'] ?? '';

    // ---- same rules as registration ----
    if (strlen($pw) < 8) {
        $err[] = "Password must be at least 8 characters.";
    }
    if (strlen($pw) > 72) {
        $err[] = "Password must be 72 characters or fewer.";
    }
    if (!preg_match('/[A-Z]/', $pw)) {
        $err[] = "Password must contain at least one uppercase letter.";
    }
    if (!preg_match('/[a-z]/', $pw)) {
        $err[] = "Password must contain at least one lowercase letter.";
    }
    if (!preg_match('/[^A-Za-z0-9\s]/', $pw)) {
        $err[] = "Password must contain at least one symbol (e.g. ! @ # $ %).";
    }
    if ($pw !== $confirm) {
        $err[] = "Passwords do not match.";
    }

    if (empty($err)) {
        $hash = password_hash($pw, PASSWORD_BCRYPT, ['cost' => 12]);

        // new password also ends an ADMIN1 login cooldown (is_locked is NOT touched: locked accounts still need the admin)
        $stmt = $conn->prepare("UPDATE users SET password = ?, cooldown_until = NULL WHERE work_id = ?");
        $stmt->bind_param('ss', $hash, $workId);
        $stmt->execute();
        $stmt->close();

        logAction($workId, '-', 'PASSWORD_RESET', 'SUCCESS');

        // clear the reset session state, then send the user to login
        unset($_SESSION['reset_verified'], $_SESSION['reset_work_id']);
        $_SESSION['login_notice'] = "Password updated. You can now log in with your new password.";
        header("Location: login.php");
        exit();
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Reset Password</title>
    <style>
        :root {
            --bg-1: #04090a; --bg-2: #0a1a1c;
            --glass-strong: rgba(12, 36, 38, 0.72);
            --line: rgba(148, 226, 213, 0.14);
            --line-strong: rgba(148, 226, 213, 0.30);
            --text: #e4eeed; --muted: #8fa7a6;
            --accent: #5eead4; --gold: #e8c27a;
            --btn: #0f4a4c; --btn-hover: #14696a;
        }
        * { box-sizing: border-box; }
        html { color-scheme: dark; }
        body {
            font-family: "Segoe UI", Arial, sans-serif; color: var(--text); margin: 0; padding: 24px 16px;
            display: flex; justify-content: center; align-items: center; min-height: 100vh; overflow-x: hidden;
            background:
                radial-gradient(1100px 700px at 12% 8%, rgba(45, 212, 191, 0.10), transparent 60%),
                radial-gradient(900px 600px at 92% 92%, rgba(232, 194, 122, 0.06), transparent 60%),
                linear-gradient(160deg, var(--bg-1), var(--bg-2) 55%, #06100f);
            background-attachment: fixed;
        }

        /* lively background: drifting glows + slow aurora + particle canvas */
        .orb { position: fixed; border-radius: 50%; filter: blur(70px); pointer-events: none; z-index: 0; opacity: .8; }
        .orb.o1 { width: 420px; height: 420px; left: -80px; top: -60px; background: rgba(45, 212, 191, 0.22); animation: drift1 11s ease-in-out infinite alternate; }
        .orb.o2 { width: 360px; height: 360px; right: -60px; bottom: -80px; background: rgba(232, 194, 122, 0.14); animation: drift2 13s ease-in-out infinite alternate; }
        .orb.o3 { width: 300px; height: 300px; left: 45%; top: 55%; background: rgba(56, 189, 248, 0.14); animation: drift3 15s ease-in-out infinite alternate; }
        .aurora { position: fixed; inset: -20%; z-index: 0; pointer-events: none; opacity: .5;
                  background: conic-gradient(from 0deg at 50% 50%, rgba(45, 212, 191, 0.0), rgba(45, 212, 191, 0.14), rgba(232, 194, 122, 0.08), rgba(56, 189, 248, 0.12), rgba(45, 212, 191, 0.0));
                  filter: blur(60px); animation: auroraSpin 40s linear infinite; }
        @keyframes auroraSpin { to { transform: rotate(360deg); } }
        @keyframes drift1 { to { transform: translate(160px, 120px) scale(1.15); } }
        @keyframes drift2 { to { transform: translate(-180px, -100px) scale(1.2); } }
        @keyframes drift3 { to { transform: translate(-220px, -160px) scale(1.3); } }
        #bg { position: fixed; inset: 0; width: 100%; height: 100%; z-index: 0; pointer-events: none; }

        .box {
            position: relative; z-index: 1; width: 100%; max-width: 400px; padding: 30px 32px 26px;
            background: var(--glass-strong); border: 1px solid var(--line); border-radius: 22px;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5);
            backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px);
            animation: rise .6s cubic-bezier(.2, .8, .2, 1) both; overflow: hidden;
        }
        @keyframes rise { from { opacity: 0; transform: translateY(18px) scale(.98); } to { opacity: 1; transform: none; } }
        .box::before { content: ""; position: absolute; inset: 0; pointer-events: none; opacity: 0; transition: opacity .3s;
                       background: radial-gradient(260px circle at var(--mx, 50%) var(--my, 0%), rgba(94, 234, 212, 0.10), transparent 70%); }
        .box:hover::before { opacity: 1; }
        .box > * { position: relative; }
        .box.tilt { transition: transform .12s ease-out; will-change: transform; }

        .logo-stamp { display: block; height: 64px; aspect-ratio: 163 / 240; margin: 0 auto 10px;
                      background: linear-gradient(135deg, #f6e2b0 0%, #d9ae62 38%, #b8893f 60%, #efd08e 100%);
                      -webkit-mask: url('logo.png') center / contain no-repeat; mask: url('logo.png') center / contain no-repeat;
                      filter: drop-shadow(0 -1px 0 rgba(0, 0, 0, 0.65)) drop-shadow(0 1px 0 rgba(255, 255, 255, 0.12)); opacity: 0.92; }
        h2 { text-align: center; margin: 0 0 8px; font-size: 22px; font-weight: 600; color: var(--text); }
        .wave span { display: inline-block; transition: transform .25s cubic-bezier(.3, 1.7, .5, 1), color .2s; cursor: default; }
        .wave span:hover { transform: translateY(-7px); color: var(--accent); }
        p.sub { font-size: 13px; color: var(--muted); text-align: center; margin: 0 0 8px; line-height: 1.5; }

        label { display: block; margin: 14px 0 6px; font-size: 13px; color: var(--muted); transition: color .15s; }
        label:has(+ .field:focus-within) { color: var(--accent); }
        .field { position: relative; }
        .field .ico { position: absolute; left: 12px; top: 50%; transform: translateY(-50%); width: 17px; height: 17px; color: var(--muted); pointer-events: none; transition: color .15s; }
        .field:focus-within .ico { color: var(--accent); }
        input[type="text"] {
            width: 100%; padding: 11px 38px 11px 38px; font-size: 14px; font-family: inherit;
            background: rgba(255, 255, 255, 0.05); color: var(--text);
            border: 1px solid var(--line-strong); border-radius: 12px; outline: none; transition: .15s;
        }
        input::placeholder { color: rgba(143, 167, 166, 0.7); }
        input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(94, 234, 212, 0.12); background: rgba(255, 255, 255, 0.07); }
        input:-webkit-autofill { -webkit-box-shadow: 0 0 0 100px #12353a inset; -webkit-text-fill-color: var(--text); }

        .field .ok { position: absolute; right: 12px; top: 50%; transform: translateY(-50%) scale(0); color: #86efac; font-size: 15px; transition: transform .2s cubic-bezier(.3, 1.6, .5, 1); pointer-events: none; }
        .field .ok.on { transform: translateY(-50%) scale(1); }
        .field.invalid input { border-color: #f87171; box-shadow: 0 0 0 3px rgba(248, 113, 113, 0.15); animation: shake .4s; }
        .field.invalid .ico { color: #f87171; }
        .field-msg { display: none; margin-top: 5px; font-size: 12px; color: #fca5a5; }
        .field-msg.on { display: block; }
        @keyframes shake { 20%, 60% { transform: translateX(-6px); } 40%, 80% { transform: translateX(6px); } }

        button[type="submit"] {
            position: relative; overflow: hidden; width: 100%; margin-top: 20px; padding: 12px; font-size: 15px; font-weight: 600; font-family: inherit; cursor: pointer;
            background: linear-gradient(135deg, var(--btn), var(--btn-hover)); color: #eafffb;
            border: 1px solid var(--line-strong); border-radius: 12px;
            translate: var(--tx, 0px) var(--ty, 0px); transition: transform .1s, translate .18s ease-out, opacity .2s;
        }
        button[type="submit"]:active { transform: scale(.985); }
        button[type="submit"].loading { pointer-events: none; opacity: .85; color: transparent; }
        button[type="submit"].loading::after { content: ""; position: absolute; left: 50%; top: 50%; width: 18px; height: 18px; margin: -9px 0 0 -9px;
                                               border: 2px solid rgba(234, 255, 251, .35); border-top-color: #eafffb; border-radius: 50%; animation: spin .7s linear infinite; }
        @keyframes spin { to { transform: rotate(360deg); } }
        .ripple { position: absolute; border-radius: 50%; background: rgba(234, 255, 251, 0.35); transform: scale(0); animation: ripple .6s ease-out forwards; pointer-events: none; }
        @keyframes ripple { to { transform: scale(1); opacity: 0; } }

        .offline { display: none; margin-bottom: 8px; padding: 8px 12px; border-radius: 12px; font-size: 13px; background: rgba(250, 204, 21, 0.12); border: 1px solid rgba(250, 204, 21, 0.4); color: #fde68a; }
        .offline.on { display: block; }

        .login-link { text-align: center; margin-top: 18px; font-size: 13px; color: var(--muted); }
        .login-link a { color: var(--accent); text-decoration: none; }
        .login-link a:hover { text-decoration: underline; }

        /* staggered entrance (logo stays still) */
        .box > h2, .box > .sub, .box form > *, .box > .login-link { animation: fadeUp .5s cubic-bezier(.2, .8, .2, 1) both; }
        .box > .sub { animation-delay: .1s; }
        .box form > *:nth-child(1) { animation-delay: .16s; } .box form > *:nth-child(2) { animation-delay: .22s; }
        .box form > *:nth-child(3) { animation-delay: .28s; } .box form > *:nth-child(n+4) { animation-delay: .34s; }
        .box > .login-link { animation-delay: .42s; }
        @keyframes fadeUp { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }

        @media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation: none !important; transition: none !important; } }

        /* ---- shared with login.php ---- */
        input[type="password"] {
            width: 100%; padding: 11px 44px 11px 38px; font-size: 14px; font-family: inherit;
            background: rgba(255, 255, 255, 0.05); color: var(--text);
            border: 1px solid var(--line-strong); border-radius: 12px; outline: none; transition: .15s;
        }
        .error { background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.40); color: #fca5a5; padding: 9px 12px; border-radius: 12px; font-size: 13px; margin: 10px 0 4px; animation: shake .4s; }
        .error div + div { margin-top: 4px; }
        .sub strong { color: var(--gold); font-weight: 600; }

        /* ---- password eye toggle + live rule checklist ---- */
        .pw-wrap input { padding-right: 44px; }
        .pw-toggle { position: absolute; right: 6px; top: 50%; transform: translateY(-50%); background: none; border: none; cursor: pointer;
                     font-size: 18px; padding: 4px 8px; line-height: 1; color: var(--text); opacity: .55; transition: .15s; }
        .pw-toggle:hover { opacity: .85; }
        .pw-toggle.active { opacity: 1; }
        .caps { display: none; margin-top: 6px; font-size: 12px; color: #fde047; }
        .caps.on { display: block; }
        .rules { list-style: none; margin: 8px 0 0; padding: 0; display: grid; grid-template-columns: 1fr 1fr; gap: 4px 12px; font-size: 12px; color: var(--muted); }
        .rules li::before { content: "○"; display: inline-block; width: 16px; color: var(--muted); }
        .rules li.ok { color: #86efac; }
        .rules li.ok::before { content: "✓"; color: #86efac; }
        .match { display: none; margin-top: 6px; font-size: 12px; }
        .match.on { display: block; }
        .match.good { color: #86efac; } .match.bad { color: #fca5a5; }
        .box form > .match, .box form > .caps { animation: none; }   /* appear instantly while typing */
    </style>
</head>
<body>
    <canvas id="bg"></canvas>
    <div class="aurora"></div>
    <div class="orb o1"></div><div class="orb o2"></div><div class="orb o3"></div>

    <div class="box" id="box">
        <span class="logo-stamp" role="img" aria-label="Logo"></span>
        <h2 class="wave" aria-label="Set New Password"><span>S</span><span>e</span><span>t</span><span>&nbsp;</span><span>N</span><span>e</span><span>w</span><span>&nbsp;</span><span>P</span><span>a</span><span>s</span><span>s</span><span>w</span><span>o</span><span>r</span><span>d</span></h2>
        <p class="sub">Code verified. Choose a new password for <strong><?= htmlspecialchars($workId) ?></strong>.</p>
        <div class="offline" id="offlineMsg">📡 You are offline. Check your connection before saving.</div>

        <?php if (!empty($err)): ?>
            <div class="error">
                <?php foreach ($err as $e): ?>
                    <div>⚠ <?= htmlspecialchars($e) ?></div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>

        <form method="POST">
            <label for="password">New password</label>
            <div class="field pw-wrap">
                <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="10" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                <input type="password" name="password" id="password" placeholder="Enter new password" autocomplete="new-password" maxlength="72" required autofocus>
                <button type="button" class="pw-toggle" data-target="password" aria-label="Show password">👁</button>
            </div>
            <div class="caps" id="capsMsg">⇪ Caps Lock is on</div>
            <ul class="rules" id="rules">
                <li data-rule="len">8+ characters</li>
                <li data-rule="up">Uppercase letter</li>
                <li data-rule="low">Lowercase letter</li>
                <li data-rule="sym">Symbol (! @ # $ %)</li>
            </ul>

            <label for="confirm">Confirm new password</label>
            <div class="field pw-wrap">
                <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="10" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                <input type="password" name="confirm" id="confirm" placeholder="Re-enter new password" autocomplete="new-password" maxlength="72" required>
                <button type="button" class="pw-toggle" data-target="confirm" aria-label="Show password">👁</button>
            </div>
            <div class="match" id="matchMsg"></div>

            <button type="submit">Save Password</button>
        </form>

        <div class="login-link"><a href="login.php">&larr; Back to Login</a></div>
    </div>

<script>
(function () {
    var box = document.getElementById('box');
    var form = box.querySelector('form');
    var sbtn = form.querySelector('button[type="submit"]');
    var reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    // mouse light across the card
    box.addEventListener('mousemove', function (e) {
        var r = box.getBoundingClientRect();
        box.style.setProperty('--mx', (e.clientX - r.left) + 'px');
        box.style.setProperty('--my', (e.clientY - r.top) + 'px');
    });

    // button ripple
    sbtn.addEventListener('click', function (e) {
        var r = sbtn.getBoundingClientRect(), d = Math.max(r.width, r.height) * 2;
        var span = document.createElement('span');
        span.className = 'ripple';
        span.style.cssText = 'width:' + d + 'px;height:' + d + 'px;left:' + (e.clientX - r.left - d / 2) + 'px;top:' + (e.clientY - r.top - d / 2) + 'px';
        sbtn.appendChild(span);
        setTimeout(function () { span.remove(); }, 650);
    });
    window.addEventListener('pageshow', function () { sbtn.classList.remove('loading'); });

    // offline notice
    var offMsg = document.getElementById('offlineMsg');
    function net() { offMsg.classList.toggle('on', !navigator.onLine); }
    window.addEventListener('online', net); window.addEventListener('offline', net); net();

    if (!reduce) {
        // gentle 3D tilt of the card
        box.classList.add('tilt');
        document.addEventListener('mousemove', function (e) {
            var x = (e.clientX / window.innerWidth - 0.5), y = (e.clientY / window.innerHeight - 0.5);
            box.style.transform = 'perspective(900px) rotateY(' + (x * 5) + 'deg) rotateX(' + (-y * 5) + 'deg)';
        });
        document.addEventListener('mouseleave', function () { box.style.transform = ''; });
    }

    // eye toggle
    document.querySelectorAll('.pw-toggle').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var input = document.getElementById(btn.dataset.target);
            var show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            btn.classList.toggle('active', show);
            btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
        });
    });

    // live checklist: the same four rules reset_password.php checks on the server
    var pw = document.getElementById('password'), cf = document.getElementById('confirm');
    var tests = {
        len: function (v) { return v.length >= 8; },
        up:  function (v) { return /[A-Z]/.test(v); },
        low: function (v) { return /[a-z]/.test(v); },
        sym: function (v) { return /[^A-Za-z0-9\s]/.test(v); }
    };
    var items = document.querySelectorAll('#rules li'), matchMsg = document.getElementById('matchMsg');
    function check() {
        items.forEach(function (li) { li.classList.toggle('ok', tests[li.dataset.rule](pw.value)); });
        if (cf.value === '') { matchMsg.className = 'match'; return; }
        var same = cf.value === pw.value;
        matchMsg.className = 'match on ' + (same ? 'good' : 'bad');
        matchMsg.textContent = same ? '✓ Passwords match' : '✗ Passwords do not match';
    }
    pw.addEventListener('input', check); cf.addEventListener('input', check); check();

    // Caps Lock warning
    var caps = document.getElementById('capsMsg');
    [pw, cf].forEach(function (el) {
        el.addEventListener('keyup', function (e) { if (e.getModifierState) caps.classList.toggle('on', e.getModifierState('CapsLock')); });
        el.addEventListener('blur', function () { caps.classList.remove('on'); });
    });

    form.addEventListener('submit', function () { sbtn.classList.add('loading'); });

    // livelier particle background: twinkling teal + gold dots, mouse push, click bursts, shooting stars
    (function () {
        var cv = document.getElementById('bg');
        if (reduce || !cv.getContext) return;
        var ctx = cv.getContext('2d'), W, H, pts = [], stars = [], mouse = { x: -999, y: -999 }, t = 0;
        function mk() {
            var gold = Math.random() < 0.25;
            return { x: Math.random() * W, y: Math.random() * H, vx: (Math.random() - .5) * .7, vy: (Math.random() - .5) * .7,
                     r: 1 + Math.random() * 1.8, gold: gold, ph: Math.random() * 6.283, sp: .02 + Math.random() * .04 };
        }
        function size() {
            var dpr = window.devicePixelRatio || 1;
            W = window.innerWidth; H = window.innerHeight;
            cv.width = W * dpr; cv.height = H * dpr;
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
            var n = Math.min(120, Math.round(W * H / 13000));
            var normal = pts.filter(function (q) { return q.life === undefined; });
            var bursts = pts.filter(function (q) { return q.life !== undefined; });
            while (normal.length < n) normal.push(mk());
            normal.length = Math.min(normal.length, n);
            pts = normal.concat(bursts);
        }
        window.addEventListener('resize', size); size();
        window.addEventListener('mousemove', function (e) { mouse.x = e.clientX; mouse.y = e.clientY; });
        window.addEventListener('mouseout', function () { mouse.x = mouse.y = -999; });
        // click on the background: dots burst outwards from that point
        window.addEventListener('click', function (e) {
            if (box.contains(e.target)) return;
            for (var i = 0; i < 14; i++) {
                var a = Math.random() * 6.283, v = 1.5 + Math.random() * 2.6;
                pts.push({ x: e.clientX, y: e.clientY, vx: Math.cos(a) * v, vy: Math.sin(a) * v, r: 1.6 + Math.random() * 1.6, gold: Math.random() < .5, ph: 0, sp: 0, life: 110 });
            }
        });
        function shoot() {   // an occasional shooting star
            if (stars.length < 2) stars.push({ x: Math.random() * W * .8, y: Math.random() * H * .4, vx: 7 + Math.random() * 4, vy: 3 + Math.random() * 3, life: 55 });
            setTimeout(shoot, 2500 + Math.random() * 4000);
        }
        setTimeout(shoot, 1500);

        function frame() {
            ctx.clearRect(0, 0, W, H); t++;
            for (var i = 0; i < pts.length; i++) {
                var p = pts[i];
                p.x += p.vx; p.y += p.vy;
                if (p.life !== undefined) {   // burst dot: slow down, then fade out
                    p.vx *= .97; p.vy *= .97;
                    if (--p.life <= 0) { pts.splice(i, 1); i--; continue; }
                }
                if (p.x < 0 || p.x > W) p.vx *= -1;
                if (p.y < 0 || p.y > H) p.vy *= -1;

                // the cursor gently pushes nearby dots away
                var mx = p.x - mouse.x, my = p.y - mouse.y, md = mx * mx + my * my;
                if (md < 14000 && md > 1) { var f = (1 - md / 14000) * .9, dd = Math.sqrt(md); p.x += mx / dd * f * 2.2; p.y += my / dd * f * 2.2; }

                // twinkle
                var tw = p.sp ? .55 + .45 * Math.sin(t * p.sp + p.ph) : Math.min(1, p.life / 40);
                var col = p.gold ? '232, 194, 122' : '94, 234, 212';
                ctx.fillStyle = 'rgba(' + col + ',' + (0.85 * tw) + ')';
                ctx.shadowColor = 'rgba(' + col + ',.9)'; ctx.shadowBlur = 8;
                ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, 6.283); ctx.fill();
                ctx.shadowBlur = 0;

                for (var j = i + 1; j < pts.length; j++) {
                    var q = pts[j], dx = p.x - q.x, dy = p.y - q.y, d = dx * dx + dy * dy;
                    if (d < 19000) {
                        ctx.strokeStyle = 'rgba(94, 234, 212,' + (0.26 * (1 - d / 19000)) + ')';
                        ctx.lineWidth = 1;
                        ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(q.x, q.y); ctx.stroke();
                    }
                }
                if (md < 32000) {   // gold lines from nearby dots to the cursor
                    ctx.strokeStyle = 'rgba(232, 194, 122,' + (0.5 * (1 - md / 32000)) + ')';
                    ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke();
                }
            }
            for (var k = stars.length - 1; k >= 0; k--) {
                var st = stars[k];
                st.x += st.vx; st.y += st.vy;
                if (--st.life <= 0) { stars.splice(k, 1); continue; }
                var g = ctx.createLinearGradient(st.x, st.y, st.x - st.vx * 9, st.y - st.vy * 9);
                g.addColorStop(0, 'rgba(240, 255, 252,' + Math.min(1, st.life / 25) + ')'); g.addColorStop(1, 'rgba(94, 234, 212, 0)');
                ctx.strokeStyle = g; ctx.lineWidth = 1.8;
                ctx.beginPath(); ctx.moveTo(st.x, st.y); ctx.lineTo(st.x - st.vx * 9, st.y - st.vy * 9); ctx.stroke();
            }
            requestAnimationFrame(frame);
        }
        frame();
    })();

    pw.focus();
})();
</script>
</body>
</html>