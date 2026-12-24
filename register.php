<?php
include 'conn.php';

$err = [];
$old = ["department_id" => "", "full_name" => "", "email" => ""];
$generatedWorkId = null;

// only departments that have a prefix set can be registered into
// exclude the ADMIN department — admin is not self-registerable
$deptResult = $conn->query("SELECT id, name, prefix FROM departments WHERE prefix IS NOT NULL AND prefix != '' AND name != 'Administration' ORDER BY name ASC");
$departments = $deptResult ? $deptResult->fetch_all(MYSQLI_ASSOC) : [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $departmentId = (int)($_POST['department_id'] ?? 0);
    $password = $_POST['password'] ?? '';
    $fullName = strtoupper(trim($_POST['full_name'] ?? ''));
    $email = strtolower(trim($_POST['email'] ?? ''));
    $old = ["department_id" => $departmentId, "full_name" => $fullName, "email" => $email];

    if (empty($fullName)) {
        $err[] = "Name is required.";
    }
    if ($departmentId <= 0) {
        $err[] = "Please select your department.";
    }

    // ---- email must be valid AND not already used ----
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $err[] = "A valid email is required.";
    } else {
        $stmt = $conn->prepare("SELECT 1 FROM users WHERE email = ? LIMIT 1");
        $stmt->bind_param('s', $email);
        $stmt->execute();
        $emailTaken = $stmt->get_result()->num_rows > 0;
        $stmt->close();
        if ($emailTaken) {
            $err[] = "This email is already registered. Please use a different email.";
        }
    }

    // ---- password rules ----
    if ($password === '') {
        $err[] = "Password is required.";
    } else {
        if (strlen($password) < 8) {
            $err[] = "Password must be at least 8 characters.";
        }
        if (strlen($password) > 72) {
            $err[] = "Password must be 72 characters or fewer.";
        }
        if (!preg_match('/[A-Z]/', $password)) {
            $err[] = "Password must contain at least one uppercase letter.";
        }
        if (!preg_match('/[a-z]/', $password)) {
            $err[] = "Password must contain at least one lowercase letter.";
        }
        if (!preg_match('/[^A-Za-z0-9\s]/', $password)) {
            $err[] = "Password must contain at least one symbol (e.g. ! @ # $ %).";
        }
    }

    if (empty($err)) {
        // confirm department + get its prefix
        $stmt = $conn->prepare("SELECT name, prefix FROM departments WHERE id = ?");
        $stmt->bind_param('i', $departmentId);
        $stmt->execute();
        $dept = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        if (!$dept) {
            $err[] = "Invalid department selected.";
        } elseif ($dept['name'] === 'Administration') {
            // server-side block in case someone POSTs department_id directly (bypassing the dropdown)
            $err[] = "Invalid department selected.";
        } else {
            // CHANGED: force the prefix to uppercase so the Work ID is always uppercase
            $prefix = strtoupper(trim($dept['prefix']));

            // find the highest existing number for this department's prefix
            $stmt = $conn->prepare("SELECT work_id FROM users WHERE department_id = ?");
            $stmt->bind_param('i', $departmentId);
            $stmt->execute();
            $existing = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
            $stmt->close();

            $max = 0;
            foreach ($existing as $row) {
                // CHANGED: 'i' flag so old lowercase IDs are still counted
                if (preg_match('/^' . preg_quote($prefix, '/') . '(\d+)$/i', $row['work_id'], $m)) {
                    $max = max($max, (int)$m[1]);
                }
            }
            $workId = strtoupper($prefix . ($max + 1));   // CHANGED: strtoupper

            // safety net in case of a race condition — bump until free
            $checkStmt = $conn->prepare("SELECT id FROM users WHERE work_id = ?");
            while (true) {
                $checkStmt->bind_param('s', $workId);
                $checkStmt->execute();
                if ($checkStmt->get_result()->fetch_assoc() === null) {
                    break;
                }
                $max++;
                $workId = strtoupper($prefix . ($max + 1));   // CHANGED: strtoupper
            }
            $checkStmt->close();

            $hashedPassword = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);

            $stmt = $conn->prepare("INSERT INTO users (work_id, password, department_id, full_name, email) VALUES (?, ?, ?, ?, ?)");
            $stmt->bind_param('ssiss', $workId, $hashedPassword, $departmentId, $fullName, $email);
            $stmt->execute();
            $stmt->close();

            $generatedWorkId = $workId;
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Register</title>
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

        /* lively background */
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
            position: relative; z-index: 1; width: 100%; max-width: 420px; padding: 30px 32px 26px;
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
        h2 { text-align: center; margin: 0 0 18px; font-size: 22px; font-weight: 600; color: var(--text); }
        .wave span { display: inline-block; transition: transform .25s cubic-bezier(.3, 1.7, .5, 1), color .2s; cursor: default; }
        .wave span:hover { transform: translateY(-7px); color: var(--accent); }

        .grp { margin-top: 12px; }
        label { display: block; margin-bottom: 6px; font-size: 13px; color: var(--muted); transition: color .15s; }
        .grp:focus-within > label { color: var(--accent); }
        .field { position: relative; }
        .field .ico { position: absolute; left: 12px; top: 50%; transform: translateY(-50%); width: 17px; height: 17px; color: var(--muted); pointer-events: none; transition: color .15s; }
        .field:focus-within .ico { color: var(--accent); }
        input, select {
            width: 100%; padding: 11px 38px 11px 38px; font-size: 14px; font-family: inherit;
            background: rgba(255, 255, 255, 0.05); color: var(--text);
            border: 1px solid var(--line-strong); border-radius: 12px; outline: none; transition: .15s;
        }
        select { appearance: none; -webkit-appearance: none; cursor: pointer; }
        .field.sel::after { content: "▾"; position: absolute; right: 14px; top: 50%; transform: translateY(-50%); color: var(--muted); pointer-events: none; }
        input::placeholder { color: rgba(143, 167, 166, 0.7); }
        input:focus, select:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(94, 234, 212, 0.12); background-color: rgba(255, 255, 255, 0.07); }
        select option { background: #0c2224; color: var(--text); }
        input:-webkit-autofill { -webkit-box-shadow: 0 0 0 100px #12353a inset; -webkit-text-fill-color: var(--text); }
        #full_name { text-transform: uppercase; }
        #full_name::placeholder { text-transform: none; }

        .field.invalid input, .field.invalid select { border-color: #f87171; box-shadow: 0 0 0 3px rgba(248, 113, 113, 0.15); animation: shake .4s; }
        .field.invalid .ico { color: #f87171; }
        .field-msg { display: none; margin-top: 5px; font-size: 12px; color: #fca5a5; }
        .field-msg.on { display: block; }
        .prefix-hint { display: none; margin-top: 6px; font-size: 12px; color: var(--muted); }
        .prefix-hint.on { display: block; animation: fadeUp .3s both; }
        .prefix-hint b { color: #f3dca6; letter-spacing: .5px; }
        @keyframes shake { 20%, 60% { transform: translateX(-6px); } 40%, 80% { transform: translateX(6px); } }

        /* password eye toggle */
        .pw-wrap input { padding-right: 44px; }
        .pw-toggle { position: absolute; right: 6px; top: 50%; transform: translateY(-50%); width: auto; background: none; border: none; cursor: pointer; font-size: 18px; padding: 4px 8px; line-height: 1; color: var(--text); opacity: .55; transition: .15s; }
        .pw-toggle:hover { opacity: .85; }
        .pw-toggle.active { opacity: 1; }

        /* live password strength + rule checklist */
        .meter { display: flex; gap: 5px; margin-top: 9px; }
        .meter i { flex: 1; height: 4px; border-radius: 4px; background: rgba(255, 255, 255, 0.10); transition: background .25s; }
        .meter[data-s="1"] i:nth-child(-n+1) { background: #ef4444; }
        .meter[data-s="2"] i:nth-child(-n+2) { background: #f59e0b; }
        .meter[data-s="3"] i:nth-child(-n+3) { background: #eab308; }
        .meter[data-s="4"] i { background: #22c55e; }
        .rules { list-style: none; margin: 8px 0 0; padding: 0; display: grid; grid-template-columns: 1fr 1fr; gap: 4px 10px; font-size: 12px; color: var(--muted); }
        .rules li { transition: color .2s; }
        .rules li::before { content: "○"; display: inline-block; width: 16px; transition: transform .2s; }
        .rules li.pass { color: #86efac; }
        .rules li.pass::before { content: "✓"; transform: scale(1.15); }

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

        .error { background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.40); color: #fca5a5; padding: 9px 12px; border-radius: 12px; margin-bottom: 8px; font-size: 13px; animation: shake .4s; }
        .success { background: rgba(34, 197, 94, 0.12); border: 1px solid rgba(34, 197, 94, 0.40); color: #86efac; padding: 18px 16px; border-radius: 14px; margin-bottom: 16px; font-size: 14px; text-align: center; animation: pop .5s cubic-bezier(.3, 1.5, .5, 1) both; }
        .success strong { font-size: 26px; display: block; margin: 8px 0; color: #f3dca6; letter-spacing: 2px; }
        @keyframes pop { from { opacity: 0; transform: scale(.85); } to { opacity: 1; transform: none; } }
        .copy-btn { display: inline-block; margin: 4px 0 8px; padding: 6px 14px; font-size: 13px; font-family: inherit; cursor: pointer; color: #eafffb;
                    background: rgba(255, 255, 255, 0.06); border: 1px solid var(--line-strong); border-radius: 10px; }
        .copy-btn.done { color: #86efac; border-color: rgba(34, 197, 94, 0.5); }
        .offline { display: none; margin-bottom: 8px; padding: 8px 12px; border-radius: 12px; font-size: 13px; background: rgba(250, 204, 21, 0.12); border: 1px solid rgba(250, 204, 21, 0.4); color: #fde68a; }
        .offline.on { display: block; }

        .login-link { text-align: center; margin-top: 16px; font-size: 13px; color: var(--muted); }
        .login-link a { color: var(--accent); text-decoration: none; }
        .login-link a:hover { text-decoration: underline; }

        /* staggered entrance (logo stays still) */
        .box > h2, .box form > *, .box > .login-link { animation: fadeUp .5s cubic-bezier(.2, .8, .2, 1) both; }
        .box form > *:nth-child(1) { animation-delay: .10s; } .box form > *:nth-child(2) { animation-delay: .16s; }
        .box form > *:nth-child(3) { animation-delay: .22s; } .box form > *:nth-child(4) { animation-delay: .28s; }
        .box form > *:nth-child(n+5) { animation-delay: .34s; }
        .box > .login-link { animation-delay: .42s; }
        @keyframes fadeUp { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }

        @media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation: none !important; transition: none !important; } }
    </style>
</head>
<body>
    <canvas id="bg"></canvas>
    <div class="aurora"></div>
    <div class="orb o1"></div><div class="orb o2"></div><div class="orb o3"></div>

    <div class="box" id="box">
        <span class="logo-stamp" role="img" aria-label="Logo"></span>
        <h2 class="wave" aria-label="Register"><span>R</span><span>e</span><span>g</span><span>i</span><span>s</span><span>t</span><span>e</span><span>r</span></h2>
        <div class="offline" id="offlineMsg">📡 You are offline. Check your connection before registering.</div>

        <?php if ($generatedWorkId): ?>
            <div class="success" id="successBox">
                Registration successful. Your Work ID is:
                <strong id="newWorkId"><?= htmlspecialchars($generatedWorkId) ?></strong>
                <button type="button" class="copy-btn" id="copyBtn">📋 Copy Work ID</button><br>
                Use this to log in.
            </div>
            <div class="login-link">
                <a href="login.php">Go to Login</a>
            </div>
        <?php else: ?>

            <?php if (!empty($err)): ?>
                <div class="error">
                    <?php foreach ($err as $e): ?>
                        <div>⚠ <?= htmlspecialchars($e) ?></div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>

            <form method="POST" id="regForm" novalidate>
                <div class="grp">
                    <label for="full_name">Full Name</label>
                    <div class="field">
                        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4.4 3.6-8 8-8s8 3.6 8 8"/></svg>
                        <input type="text" name="full_name" id="full_name" value="<?= htmlspecialchars($old['full_name']) ?>" placeholder="Enter your full name" autocomplete="name">
                    </div>
                    <div class="field-msg">Please enter your full name.</div>
                </div>

                <div class="grp">
                    <label for="department_id">Department</label>
                    <div class="field sel">
                        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M9 8h2M13 8h2M9 12h2M13 12h2M10 21v-4h4v4"/></svg>
                        <select name="department_id" id="department_id">
                            <option value="">-- Select your department --</option>
                            <?php foreach ($departments as $d): ?>
                                <option value="<?= $d['id'] ?>" data-prefix="<?= htmlspecialchars($d['prefix']) ?>" <?= (string)$old['department_id'] === (string)$d['id'] ? 'selected' : '' ?>>
                                    <?= htmlspecialchars($d['name']) ?> (<?= htmlspecialchars($d['prefix']) ?>)
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="field-msg">Please select your department.</div>
                    <div class="prefix-hint" id="prefixHint">Your Work ID will start with <b id="prefixVal"></b></div>
                </div>

                <div class="grp">
                    <label for="email">Email</label>
                    <div class="field">
                        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/></svg>
                        <input type="text" name="email" id="email" value="<?= htmlspecialchars($old['email']) ?>" placeholder="Enter your email" autocomplete="email" spellcheck="false">
                    </div>
                    <div class="field-msg">Please enter a valid email address.</div>
                </div>

                <div class="grp">
                    <label for="password">Password</label>
                    <!-- eye toggle wrapper -->
                    <div class="pw-wrap field">
                        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>
                        <input type="password" name="password" id="password" placeholder="Enter password" autocomplete="new-password">
                        <button type="button" class="pw-toggle" data-target="password" aria-label="Show password">👁</button>
                    </div>
                    <div class="field-msg">Your password does not meet all the rules below.</div>
                    <div class="meter" id="meter" data-s="0"><i></i><i></i><i></i><i></i></div>
                    <ul class="rules" id="rules">
                        <li data-r="len">8+ characters</li>
                        <li data-r="up">Uppercase letter</li>
                        <li data-r="low">Lowercase letter</li>
                        <li data-r="sym">Symbol (! @ # $ %)</li>
                    </ul>
                </div>

                <button type="submit">Register</button>
            </form>

            <div class="login-link">
                Already have an account? <a href="login.php">Login here</a>
            </div>
        <?php endif; ?>
    </div>

<script>
(function () {
    var box = document.getElementById('box');
    var reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    // mouse light across the card
    box.addEventListener('mousemove', function (e) {
        var r = box.getBoundingClientRect();
        box.style.setProperty('--mx', (e.clientX - r.left) + 'px');
        box.style.setProperty('--my', (e.clientY - r.top) + 'px');
    });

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

    var form = document.getElementById('regForm');
    if (form) {
        var fullName = document.getElementById('full_name'), dept = document.getElementById('department_id'),
            email = document.getElementById('email'), pw = document.getElementById('password'),
            sbtn = form.querySelector('button[type="submit"]');

        function grp(el) { return el.closest('.grp'); }
        function setBad(el, bad) {
            var g = grp(el), f = g.querySelector('.field'), m = g.querySelector('.field-msg');
            if (bad) { f.classList.remove('invalid'); void f.offsetWidth; }
            f.classList.toggle('invalid', bad); m.classList.toggle('on', bad);
        }

        // full name in capitals
        fullName.addEventListener('input', function () {
            var pos = this.selectionStart;
            this.value = this.value.toUpperCase();
            this.setSelectionRange(pos, pos);
        });

        var emailRe = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        function okName()  { return fullName.value.trim().length >= 2; }
        function okDept()  { return dept.value !== ''; }
        function okEmail() { return emailRe.test(email.value.trim()); }

        function rules(v) { return { len: v.length >= 8 && v.length <= 72, up: /[A-Z]/.test(v), low: /[a-z]/.test(v), sym: /[^A-Za-z0-9\s]/.test(v) }; }
        function pwScore() { var r = rules(pw.value), n = 0; for (var k in r) if (r[k]) n++; return n; }

        // clear the red error as soon as the user edits a field
        fullName.addEventListener('input', function () { setBad(fullName, false); });
        email.addEventListener('input', function () { setBad(email, false); });

        // department: show which prefix the Work ID will start with
        var hint = document.getElementById('prefixHint'), hintVal = document.getElementById('prefixVal');
        function deptChanged() {
            var opt = dept.options[dept.selectedIndex];
            var pre = opt && opt.dataset ? opt.dataset.prefix : '';
            if (pre) { hintVal.textContent = pre.toUpperCase() + ' + number'; hint.classList.add('on'); } else { hint.classList.remove('on'); }
            setBad(dept, false);
        }
        dept.addEventListener('change', deptChanged);

        // live password rules + strength bar
        var meter = document.getElementById('meter'), items = document.querySelectorAll('#rules li');
        function pwChanged() {
            var r = rules(pw.value);
            items.forEach(function (li) { li.classList.toggle('pass', !!r[li.dataset.r]); });
            meter.dataset.s = pw.value ? pwScore() : 0;
            setBad(pw, false);
        }
        pw.addEventListener('input', pwChanged);

        // initial state (values kept after a server error)
        deptChanged(); pwChanged();

        // check everything before sending (the server still checks too)
        form.addEventListener('submit', function (e) {
            var bad = [];
            if (!okName())  bad.push(fullName);
            if (!okDept())  bad.push(dept);
            if (!okEmail()) bad.push(email);
            if (pwScore() < 4) bad.push(pw);
            [fullName, dept, email, pw].forEach(function (el) { setBad(el, bad.indexOf(el) !== -1); });
            if (bad.length) { e.preventDefault(); bad[0].focus(); return; }
            sbtn.classList.add('loading');
        });
        window.addEventListener('pageshow', function () { sbtn.classList.remove('loading'); });

        // button ripple
        sbtn.addEventListener('click', function (e) {
            var r = sbtn.getBoundingClientRect(), d = Math.max(r.width, r.height) * 2;
            var span = document.createElement('span');
            span.className = 'ripple';
            span.style.cssText = 'width:' + d + 'px;height:' + d + 'px;left:' + (e.clientX - r.left - d / 2) + 'px;top:' + (e.clientY - r.top - d / 2) + 'px';
            sbtn.appendChild(span);
            setTimeout(function () { span.remove(); }, 650);
        });

        // button leans toward the cursor when it is close
        if (!reduce && window.matchMedia('(hover: hover) and (pointer: fine)').matches) {
            document.addEventListener('mousemove', function (e) {
                var r = sbtn.getBoundingClientRect(), dx = e.clientX - (r.left + r.width / 2), dy = e.clientY - (r.top + r.height / 2);
                var near = Math.abs(dx) < r.width / 2 + 40 && Math.abs(dy) < r.height / 2 + 40;
                sbtn.style.setProperty('--tx', near ? Math.max(-7, Math.min(7, dx * 0.07)) + 'px' : '0px');
                sbtn.style.setProperty('--ty', near ? Math.max(-4, Math.min(4, dy * 0.12)) + 'px' : '0px');
            });
        }

        // password eye toggle (eye icon never changes, only the "active" class)
        document.querySelectorAll('.pw-toggle').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var input = document.getElementById(btn.dataset.target);
                var show = input.type === 'password';
                input.type = show ? 'text' : 'password';
                btn.classList.toggle('active', show);
                btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
            });
        });

        fullName.focus();
    }

    // success screen: copy button + confetti burst from the card
    var copyBtn = document.getElementById('copyBtn');
    if (copyBtn) {
        copyBtn.addEventListener('click', function () {
            var txt = document.getElementById('newWorkId').textContent.trim();
            function done() { copyBtn.textContent = '✓ Copied'; copyBtn.classList.add('done'); setTimeout(function () { copyBtn.textContent = '📋 Copy Work ID'; copyBtn.classList.remove('done'); }, 1800); }
            if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).then(done, function () {});
        });
        setTimeout(function () {
            var r = document.getElementById('successBox').getBoundingClientRect();
            if (window.regBurst) window.regBurst(r.left + r.width / 2, r.top + r.height / 2);
        }, 400);
    }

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
        window.regBurst = function (x, y) {   // confetti-style burst (used on successful registration)
            for (var i = 0; i < 40; i++) {
                var a = Math.random() * 6.283, v = 2 + Math.random() * 4.5;
                pts.push({ x: x, y: y, vx: Math.cos(a) * v, vy: Math.sin(a) * v, r: 1.8 + Math.random() * 1.8, gold: Math.random() < .6, ph: 0, sp: 0, life: 130 });
            }
        };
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

})();
</script>
</body>
</html>