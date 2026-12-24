<?php
session_start();
include 'conn.php';

// ---- password check: bcrypt + legacy sha256. Returns [passwordOk, needsUpgrade] ----
function checkPassword(?array $user, string $password): array {
    if (!$user) return [false, false];
    $stored = $user['password'];
    if (substr($stored, 0, 4) === '$2y$') {
        $ok = password_verify($password, $stored);
        return [$ok, $ok && password_needs_rehash($stored, PASSWORD_BCRYPT, ['cost' => 12])];
    }
    $ok = hash_equals($stored, hash('sha256', $password));
    return [$ok, $ok];   // legacy sha256 that matched -> upgrade to bcrypt
}

// ---- one failed attempt AFTER the CAPTCHA was shown (CAPTCHA wrong OR password wrong).
//      captcha_fail_count = failures since the CAPTCHA appeared. 3 of them -> lock (ADMIN1 is never locked).
//      Returns true if this failure locked the account. ----
function countFailureAfterCaptcha(mysqli $conn, array $user): bool {
    $s = $conn->prepare("UPDATE users SET captcha_fail_count = captcha_fail_count + 1 WHERE work_id = ?");
    $s->bind_param('s', $user['work_id']);
    $s->execute();
    $s->close();

    $s = $conn->prepare("UPDATE users SET is_locked = 1, locked_at = NOW()
                         WHERE work_id = ? AND captcha_fail_count >= 3
                           AND is_locked = 0 AND work_id <> 'ADMIN1'");
    $s->bind_param('s', $user['work_id']);
    $s->execute();
    $locked = $s->affected_rows > 0;
    $s->close();

    if ($locked) {
        logAction($user['work_id'], '-', 'ACCOUNT_LOCKED', 'LOCKED');
    }
    return $locked;
}

// ---- detailed ACTION for the admin audit log, e.g. "CAPTCHA FAILED, PASSWORD CORRECT" (status column stays SUCCESS / FAILED) ----
function loginAction(bool $captchaOk, bool $pwOk): string {
    return 'CAPTCHA ' . ($captchaOk ? 'PASSED' : 'FAILED')
         . ', PASSWORD ' . ($pwOk ? 'CORRECT' : 'WRONG');
}

// ---- ADMIN1 cooldown: ADMIN1 is never locked, so a failed CAPTCHA pauses its login for 3 minutes instead ----
const ADMIN_COOLDOWN_SECONDS = 180;   // 3 minutes

// seconds left in the cooldown (0 = none). Uses the database clock, so PHP/MariaDB time zones can't disagree.
function adminCooldownLeft(mysqli $conn, string $workId): int {
    $s = $conn->prepare("SELECT GREATEST(TIMESTAMPDIFF(SECOND, NOW(), cooldown_until), 0) AS secs FROM users WHERE work_id = ?");
    $s->bind_param('s', $workId);
    $s->execute();
    $row = $s->get_result()->fetch_assoc();
    $s->close();
    return (int)($row['secs'] ?? 0);
}

function startAdminCooldown(mysqli $conn, string $workId): void {
    $secs = ADMIN_COOLDOWN_SECONDS;
    $s = $conn->prepare("UPDATE users SET cooldown_until = NOW() + INTERVAL ? SECOND WHERE work_id = ?");
    $s->bind_param('is', $secs, $workId);
    $s->execute();
    $s->close();
    logAction($workId, '-', 'ADMIN_COOLDOWN', 'COOLDOWN');
}

// errors / notice from previous POST
$err = $_SESSION['login_errors'] ?? [];
unset($_SESSION['login_errors']);
$notice = $_SESSION['login_notice'] ?? '';
unset($_SESSION['login_notice']);

// prefill Work ID after a redirect
$prefill = $_SESSION['login_workid'] ?? '';
unset($_SESSION['login_workid']);

// seconds left in an ADMIN1 cooldown, for the countdown on the page
$cooldown = (int)($_SESSION['login_cooldown'] ?? 0);
unset($_SESSION['login_cooldown']);

// CAPTCHA display flag (set when this work_id has 3+ failed logins in the DB)
$showCaptcha = !empty($_SESSION['captcha_required']);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $workId   = strtoupper(trim($_POST['work_id'] ?? ''));
    $password = $_POST['password'] ?? '';
    $errors   = [];
    $proceed  = true;    // false = stop before the password check
    $captchaPassed = false;   // true = this attempt passed the CAPTCHA (used for the detailed log status)

    $user = selectUserByWorkId($workId);   // must return SELECT * (needs is_locked, failed_login_count, captcha_fail_count)
    $_SESSION['login_workid'] = $workId;

    $isLocked     = $user && (int)$user['is_locked'] === 1;
    $needsCaptcha = $user && !$isLocked && (int)$user['failed_login_count'] >= 3;
    $cooldownLeft = ($user && $user['work_id'] === 'ADMIN1') ? adminCooldownLeft($conn, $user['work_id']) : 0;

    if (!$isLocked && !$needsCaptcha) {
        // this work_id needs no CAPTCHA: clear any stale flag left by a previous work_id on this device
        unset($_SESSION['captcha_required'], $_SESSION['puzzle_x']);
    }

    if ($isLocked) {
        // 1. LOCKED: block before anything else, even with the correct password
        unset($_SESSION['captcha_required'], $_SESSION['puzzle_x']);
        $errors[] = "Account locked. Contact the administrator to reactivate it.";
        logAction($workId, '-', 'LOGIN_BLOCKED', 'LOCKED');
        $proceed = false;

    } elseif ($cooldownLeft > 0) {
        // 1b. ADMIN1 COOLDOWN: no CAPTCHA or password check until the cooldown is over
        $proceed = false;
        $_SESSION['captcha_required'] = true;      // the CAPTCHA is still needed afterwards
        $_SESSION['login_cooldown']   = $cooldownLeft;
        $errors[] = "Login is paused after a failed CAPTCHA. Please wait.";
        logAction($workId, '-', 'LOGIN_BLOCKED', 'COOLDOWN');

    } elseif ($needsCaptcha) {
        // 2. CAPTCHA gate for this work_id, on ANY device
        $proceed = false;

        if (!isset($_POST['captcha_x'])) {
            // this device wasn't shown a CAPTCHA yet: show it, no penalty, no password check
            $_SESSION['captcha_required'] = true;
            $errors[] = "Please complete the CAPTCHA to continue.";
        } else {
            $posted = $_POST['captcha_x'];
            $target = $_SESSION['puzzle_x'] ?? null;
            unset($_SESSION['puzzle_x']);   // single use
            $captchaOk = ($posted !== '' && $target !== null && abs((int)$posted - (int)$target) <= 6);

            if ($captchaOk) {
                $proceed = true;          // passed, continue to the password check
                $captchaPassed = true;
            } else {
                $_SESSION['captcha_required'] = true;

                // check the password too, ONLY for the admin audit log (the user still just sees "Incorrect CAPTCHA")
                [$pwOk] = checkPassword($user, $password);
                logAction($workId, '-', loginAction(false, $pwOk), 'FAILED');

                // counts as 1 of the 3 failures allowed after the CAPTCHA appeared
                if (countFailureAfterCaptcha($conn, $user)) {
                    unset($_SESSION['captcha_required']);
                    $errors[] = "Account locked. Contact the administrator to reactivate it.";
                } elseif ($user['work_id'] === 'ADMIN1') {
                    // ADMIN1 is never locked: pause its login for 3 minutes instead
                    startAdminCooldown($conn, $user['work_id']);
                    $_SESSION['login_cooldown'] = ADMIN_COOLDOWN_SECONDS;
                    $errors[] = "Incorrect CAPTCHA. Login is paused for 3 minutes.";
                } else {
                    $errors[] = "Incorrect CAPTCHA. Please try again.";
                }
            }
        }
    }

    // 3. PASSWORD CHECK
    if ($proceed) {
        [$passwordOk, $needsUpgrade] = checkPassword($user, $password);

        if ($passwordOk) {
            // reset BOTH counters
            $s = $conn->prepare("UPDATE users SET failed_login_count = 0, captcha_fail_count = 0, cooldown_until = NULL WHERE work_id = ?");
            $s->bind_param('s', $user['work_id']);
            $s->execute();
            $s->close();
            unset($_SESSION['captcha_required'], $_SESSION['puzzle_x'], $_SESSION['login_workid']);

            // upgrade the stored hash to bcrypt
            if ($needsUpgrade) {
                $newHash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
                $up = $conn->prepare("UPDATE users SET password = ? WHERE work_id = ?");
                $up->bind_param('ss', $newHash, $user['work_id']);
                $up->execute();
                $up->close();
                logAction($user['work_id'], '-', 'PASSWORD_REHASH', 'SUCCESS');
            }

            session_regenerate_id(true);                  // new session ID after login
            $_SESSION['workID'] = $user['work_id'];       // the database value, e.g. ADMIN1
            $_SESSION['login_success'] = true;

            // action "CAPTCHA PASSED, PASSWORD CORRECT" when the CAPTCHA was required, else plain LOGIN
            logAction($user['work_id'], '-', $captchaPassed ? loginAction(true, true) : 'LOGIN', 'SUCCESS');

            $isAdmin = ($user['work_id'] === 'ADMIN1');   // only ADMIN1 goes to the dashboard
            header("Location: " . ($isAdmin ? 'dashboard.php' : 'homepage.php'));
            exit();
        } else {
            // one generic message for wrong Work ID or wrong password
            $errors[] = "Invalid Work ID and password.";

            // action "CAPTCHA PASSED, PASSWORD WRONG" when the CAPTCHA was required, else plain LOGIN
            logAction($workId ?: 'unknown', '-', $captchaPassed ? loginAction(true, false) : 'LOGIN', 'FAILED');

            if ($user) {   // only existing accounts have a DB counter
                $s = $conn->prepare("UPDATE users SET failed_login_count = failed_login_count + 1 WHERE work_id = ?");
                $s->bind_param('s', $user['work_id']);
                $s->execute();
                $s->close();

                $newCount = (int)$user['failed_login_count'] + 1;
                if ($captchaPassed) {
                    // CAPTCHA passed but password wrong: also counts as 1 of the 3 failures after the CAPTCHA
                    if (countFailureAfterCaptcha($conn, $user)) {
                        unset($_SESSION['captcha_required']);
                        $errors = ["Account locked. Contact the administrator to reactivate it."];
                    } elseif ($user['work_id'] === 'ADMIN1') {
                        // ADMIN1 is never locked: a wrong password after the CAPTCHA also pauses login for 3 minutes
                        startAdminCooldown($conn, $user['work_id']);
                        $_SESSION['captcha_required'] = true;
                        $_SESSION['login_cooldown']   = ADMIN_COOLDOWN_SECONDS;
                        $errors[] = "Login is paused for 3 minutes.";
                    } else {
                        $_SESSION['captcha_required'] = true;
                    }
                } elseif ($newCount >= 3) {
                    $_SESSION['captcha_required'] = true;
                    // the 3rd failure is the moment the CAPTCHA becomes required: log it once
                    if ($newCount === 3) {
                        logAction($workId, '-', 'CAPTCHA_SHOW', 'PENDING');
                    }
                }
            }
        }
    }

    // always redirect after POST (PRG pattern), even on failure
    $_SESSION['login_errors'] = $errors;
    header("Location: login.php");
    exit();
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Login</title>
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

        /* slow drifting glow behind the card */
        .orb { position: fixed; border-radius: 50%; filter: blur(70px); pointer-events: none; z-index: 0; opacity: .8; }
        .orb.o1 { width: 420px; height: 420px; left: -80px; top: -60px; background: rgba(45, 212, 191, 0.22); animation: drift1 11s ease-in-out infinite alternate; }
        .orb.o2 { width: 360px; height: 360px; right: -60px; bottom: -80px; background: rgba(232, 194, 122, 0.14); animation: drift2 13s ease-in-out infinite alternate; }
        .orb.o3 { width: 300px; height: 300px; left: 45%; top: 55%; background: rgba(56, 189, 248, 0.14); animation: drift3 15s ease-in-out infinite alternate; }
        .aurora { position: fixed; inset: -20%; z-index: 0; pointer-events: none; opacity: .5;
                  background: conic-gradient(from 0deg at 50% 50%, rgba(45, 212, 191, 0.0), rgba(45, 212, 191, 0.14), rgba(232, 194, 122, 0.08), rgba(56, 189, 248, 0.12), rgba(45, 212, 191, 0.0));
                  filter: blur(60px); animation: auroraSpin 40s linear infinite; }
        @keyframes auroraSpin { to { transform: rotate(360deg); } }
        @keyframes drift3 { to { transform: translate(-220px, -160px) scale(1.3); } }
        @keyframes drift1 { to { transform: translate(160px, 120px) scale(1.15); } }
        @keyframes drift2 { to { transform: translate(-180px, -100px) scale(1.2); } }

        .box {
            position: relative; z-index: 1; width: 100%; max-width: 400px; padding: 30px 32px 26px;
            background: var(--glass-strong); border: 1px solid var(--line); border-radius: 22px;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5);
            backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px);
            animation: rise .6s cubic-bezier(.2, .8, .2, 1) both; overflow: hidden;
        }
        @keyframes rise { from { opacity: 0; transform: translateY(18px) scale(.98); } to { opacity: 1; transform: none; } }
        /* soft light that follows the mouse across the card */
        .box::before { content: ""; position: absolute; inset: 0; pointer-events: none; opacity: 0; transition: opacity .3s;
                       background: radial-gradient(260px circle at var(--mx, 50%) var(--my, 0%), rgba(94, 234, 212, 0.10), transparent 70%); }
        .box:hover::before { opacity: 1; }
        .box > * { position: relative; }

        .logo-stamp { display: block; height: 64px; aspect-ratio: 163 / 240; margin: 0 auto 10px;
                      background: linear-gradient(135deg, #f6e2b0 0%, #d9ae62 38%, #b8893f 60%, #efd08e 100%);
                      -webkit-mask: url('logo.png') center / contain no-repeat; mask: url('logo.png') center / contain no-repeat;
                      filter: drop-shadow(0 -1px 0 rgba(0, 0, 0, 0.65)) drop-shadow(0 1px 0 rgba(255, 255, 255, 0.12)); opacity: 0.92; }
        h2 { text-align: center; margin: 0 0 4px; font-size: 22px; font-weight: 600; color: var(--text); }
        .tagline { text-align: center; margin: 0 0 20px; font-size: 13px; color: var(--muted); }

        label { display: block; margin: 14px 0 6px; font-size: 13px; color: var(--muted); transition: color .15s; }
        .field:focus-within > label, label:has(+ .field:focus-within) { color: var(--accent); }
        .field { position: relative; }
        .field .ico { position: absolute; left: 12px; top: 50%; transform: translateY(-50%); width: 17px; height: 17px; color: var(--muted); pointer-events: none; transition: color .15s; }
        .field:focus-within .ico { color: var(--accent); }
        input[type="text"], input[type="password"] {
            width: 100%; padding: 11px 12px 11px 38px; font-size: 14px; font-family: inherit;
            background: rgba(255, 255, 255, 0.05); color: var(--text);
            border: 1px solid var(--line-strong); border-radius: 12px; outline: none; transition: .15s;
        }
        input::placeholder { color: rgba(143, 167, 166, 0.7); }
        input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(94, 234, 212, 0.12); background: rgba(255, 255, 255, 0.07); }
        input:-webkit-autofill { -webkit-box-shadow: 0 0 0 100px #12353a inset; -webkit-text-fill-color: var(--text); }

        /* show uppercase while typing, but keep placeholder normal */
        #work_id { text-transform: uppercase; }
        #work_id::placeholder { text-transform: none; }

        /* password eye toggle */
        .pw-wrap input { padding-right: 44px; }
        .pw-toggle { position: absolute; right: 6px; top: 50%; transform: translateY(-50%); background: none; border: none; cursor: pointer; font-size: 18px; padding: 4px 8px; line-height: 1; color: var(--text); transition: .15s; }
        .pw-toggle { opacity: 0.55; }
        .pw-toggle:hover { opacity: .85; }
        .pw-toggle.active { opacity: 1; }
        .caps { display: none; margin-top: 6px; font-size: 12px; color: #fde047; }
        .caps.on { display: block; }

        button[type="submit"] {
            position: relative; width: 100%; margin-top: 20px; padding: 12px; font-size: 15px; font-weight: 600; font-family: inherit; cursor: pointer;
            background: linear-gradient(135deg, var(--btn), var(--btn-hover)); color: #eafffb;
            border: 1px solid var(--line-strong); border-radius: 12px; transition: transform .1s;
        }
        button[type="submit"]:active { transform: scale(.985); }
        button[type="submit"].loading { pointer-events: none; opacity: .85; color: transparent; }
        button[type="submit"].loading::after { content: ""; position: absolute; left: 50%; top: 50%; width: 18px; height: 18px; margin: -9px 0 0 -9px;
                                               border: 2px solid rgba(234, 255, 251, .35); border-top-color: #eafffb; border-radius: 50%; animation: spin .7s linear infinite; }
        @keyframes spin { to { transform: rotate(360deg); } }

        .error { background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.40); color: #fca5a5; padding: 9px 12px; border-radius: 12px; font-size: 13px; margin-bottom: 8px; animation: shake .4s; }
        @keyframes shake { 20%, 60% { transform: translateX(-6px); } 40%, 80% { transform: translateX(6px); } }
        .success { background: rgba(34, 197, 94, 0.12); border: 1px solid rgba(34, 197, 94, 0.40); color: #86efac; padding: 9px 12px; border-radius: 12px; font-size: 13px; margin-bottom: 8px; }

        .forgot-link { text-align: right; margin-top: 8px; font-size: 13px; }
        .forgot-link a, .register-link a { color: var(--accent); text-decoration: none; }
        .forgot-link a:hover, .register-link a:hover { text-decoration: underline; }

        /* ---------- slider puzzle captcha ---------- */
        .pz { margin-top: 16px; animation: rise .4s both; }
        .pz-head { width: 296px; max-width: 100%; margin-left: auto; margin-right: auto; display: flex; justify-content: space-between; align-items: center; font-size: 13px; color: var(--muted); margin-bottom: 8px; }
        .pz-refresh { background: none; border: none; color: var(--accent); cursor: pointer; font-size: 13px; padding: 0; font-family: inherit; }
        .pz-refresh:hover { text-decoration: underline; }
        .pz-stage { position: relative; margin: 0 auto; width: 296px; max-width: 100%; height: 150px; border-radius: 12px; overflow: hidden; background: rgba(255, 255, 255, 0.05); box-shadow: 0 0 0 1px var(--line-strong); }
        .pz-stage img { display: block; user-select: none; -webkit-user-drag: none; }
        #pzPiece { position: absolute; left: 0; top: 0; height: 40px; filter: drop-shadow(0 1px 3px rgba(0, 0, 0, 0.5)); }
        .pz-track { position: relative; width: 296px; max-width: 100%; height: 44px; margin: 12px auto 0; background: rgba(255, 255, 255, 0.05); border-radius: 22px; box-shadow: inset 0 0 0 1px var(--line-strong); overflow: hidden; }
        .pz-fill { position: absolute; left: 0; top: 0; bottom: 0; width: 0; background: rgba(94, 234, 212, 0.22); border-radius: 22px; }
        .pz-text { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; font-size: 13px; color: var(--muted); pointer-events: none; }
        .pz-handle { position: absolute; left: 0; top: 0; width: 44px; height: 44px; border-radius: 50%; background: linear-gradient(135deg, var(--btn), var(--btn-hover)); border: 1px solid var(--line-strong);
                     box-shadow: 0 2px 8px rgba(0, 0, 0, 0.4); display: flex; align-items: center; justify-content: center; color: #eafffb; font-size: 18px; cursor: grab; touch-action: none; user-select: none; }
        .pz-handle:active { cursor: grabbing; }

        .register-link { text-align: center; font-size: 13px; color: var(--muted); margin-top: 18px; }

        /* particle network canvas */
        #bg { position: fixed; inset: 0; width: 100%; height: 100%; z-index: 0; pointer-events: none; }

        /* card tilt */
        .box.tilt { transition: transform .12s ease-out; will-change: transform; }

        /* button ripple */
        button[type="submit"] { overflow: hidden; }
        .ripple { position: absolute; border-radius: 50%; background: rgba(234, 255, 251, 0.35); transform: scale(0); animation: ripple .6s ease-out forwards; pointer-events: none; }
        @keyframes ripple { to { transform: scale(1); opacity: 0; } }

        /* empty-field validation */
        .field.invalid input { border-color: #f87171; box-shadow: 0 0 0 3px rgba(248, 113, 113, 0.15); animation: shake .4s; }
        .field.invalid .ico { color: #f87171; }
        .field-msg { display: none; margin-top: 5px; font-size: 12px; color: #fca5a5; }
        .field.invalid + .field-msg, .field-msg.on { display: block; }

        /* staggered entrance of the form parts */
        .box > h2, .box > .tagline, .box form > *, .box > .register-link { animation: fadeUp .5s cubic-bezier(.2, .8, .2, 1) both; }
        .box > h2 { animation-delay: .08s; } .box > .tagline { animation-delay: .14s; }
        .box form > *:nth-child(1) { animation-delay: .20s; } .box form > *:nth-child(2) { animation-delay: .26s; }
        .box form > *:nth-child(3) { animation-delay: .32s; } .box form > *:nth-child(4) { animation-delay: .38s; }
        .box form > *:nth-child(5) { animation-delay: .44s; } .box form > *:nth-child(n+6) { animation-delay: .50s; }
        .box > .register-link { animation-delay: .56s; }
        @keyframes fadeUp { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }

        /* slider handle: gentle pulse until it is touched */
        .pz-handle:not(.touched) { animation: hpulse 1.8s ease-in-out infinite; }
        @keyframes hpulse { 0%, 100% { box-shadow: 0 2px 8px rgba(0, 0, 0, .4), 0 0 0 0 rgba(94, 234, 212, .45); } 50% { box-shadow: 0 2px 8px rgba(0, 0, 0, .4), 0 0 0 9px rgba(94, 234, 212, 0); } }

        /* small notes */
        .offline { display: none; margin-bottom: 8px; padding: 8px 12px; border-radius: 12px; font-size: 13px; background: rgba(250, 204, 21, 0.12); border: 1px solid rgba(250, 204, 21, 0.4); color: #fde68a; }
        .offline.on { display: block; }

        /* ADMIN1 cooldown countdown */
        .cooldown { margin-bottom: 8px; padding: 9px 12px; border-radius: 12px; font-size: 13px; background: rgba(250, 204, 21, 0.12); border: 1px solid rgba(250, 204, 21, 0.4); color: #fde68a; }
        button[type="submit"]:disabled { opacity: .5; cursor: not-allowed; }

        /* magnetic Login button: leans a few pixels toward the cursor */
        button[type="submit"] { translate: var(--tx, 0px) var(--ty, 0px); transition: transform .1s, translate .18s ease-out, opacity .2s; }

        /* title letters hop when you hover them */
        .wave span { display: inline-block; transition: transform .25s cubic-bezier(.3, 1.7, .5, 1), color .2s; cursor: default; }
        .wave span:hover { transform: translateY(-7px); color: var(--accent); }

        /* the card flashes red after a failed attempt, green when there is a success notice */
        .box.glow-bad { animation: badGlow 1s ease-out; }
        .box.glow-ok  { animation: okGlow 1s ease-out; }
        @keyframes badGlow { 0%, 100% { box-shadow: 0 20px 60px rgba(0, 0, 0, .5); } 30% { box-shadow: 0 0 0 2px rgba(248, 113, 113, .65), 0 0 46px rgba(248, 113, 113, .35), 0 20px 60px rgba(0, 0, 0, .5); } }
        @keyframes okGlow  { 0%, 100% { box-shadow: 0 20px 60px rgba(0, 0, 0, .5); } 30% { box-shadow: 0 0 0 2px rgba(34, 197, 94, .6), 0 0 46px rgba(34, 197, 94, .30), 0 20px 60px rgba(0, 0, 0, .5); } }

        @media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation: none !important; transition: none !important; } }
    </style>
</head>
<body>
    <canvas id="bg"></canvas>
    <div class="aurora"></div>
    <div class="orb o1"></div><div class="orb o2"></div><div class="orb o3"></div>

    <div class="box" id="box">
        <span class="logo-stamp" role="img" aria-label="Logo"></span>
        <h2 class="wave" aria-label="Login"><span>L</span><span>o</span><span>g</span><span>i</span><span>n</span></h2>
        <p class="tagline" id="greet">Secure File Access Monitoring System</p>
        <div class="offline" id="offlineMsg">📡 You are offline. Check your connection before signing in.</div>

        <?php if ($notice): ?>
            <div class="success"><?= htmlspecialchars($notice) ?></div>
        <?php endif; ?>

        <?php if (!empty($err)): ?>
            <div class="error">
                <?php foreach ($err as $e): ?>
                    <div>⚠ <?= htmlspecialchars($e) ?></div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>

        <?php if ($cooldown > 0): ?>
            <div class="cooldown" id="cooldownBox">⏳ Try again in <b id="cdSecs"><?= $cooldown ?></b> seconds.</div>
        <?php endif; ?>

        <form method="POST">
            <label for="work_id">Work ID</label>
            <!-- value= keeps the Work ID after a failed attempt / CAPTCHA bounce (adjust maxlength 20 to your column size) -->
            <div class="field">
                <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4.4 3.6-8 8-8s8 3.6 8 8"/></svg>
                <input type="text" name="work_id" id="work_id" placeholder="Enter Work ID"
                       value="<?= htmlspecialchars($prefill) ?>"
                       maxlength="20" autocomplete="username" autocapitalize="characters" spellcheck="false">
            </div>
            <div class="field-msg" id="idMsg">Please enter your Work ID.</div>

            <label for="password">Password</label>
            <div class="pw-wrap field">
                <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>
                <input type="password" name="password" id="password" placeholder="Enter password"
                       autocomplete="current-password">
                <button type="button" class="pw-toggle" data-target="password"
                        aria-label="Show password">👁</button>
            </div>
            <div class="field-msg" id="pwMsg">Please enter your password.</div>
            <div class="caps" id="capsHint">⚠ Caps Lock is on</div>

            <div class="forgot-link">
                <a href="forgot_password.php">Forgot password?</a>
            </div>

            <?php if ($showCaptcha): ?>
                <!-- slider puzzle captcha -->
                <div class="pz">
                    <div class="pz-head">
                        <span>Verify to continue</span>
                        <button type="button" class="pz-refresh" id="pzRefresh">⟳ Refresh</button>
                    </div>
                    <div class="pz-stage">
                        <img id="pzBg" width="296" height="150" alt="">
                        <img id="pzPiece" alt="">
                    </div>
                    <div class="pz-track">
                        <div class="pz-fill" id="pzFill"></div>
                        <span class="pz-text" id="pzText">Loading...</span>
                        <div class="pz-handle" id="pzHandle">➜</div>
                    </div>
                    <input type="hidden" name="captcha_x" id="captchaX">
                </div>
            <?php endif; ?>

            <button type="submit">Login</button>
        </form>

        <div class="register-link">
            Don't have an account? <a href="register.php">Register here</a>
        </div>
    </div>

<!-- Work ID uppercase + password eye toggle (eye icon never changes, only the "active" class) -->
<script>
(function () {
    var workId = document.getElementById('work_id');
    workId.addEventListener('input', function () {
        var pos = this.selectionStart;
        this.value = this.value.toUpperCase();
        this.setSelectionRange(pos, pos);
    });

    // ---- extras: caps-lock hint, mouse light on the card, loading state, smart autofocus ----
    var pw = document.getElementById('password');
    var caps = document.getElementById('capsHint');
    function capsCheck(e) { if (e.getModifierState) caps.classList.toggle('on', e.getModifierState('CapsLock')); }
    pw.addEventListener('keydown', capsCheck);
    pw.addEventListener('keyup', capsCheck);
    pw.addEventListener('blur', function () { caps.classList.remove('on'); });

    var box = document.getElementById('box');
    box.addEventListener('mousemove', function (e) {
        var r = box.getBoundingClientRect();
        box.style.setProperty('--mx', (e.clientX - r.left) + 'px');
        box.style.setProperty('--my', (e.clientY - r.top) + 'px');
    });

    var form = box.querySelector('form');

    // time-of-day greeting
    var h = new Date().getHours();
    document.getElementById('greet').textContent =
        (h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening') + ' — please sign in to continue';

    // empty fields: highlight + message instead of sending a pointless failed login to the server
    function markField(input, msgId, bad) {
        var f = input.closest('.field');
        f.classList.toggle('invalid', bad);
        document.getElementById(msgId).classList.toggle('on', bad);
    }
    workId.addEventListener('input', function () { markField(workId, 'idMsg', false); });
    pw.addEventListener('input', function () { markField(pw, 'pwMsg', false); });
    form.addEventListener('submit', function (e) {
        var badId = workId.value.trim() === '', badPw = pw.value === '';
        markField(workId, 'idMsg', badId);
        markField(pw, 'pwMsg', badPw);
        if (badId || badPw) { e.preventDefault(); (badId ? workId : pw).focus(); }
    });

    // ---- more extras ----
    // offline notice
    var offMsg = document.getElementById('offlineMsg');
    function net() { offMsg.classList.toggle('on', !navigator.onLine); }
    window.addEventListener('online', net); window.addEventListener('offline', net); net();

    // button ripple
    var sbtn = form.querySelector('button[type="submit"]');
    sbtn.addEventListener('click', function (e) {
        var r = sbtn.getBoundingClientRect(), d = Math.max(r.width, r.height) * 2;
        var span = document.createElement('span');
        span.className = 'ripple';
        span.style.cssText = 'width:' + d + 'px;height:' + d + 'px;left:' + (e.clientX - r.left - d / 2) + 'px;top:' + (e.clientY - r.top - d / 2) + 'px';
        sbtn.appendChild(span);
        setTimeout(function () { span.remove(); }, 650);
    });

    // gentle 3D tilt (off when the slider puzzle is showing, so dragging stays exact)
    var reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (!reduce && !document.querySelector('.pz')) {
        box.classList.add('tilt');
        document.addEventListener('mousemove', function (e) {
            var x = (e.clientX / window.innerWidth - 0.5), y = (e.clientY / window.innerHeight - 0.5);
            box.style.transform = 'perspective(900px) rotateY(' + (x * 5) + 'deg) rotateX(' + (-y * 5) + 'deg)';
        });
        document.addEventListener('mouseleave', function () { box.style.transform = ''; });
    }

    // ---- interactive extras (desktop mouse only; all skipped for reduced motion) ----
    // card flashes after a failed attempt / success notice (after the entrance animation)
    setTimeout(function () {
        if (document.querySelector('.box > .error')) box.classList.add('glow-bad');
        else if (document.querySelector('.box > .success')) box.classList.add('glow-ok');
    }, 700);

    if (!reduce) {
        // placeholder alternates between the label and an example while the field is empty and not focused
        var phs = ['Enter Work ID', 'Example: IT1'], phi = 0;
        setInterval(function () {
            if (document.activeElement === workId || workId.value) return;
            phi = (phi + 1) % phs.length; workId.placeholder = phs[phi];
        }, 2600);

        if (window.matchMedia('(hover: hover) and (pointer: fine)').matches) {
            // Login button leans toward the cursor when it is close
            document.addEventListener('mousemove', function (e) {
                if (sbtn.disabled) { sbtn.style.setProperty('--tx', '0px'); sbtn.style.setProperty('--ty', '0px'); return; }
                var r = sbtn.getBoundingClientRect(), cx = r.left + r.width / 2, cy = r.top + r.height / 2;
                var dx = e.clientX - cx, dy = e.clientY - cy;
                var near = Math.abs(dx) < r.width / 2 + 40 && Math.abs(dy) < r.height / 2 + 40;
                sbtn.style.setProperty('--tx', near ? Math.max(-7, Math.min(7, dx * 0.07)) + 'px' : '0px');
                sbtn.style.setProperty('--ty', near ? Math.max(-4, Math.min(4, dy * 0.12)) + 'px' : '0px');
            });
        }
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

    form.addEventListener('submit', function (e) {
        // wait until the captcha check (below) has had its say; only show the spinner if the form really goes
        setTimeout(function () {
            if (!e.defaultPrevented) form.querySelector('button[type="submit"]').classList.add('loading');
        }, 0);
    });
    window.addEventListener('pageshow', function () {   // Back button: remove a stuck spinner
        var b = form.querySelector('button[type="submit"]'); if (b) b.classList.remove('loading');
    });

    // ADMIN1 cooldown: Login button stays disabled until the countdown reaches 0
    var cdBox = document.getElementById('cooldownBox');
    if (cdBox) {
        var cdLeft = parseInt(document.getElementById('cdSecs').textContent, 10) || 0;
        sbtn.disabled = true;
        var cdTimer = setInterval(function () {
            cdLeft--;
            if (cdLeft <= 0) {
                clearInterval(cdTimer);
                sbtn.disabled = false;
                cdBox.textContent = '✓ You can try again now.';
            } else {
                document.getElementById('cdSecs').textContent = cdLeft;
            }
        }, 1000);
    }

    (workId.value ? pw : workId).focus();   // Work ID prefilled after a failed attempt -> go straight to the password

    document.querySelectorAll('.pw-toggle').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var input = document.getElementById(btn.dataset.target);
            var show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            btn.classList.toggle('active', show);   // no emoji swap, just a state class
            btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
        });
    });
})();
</script>

<?php if ($showCaptcha): ?>
<script>
(function () {
    var W = 296, HANDLE = 44;
    var bg      = document.getElementById('pzBg');
    var piece   = document.getElementById('pzPiece');
    var handle  = document.getElementById('pzHandle');
    var fill    = document.getElementById('pzFill');
    var text    = document.getElementById('pzText');
    var hidden  = document.getElementById('captchaX');
    var refresh = document.getElementById('pzRefresh');
    var maxHandle = W - HANDLE;
    var pieceMax = 0, dragging = false, grabOffset = 0;

    function setPos(x) {
        x = Math.max(0, Math.min(maxHandle, x));
        handle.style.left = x + 'px';
        fill.style.width = (x + HANDLE / 2) + 'px';
        var pl = Math.round(x * pieceMax / maxHandle);
        piece.style.left = pl + 'px';
        hidden.value = x > 0 ? pl : '';
        return x;
    }

    function load() {
        setPos(0);
        hidden.value = '';
        text.textContent = 'Loading...';
        fetch('captcha_puzzle.php?' + Date.now(), { credentials: 'same-origin' })
            .then(function (r) { return r.json(); })
            .then(function (d) {
                bg.src = d.bg;
                piece.src = d.piece;
                piece.style.top = d.y + 'px';
                piece.style.width = d.pw + 'px';
                pieceMax = W - d.pw;
                text.textContent = 'Slide to complete the puzzle';
            })
            .catch(function () { text.textContent = 'Could not load. Click Refresh.'; });
    }

    handle.addEventListener('pointerdown', function (e) {
        dragging = true;
        grabOffset = e.clientX - handle.offsetLeft;
        handle.setPointerCapture(e.pointerId);
    });
    handle.addEventListener('pointermove', function (e) {
        if (dragging) setPos(e.clientX - grabOffset);
    });
    function stop() { dragging = false; }
    handle.addEventListener('pointerup', stop);
    handle.addEventListener('pointercancel', stop);

    refresh.addEventListener('click', load);

    handle.closest('form').addEventListener('submit', function (e) {
        if (hidden.value === '') {
            e.preventDefault();
            text.textContent = 'Please slide the puzzle piece first';
        }
    });

    load();
})();
</script>
<?php endif; ?>

</body>
</html>