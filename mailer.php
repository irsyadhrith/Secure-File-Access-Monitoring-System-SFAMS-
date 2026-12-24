<?php
use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

// PHPMailer files: download from https://github.com/PHPMailer/PHPMailer
// and copy the "src" folder to  <your project>/PHPMailer/src/
require __DIR__ . '/PHPMailer/src/Exception.php';
require __DIR__ . '/PHPMailer/src/PHPMailer.php';
require __DIR__ . '/PHPMailer/src/SMTP.php';

// ---- CONFIG: use a Gmail App Password (needs 2-Step Verification ON), NOT your normal password ----
define('MAIL_USER', 'your_email@gmail.com');
define('MAIL_PASS', 'YOUR_APP_PASSWORD_HERE');   // Gmail App Password (16 chars, no spaces)

function sendOtpEmail(string $to, string $name, string $otp): bool
{
    $mail = new PHPMailer(true);
    try {
        $mail->isSMTP();
        $mail->Host       = 'smtp.gmail.com';
        $mail->SMTPAuth   = true;
        $mail->Username   = MAIL_USER;
        $mail->Password   = MAIL_PASS;
        $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
        $mail->Port       = 587;

        $mail->setFrom(MAIL_USER, 'Secure File Access Monitoring System');
        $mail->addAddress($to, $name);

        $mail->Subject = 'Your password reset code';
        $mail->Body    = "Hi $name,\n\n"
                       . "Your password reset code is: $otp\n\n"
                       . "It expires in 5 minutes. If you did not request this, ignore this email.";

        $mail->send();
        return true;
    } catch (Exception $e) {
        error_log('OTP mail error: ' . $mail->ErrorInfo);   // check xampp/apache/logs/error.log
        return false;
    }
}