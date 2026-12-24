<?php
// Helpers for uploading and viewing PDF / Word (.docx) / Excel (.xlsx) files.
// Also: AES-256-GCM encryption of the stored files. No database code in here.

// ---------------- Settings you may need to change ----------------
// Same folder your upload.php already used: <this folder>/uploads/<Department>/<random>.ext
define('UPLOAD_DIR', str_replace('\\', '/', __DIR__) . '/uploads');
define('MAX_UPLOAD_BYTES', 10 * 1024 * 1024);   // 10 MB (same as your old upload.php)
// LibreOffice is only needed to preview Word/Excel (converted to PDF)
define('SOFFICE_PATH', DIRECTORY_SEPARATOR === '\\'
    ? 'C:\Program Files\LibreOffice\program\soffice.exe'   // Windows / XAMPP
    : '/usr/bin/soffice');                                  // Linux / Docker// AES key: a file OUTSIDE htdocs (C:\xampp\fyp_keys\file_encryption.key). Created on the first upload.
// BACK IT UP somewhere else: without it the encrypted files can never be opened again.
define('KEY_FILE', dirname(__DIR__, 2) . '/fyp_keys/file_encryption.key');
define('ENC_MAGIC', '%AES-');

function ensureUploadDir() {
    if (!is_dir(UPLOAD_DIR)) {
        mkdir(UPLOAD_DIR, 0755, true);
    }
}

function cleanFileName($name) {
    $name = basename(str_replace('\\', '/', (string)$name));
    $name = preg_replace('/[\x00-\x1F\x7F]/', '', $name);
    return substr($name, 0, 255);
}

// Checks the REAL content, not just the extension.
// Returns [type, null] when OK or [null, 'error message'].
function detectFileType($path, $originalName) {
    $ext = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));
    if (!in_array($ext, ['pdf', 'docx', 'xlsx'], true)) {
        return [null, 'Only PDF, Word (.docx) and Excel (.xlsx) files are allowed.'];
    }

    $head = (string)file_get_contents($path, false, null, 0, 8);

    if ($ext === 'pdf') {
        return strncmp($head, '%PDF-', 5) === 0
            ? ['pdf', null]
            : [null, 'This file is not a real PDF.'];
    }

    // .docx and .xlsx are ZIP files with a known structure
    if (!class_exists('ZipArchive')) {
        return [null, 'The PHP zip extension is not enabled. In php.ini change ;extension=zip to extension=zip, then restart Apache.'];
    }
    if (strncmp($head, "PK\x03\x04", 4) !== 0) {
        return [null, 'This file is not a valid ' . strtoupper($ext) . ' document.'];
    }
    $zip = new ZipArchive();
    if ($zip->open($path) !== true) {
        return [null, 'This file is corrupt or not a valid ' . strtoupper($ext) . ' document.'];
    }
    $need  = $ext === 'docx' ? 'word/document.xml'    : 'xl/workbook.xml';
    $macro = $ext === 'docx' ? 'word/vbaProject.bin'  : 'xl/vbaProject.bin';
    $hasStructure = $zip->locateName($need) !== false;
    $hasMacro     = $zip->locateName($macro) !== false;
    $zip->close();

    if (!$hasStructure) return [null, 'This file is not a valid ' . strtoupper($ext) . ' document.'];
    if ($hasMacro)      return [null, 'Files that contain macros are not allowed.'];
    return [$ext, null];
}

// Runs a command and stops it after $seconds (so a stuck LibreOffice can never freeze an upload).
// Returns the exit code (-2 = timed out, -1 = could not start). Output is returned in $output.
function runWithTimeout($cmd, $seconds, &$output) {
    $log  = tempnam(sys_get_temp_dir(), 'lo');
    $desc = [0 => ['pipe', 'r'], 1 => ['file', $log, 'w'], 2 => ['file', $log, 'a']];
    $win  = stripos(PHP_OS, 'WIN') === 0;
    $proc = @proc_open($cmd, $desc, $pipes, null, null, $win ? ['bypass_shell' => true] : []);

    if (!is_resource($proc)) {
        $output = 'Could not start the process (is proc_open disabled in php.ini?).';
        @unlink($log);
        return -1;
    }
    fclose($pipes[0]);

    $start = time();
    $code  = -1;
    while (true) {
        $st = proc_get_status($proc);
        if (!$st['running']) { $code = $st['exitcode']; break; }
        if (time() - $start > $seconds) {
            if ($win) exec('taskkill /F /T /PID ' . (int)$st['pid'] . ' 2>&1');
            else      proc_terminate($proc, 9);
            $code = -2;
            break;
        }
        usleep(200000);
    }
    proc_close($proc);

    $output = is_file($log) ? (string)file_get_contents($log) : '';
    @unlink($log);
    if ($code === -2) $output .= "\n[stopped: it took longer than {$seconds} seconds]";
    return $code;
}

// Makes a COPY of an .xlsx whose sheets print "landscape, fit to 1 page wide", so wide
// spreadsheets are not cut into many pages in the PDF preview. The original is never touched.
function fitSheetXml($xml) {
    $dom = new DOMDocument();
    if (!@$dom->loadXML($xml, LIBXML_NONET)) return null;
    $root = $dom->documentElement;
    if (!$root || $root->localName !== 'worksheet') return null;
    $ns = $root->namespaceURI;

    // first direct child element with this local name
    $child = function ($parent, $name) {
        foreach ($parent->childNodes as $n) {
            if ($n->nodeType === XML_ELEMENT_NODE && $n->localName === $name) return $n;
        }
        return null;
    };

    // <sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>   (sheetPr must be the first child)
    $sheetPr = $child($root, 'sheetPr');
    if (!$sheetPr) {
        $sheetPr = $dom->createElementNS($ns, 'sheetPr');
        $root->insertBefore($sheetPr, $root->firstChild);
    }
    $psu = $child($sheetPr, 'pageSetUpPr');
    if (!$psu) {
        $psu = $dom->createElementNS($ns, 'pageSetUpPr');
        $sheetPr->appendChild($psu);
    }
    $psu->setAttribute('fitToPage', '1');

    // <pageSetup orientation="landscape" fitToWidth="1" fitToHeight="0"/>  (as many pages tall as needed)
    $ps = $child($root, 'pageSetup');
    if (!$ps) {
        $ps = $dom->createElementNS($ns, 'pageSetup');
        $after = ['headerFooter', 'rowBreaks', 'colBreaks', 'customProperties', 'cellWatches', 'ignoredErrors',
                  'smartTags', 'drawing', 'legacyDrawing', 'legacyDrawingHF', 'drawingHF', 'picture',
                  'oleObjects', 'controls', 'webPublishItems', 'tableParts', 'extLst'];
        $ref = null;
        foreach ($root->childNodes as $n) {
            if ($n->nodeType === XML_ELEMENT_NODE && in_array($n->localName, $after, true)) { $ref = $n; break; }
        }
        if ($ref) $root->insertBefore($ps, $ref);
        else      $root->appendChild($ps);
    }
    $ps->setAttribute('orientation', 'landscape');
    $ps->setAttribute('fitToWidth', '1');
    $ps->setAttribute('fitToHeight', '0');
    $ps->removeAttribute('scale');

    return $dom->saveXML();
}

function makeFitToPageXlsx($srcPath, $destPath) {
    if (!class_exists('ZipArchive') || !class_exists('DOMDocument') || !copy($srcPath, $destPath)) {
        return false;
    }
    $zip = new ZipArchive();
    if ($zip->open($destPath) !== true) return false;

    $sheets = [];
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $name = $zip->getNameIndex($i);
        if (preg_match('#^xl/worksheets/[^/]+\.xml$#', $name)) $sheets[] = $name;
    }
    foreach ($sheets as $name) {
        $new = fitSheetXml($zip->getFromName($name));
        if ($new !== null) $zip->addFromString($name, $new);
    }
    return $zip->close();
}

// One LibreOffice run. Returns the PDF path (named after the source file) or null.
// Details of the last run are kept in $GLOBALS['soffice_debug'] (used by check_setup.php).
function runSoffice($srcPath, $outDir) {
    $GLOBALS['soffice_debug'] = ['cmd' => '', 'code' => null, 'output' => 'LibreOffice not found at SOFFICE_PATH'];
    if (!is_file(SOFFICE_PATH)) return null;

    $profile = 'file:///' . str_replace('\\', '/', sys_get_temp_dir()) . '/lo_profile';
    $cmd = '"' . SOFFICE_PATH . '"'
         . ' -env:UserInstallation=' . escapeshellarg($profile)
         . ' --headless --norestore --convert-to pdf'
         . ' --outdir ' . escapeshellarg($outDir)
         . ' ' . escapeshellarg($srcPath);

    $code = runWithTimeout($cmd, 60, $output);
    $GLOBALS['soffice_debug'] = ['cmd' => $cmd, 'code' => $code, 'output' => $output];

    $pdf = $outDir . DIRECTORY_SEPARATOR . pathinfo($srcPath, PATHINFO_FILENAME) . '.pdf';
    return ($code === 0 && is_file($pdf)) ? $pdf : null;
}

// Converts a Word/Excel file to PDF with LibreOffice (headless).
// Returns the PDF path, or null if LibreOffice is missing or the conversion failed.
function convertToPdf($srcPath, $outDir) {
    $ext      = strtolower(pathinfo($srcPath, PATHINFO_EXTENSION));
    $base     = pathinfo($srcPath, PATHINFO_FILENAME);
    $expected = $outDir . DIRECTORY_SEPARATOR . $base . '.pdf';

    // Excel: convert a "fit to page width" COPY so wide sheets are not cut into many pages.
    // If anything goes wrong we fall back to converting the original as it is.
    if ($ext === 'xlsx') {
        $work   = $outDir . DIRECTORY_SEPARATOR . $base . '__fit.xlsx';
        $fitPdf = $outDir . DIRECTORY_SEPARATOR . $base . '__fit.pdf';
        try {
            if (makeFitToPageXlsx($srcPath, $work)) {
                $pdf = runSoffice($work, $outDir);
                @unlink($work);
                if ($pdf && is_file($fitPdf)) {
                    @unlink($expected);
                    if (rename($fitPdf, $expected)) return $expected;
                }
                @unlink($fitPdf);
            }
        } catch (Throwable $e) {
            // ignore and use the fallback below
        }
        @unlink($work);
    }

    return runSoffice($srcPath, $outDir);
}

// ---------------- AES-256-GCM encryption of stored files ----------------
// File format:  "AESG1" + IV (12 bytes) + authentication tag (16 bytes) + ciphertext
// The stored name is used as "additional authenticated data": an encrypted file that is
// copied under another record's name, or edited by even one byte, fails to decrypt.

// $create = true only while uploading (makes the key file on first use).
// Reading never creates a key, so a missing key is reported instead of silently replaced.
function fileKey($create = false) {
    if (!is_file(KEY_FILE)) {
        if (!$create) throw new RuntimeException('The encryption key file is missing.');
        $dir = dirname(KEY_FILE);
        if (!is_dir($dir) && !mkdir($dir, 0700, true)) throw new RuntimeException('Cannot create the key folder.');
        $fh = @fopen(KEY_FILE, 'x');                    // 'x' = never overwrite an existing key
        if ($fh) {
            fwrite($fh, bin2hex(random_bytes(32)));     // 256-bit key
            fclose($fh);
        }
    }
    $hex = trim((string)file_get_contents(KEY_FILE));
    if (!preg_match('/^[a-f0-9]{64}$/i', $hex)) throw new RuntimeException('The encryption key file is invalid.');
    return hex2bin($hex);
}

function isEncryptedData($blob) {
    return strncmp($blob, ENC_MAGIC, strlen(ENC_MAGIC)) === 0;
}

function encryptData($plain, $aad) {
    $key = fileKey(true);
    $iv  = random_bytes(12);                            // new random IV for every file
    $tag = '';
    $cipher = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
    if ($cipher === false || strlen($tag) !== 16) throw new RuntimeException('Encryption failed.');
    return ENC_MAGIC . $iv . $tag . $cipher;
}

// Returns the plaintext, or false if the key is wrong or the file was changed.
function decryptData($blob, $aad, $key) {
    $m = strlen(ENC_MAGIC);
    if (strlen($blob) < $m + 28) return false;
    $iv     = substr($blob, $m, 12);
    $tag    = substr($blob, $m + 12, 16);
    $cipher = substr($blob, $m + 28);
    return openssl_decrypt($cipher, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
}

// Replaces a plaintext file on disk by its encrypted version.
function encryptFileInPlace($path, $aad) {
    $plain = file_get_contents($path);
    if ($plain === false) throw new RuntimeException('Cannot read the file.');
    $blob = encryptData($plain, $aad);
    $tmp  = $path . '.enc';
    if (file_put_contents($tmp, $blob, LOCK_EX) === false) throw new RuntimeException('Cannot write the encrypted file.');
    if (!rename($tmp, $path)) {
        @unlink($tmp);
        throw new RuntimeException('Cannot replace the file.');
    }
}

// Returns: the plaintext (string)
//          false = tampered / wrong key
//          null  = the key file is missing or invalid
// Files uploaded before AES existed are not encrypted and are returned as they are.
function readStoredFile($path, $aad) {
    $blob = file_get_contents($path);
    if ($blob === false) return false;
    if (!isEncryptedData($blob)) return $blob;
    try {
        $key = fileKey(false);
    } catch (RuntimeException $e) {
        return null;
    }
    return decryptData($blob, $aad, $key);
}