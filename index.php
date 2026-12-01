<?php
/**
 * UNMASK-QR: All-in-One Single-File Application
 * Author: Nur Farzana Nisa bt Mohamad Fadzil
 * Architecture: Dual-Branch Detection Engine (EMVCo/DuitNow + URL Threat Intel)
 * Privacy Policy: Zero-Retention (User scans and images are never logged or stored)
 */

// =========================================================================
// PART 1: DATABASE CONNECTION & BACKEND DETECTION API (POST REQUESTS)
// =========================================================================
$dbHost = 'sqlXXX.infinityfree.com'; // Replace with InfinityFree MySQL Hostname
$dbName = 'if0_XXXXXXX_unmaskqr';    // Replace with InfinityFree MySQL Database Name
$dbUser = 'if0_XXXXXXX';             // Replace with InfinityFree MySQL Username
$dbPass = 'YOUR_VPANEL_PASSWORD';    // Replace with InfinityFree vPanel / MySQL Password

function getDatabaseConnection($host, $db, $user, $pass) {
    try {
        $pdo = new PDO("mysql:host=$host;dbname=$db;charset=utf8mb4", $user, $pass, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION
        ]);

        $pdo->exec("CREATE TABLE IF NOT EXISTS malicious_domains (
            id INT AUTO_INCREMENT PRIMARY KEY,
            domain VARCHAR(255) NOT NULL UNIQUE,
            threat_type VARCHAR(100) NOT NULL,
            risk_level ENUM('High Risk', 'Safe') DEFAULT 'High Risk',
            source VARCHAR(100) DEFAULT 'Local Threat Feed'
        )");

        $pdo->exec("CREATE TABLE IF NOT EXISTS trusted_duitnow_issuers (
            id INT AUTO_INCREMENT PRIMARY KEY,
            issuer_identifier VARCHAR(100) NOT NULL UNIQUE,
            institution_name VARCHAR(150) NOT NULL,
            category ENUM('Bank', 'E-Wallet', 'PayNet Switch') NOT NULL
        )");

        $countThreats = (int)$pdo->query("SELECT COUNT(*) FROM malicious_domains")->fetchColumn();
        if ($countThreats === 0) {
            $pdo->exec("INSERT INTO malicious_domains (domain, threat_type, risk_level, source) VALUES
                ('duitnow-claim-my.com', 'Fake DuitNow Phishing Portal', 'High Risk', 'CCID Alert Pattern'),
                ('maybank2u-secure-login.xyz', 'Banking Credential Phishing', 'High Risk', 'Local Threat Feed'),
                ('tng-ewallet-reward.top', 'E-Wallet Voucher Scam', 'High Risk', 'Local Threat Feed'),
                ('bit.ly', 'Unverified Link Shortener', 'High Risk', 'Heuristic Rule'),
                ('tinyurl.com', 'Unverified Link Shortener', 'High Risk', 'Heuristic Rule')");
        }

        $countIssuers = (int)$pdo->query("SELECT COUNT(*) FROM trusted_duitnow_issuers")->fetchColumn();
        if ($countIssuers === 0) {
            $pdo->exec("INSERT INTO trusted_duitnow_issuers (issuer_identifier, institution_name, category) VALUES
                ('MY.COM.PAYNET', 'PayNet DuitNow National QR', 'PayNet Switch'),
                ('COM.MAYBANK', 'Malayan Banking Berhad (Maybank)', 'Bank'),
                ('COM.CIMB', 'CIMB Bank Berhad', 'Bank'),
                ('COM.PBB', 'Public Bank Berhad', 'Bank'),
                ('MY.COM.TNGD', 'Touch n Go eWallet (TNG Digital)', 'E-Wallet'),
                ('COM.GRABPAY', 'GrabPay Malaysia', 'E-Wallet')");
        }

        return $pdo;
    } catch (PDOException $e) {
        return null;
    }
}

$pdo = getDatabaseConnection($dbHost, $dbName, $dbUser, $dbPass);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');

    $input = json_decode(file_get_contents('php://input'), true);
    $payload = trim($input['payload'] ?? '');

    if (empty($payload)) {
        http_response_code(400);
        echo json_encode(['error' => 'No QR payload received.']);
        exit;
    }

    if (!$pdo) {
        http_response_code(500);
        echo json_encode(['error' => 'Database connection failed. Check your InfinityFree MySQL settings in index.php.']);
        exit;
    }

    function calculateCRC16($data) {
        $crc = 0xFFFF;
        $len = strlen($data);
        for ($i = 0; $i < $len; $i++) {
            $crc ^= (ord($data[$i]) << 8);
            for ($j = 0; $j < 8; $j++) {
                $crc = (($crc & 0x8000) !== 0) ? ((($crc << 1) ^ 0x1021) & 0xFFFF) : (($crc << 1) & 0xFFFF);
            }
        }
        return strtoupper(str_pad(dechex($crc), 4, '0', STR_PAD_LEFT));
    }

    function parseEMVCoTLV($str) {
        $tags = [];
        $i = 0;
        $len = strlen($str);
        while ($i + 4 <= $len) {
            $id = substr($str, $i, 2);
            $valLenStr = substr($str, $i + 2, 2);
            if (!ctype_digit($valLenStr)) return null;
            $valLen = (int)$valLenStr;
            if ($i + 4 + $valLen > $len) return null;
            $tags[$id] = substr($str, $i + 4, $valLen);
            $i += 4 + $valLen;
        }
        return $tags;
    }

    // ---------------------------------------------------------------------
    // BRANCH 1: EMVCo / DuitNow Payment QR Validation (SAFE or DANGER only)
    // ---------------------------------------------------------------------
    if (strpos($payload, '000201') === 0) {
        $reasons = [];
        $verdict = 'Safe';
        $tags = parseEMVCoTLV($payload);

        if ($tags === null || !isset($tags['63'])) {
            echo json_encode([
                'category' => 'Payment QR (EMVCo / DuitNow)',
                'verdict' => 'Danger',
                'verdict_label' => 'DANGER — HIGH RISK PAYMENT QR',
                'summary' => 'DANGER: Corrupted or invalid EMVCo payment structure detected. Do not pay.',
                'details' => [
                    'Structure Check' => 'Failed TLV parsing or missing CRC tag (63)',
                    'Security Action' => 'DANGER: Stop payment immediately.'
                ],
                'reasons' => ['DANGER: Invalid EMVCo TLV data structure or missing Tag 63 checksum.']
            ]);
            exit;
        }

        $crcPos = strrpos($payload, '6304');
        $dataToVerify = substr($payload, 0, $crcPos + 4);
        $providedCrc = strtoupper($tags['63']);
        $computedCrc = calculateCRC16($dataToVerify);
        $crcValid = ($providedCrc === $computedCrc);

        if (!$crcValid) {
            $verdict = 'Danger';
            $reasons[] = "DANGER: CRC-16 Checksum Mismatch! Expected $computedCrc but found $providedCrc (possible sticker or payload tampering).";
        } else {
            $reasons[] = "SAFE: Valid CRC-16/CCITT-FALSE checksum ($providedCrc) confirmed.";
        }

        $merchantName = $tags['59'] ?? 'Unknown Merchant';
        $merchantCity = $tags['60'] ?? 'Unknown City';
        $countryCode  = $tags['58'] ?? 'N/A';
        $currencyCode = $tags['53'] ?? 'N/A';
        $amount       = isset($tags['54']) ? 'RM ' . number_format((float)$tags['54'], 2) : 'Dynamic / User-Entered';

        $matchedIssuer = 'Unrecognized / Personal Account';
        $issuerCategory = 'Unverified';
        $issuers = $pdo->query("SELECT issuer_identifier, institution_name, category FROM trusted_duitnow_issuers")->fetchAll(PDO::FETCH_ASSOC);

        for ($t = 26; $t <= 51; $t++) {
            $tagKey = str_pad((string)$t, 2, '0', STR_PAD_LEFT);
            if (isset($tags[$tagKey])) {
                foreach ($issuers as $issuer) {
                    if (stripos($tags[$tagKey], $issuer['issuer_identifier']) !== false) {
                        $matchedIssuer = $issuer['institution_name'];
                        $issuerCategory = $issuer['category'];
                        break 2;
                    }
                }
            }
        }

        if ($issuerCategory === 'Unverified') {
            $verdict = 'Danger';
            $reasons[] = 'DANGER: Acquirer ID not found in trusted Malaysian DuitNow issuer registry.';
        } else {
            $reasons[] = "SAFE: Verified Malaysian payment switch/acquirer: $matchedIssuer ($issuerCategory).";
        }

        if ($countryCode !== 'MY') {
            $verdict = 'Danger';
            $reasons[] = "DANGER: Cross-border QR detected (Country Code: $countryCode instead of MY).";
        } else {
            $reasons[] = 'SAFE: Country code confirmed as MY (Malaysia).';
        }

        if ($verdict === 'Danger') {
            $verdictLabel = 'DANGER — DO NOT PAY';
            $summary = "DANGER: High-risk payment QR detected for $merchantName. Do not transfer money.";
        } else {
            $verdictLabel = 'SAFE — VALID PAYMENT QR';
            $summary = "SAFE: Valid DuitNow/EMVCo payment QR for $merchantName (confirm recipient name matches merchant).";
        }

        echo json_encode([
            'category' => 'Payment QR (EMVCo / DuitNow)',
            'verdict' => $verdict,
            'verdict_label' => $verdictLabel,
            'summary' => $summary,
            'details' => [
                'Merchant / Recipient Name' => htmlspecialchars($merchantName),
                'Merchant City & Country' => htmlspecialchars("$merchantCity ($countryCode)"),
                'Payment Network / Bank' => htmlspecialchars($matchedIssuer),
                'Transaction Amount' => htmlspecialchars($amount),
                'Currency Code' => ($currencyCode === '458') ? 'MYR (458)' : htmlspecialchars($currencyCode),
                'CRC-16 Integrity' => $crcValid ? "SAFE / VALID ($providedCrc)" : "DANGER / TAMPERED ($providedCrc vs $computedCrc)"
            ],
            'reasons' => $reasons
        ]);
        exit;
    }

    // ---------------------------------------------------------------------
    // BRANCH 2: Non-Payment Web URL Inspection (SAFE or DANGER only)
    // ---------------------------------------------------------------------
    if (filter_var($payload, FILTER_VALIDATE_URL) || preg_match('/^https?:\/\//i', $payload)) {
        $reasons = [];
        $isDanger = false;
        $parsed = parse_url($payload);
        $initialHost = strtolower($parsed['host'] ?? '');
        $scheme = strtolower($parsed['scheme'] ?? 'http');

        if ($scheme !== 'https') {
            $isDanger = true;
            $reasons[] = 'DANGER: Unencrypted HTTP link detected (missing HTTPS encryption).';
        } else {
            $reasons[] = 'SAFE: Uses encrypted HTTPS protocol.';
        }

        if (strpos($initialHost, 'xn--') !== false) {
            $isDanger = true;
            $reasons[] = "DANGER: Punycode look-alike domain detected ($initialHost).";
        }

        $finalUrl = $payload;
        $httpStatus = 'Not Queried';

        if (function_exists('curl_init')) {
            $ch = curl_init();
            curl_setopt_array($ch, [
                CURLOPT_URL => $payload,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => true,
                CURLOPT_MAXREDIRS => 5,
                CURLOPT_TIMEOUT => 6,
                CURLOPT_NOBODY => true,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_USERAGENT => 'UNMASK-QR-SecurityScanner/1.0'
            ]);
            curl_exec($ch);
            $curlErr = curl_errno($ch);
            $info = curl_getinfo($ch);
            curl_close($ch);

            if (!$curlErr && !empty($info['url'])) {
                $finalUrl = $info['url'];
                $httpStatus = $info['http_code'];
                if ($finalUrl !== $payload) {
                    $isDanger = true;
                    $reasons[] = "DANGER: Redirect chain detected! Link forwards to: $finalUrl";
                }
            } elseif ($curlErr === 60 || $curlErr === 51) {
                $isDanger = true;
                $reasons[] = 'DANGER: SSL Certificate verification failed.';
            }
        }

        $finalHost = strtolower(parse_url($finalUrl, PHP_URL_HOST) ?? $initialHost);

        $stmt = $pdo->prepare("SELECT domain, threat_type, risk_level, source FROM malicious_domains WHERE ? LIKE CONCAT('%', domain)");
        $stmt->execute([$finalHost]);
        $threatMatch = $stmt->fetch(PDO::FETCH_ASSOC);

        if (!$threatMatch && $initialHost !== $finalHost) {
            $stmt->execute([$initialHost]);
            $threatMatch = $stmt->fetch(PDO::FETCH_ASSOC);
        }

        if ($threatMatch) {
            $isDanger = true;
            $reasons[] = "DANGER: Threat Intel Match ({$threatMatch['source']}): {$threatMatch['threat_type']} ({$threatMatch['domain']}).";
        }

        $suspiciousKeywords = ['duitnow', 'maybank', 'cimb', 'tng', 'touchngo', 'publicbank', 'rhb', 'claim', 'reward', 'voucher', 'login', 'verify'];
        $officialDomains = ['maybank2u.com.my', 'cimbclicks.com.my', 'pbebank.com', 'touchngo.com.my', 'paynet.my'];

        $isOfficial = false;
        foreach ($officialDomains as $off) {
            if ($finalHost === $off || substr($finalHost, -strlen('.' . $off)) === '.' . $off) {
                $isOfficial = true;
                break;
            }
        }

        if (!$isOfficial) {
            foreach ($suspiciousKeywords as $kw) {
                if (stripos($finalHost, $kw) !== false) {
                    $isDanger = true;
                    $reasons[] = "DANGER: Suspicious brand/lure keyword ('$kw') in unofficial domain '$finalHost'.";
                    break;
                }
            }
        } else {
            $reasons[] = "SAFE: Verified official Malaysian financial domain ($finalHost).";
        }

        if ($isDanger) {
            $verdict = 'Danger';
            $verdictLabel = 'DANGER — DO NOT OPEN LINK';
            $summary = 'DANGER: High-risk link detected. Do not open or enter personal or banking details.';
        } else {
            $verdict = 'Safe';
            $verdictLabel = 'SAFE — LINK CHECK PASSED';
            $summary = 'SAFE: No blacklist matches or high-risk indicators detected.';
        }

        echo json_encode([
            'category' => 'Web Link (URL QR Code)',
            'verdict' => $verdict,
            'verdict_label' => $verdictLabel,
            'summary' => $summary,
            'details' => [
                'Scanned URL' => htmlspecialchars($payload),
                'Final Destination URL' => htmlspecialchars($finalUrl),
                'Destination Domain' => htmlspecialchars($finalHost),
                'Protocol / SSL' => strtoupper($scheme),
                'HTTP Status' => htmlspecialchars((string)$httpStatus)
            ],
            'reasons' => $reasons
        ]);
        exit;
    }

    // ---------------------------------------------------------------------
    // OUT-OF-SCOPE FORMATS (SAFE or DANGER only)
    // ---------------------------------------------------------------------
    echo json_encode([
        'category' => 'Non-Payment / Non-URL QR Payload',
        'verdict' => 'Danger',
        'verdict_label' => 'DANGER — UNVERIFIED PAYLOAD FORMAT',
        'summary' => 'DANGER: QR payload is not a verified DuitNow payment code or standard web URL.',
        'details' => [
            'Raw Decoded Content' => htmlspecialchars(substr($payload, 0, 200)),
            'Security Action' => 'DANGER: Treat unknown QR formats as unsafe.'
        ],
        'reasons' => ['DANGER: Payload falls outside verified EMVCo payment and URL checks.']
    ]);
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>UNMASK-QR | DuitNow & Quishing Risk Assessment System</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/html5-qrcode/2.3.8/html5-qrcode.min.js"></script>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;600;700;800&display=swap" rel="stylesheet">
    <style>
        :root {
            --maroon-bg: #660000;
            --maroon-dark: #450000;
            --maroon-border: #260000;
            --soft-pink: #FAD2E1;
            --soft-pink-light: #FFE5EE;
            --soft-pink-deep: #F3B6CE;
            --dark-blue: #061437;
        }
        * {
            color: var(--dark-blue);
        }
        body {
            font-family: 'Plus Jakarta Sans', sans-serif;
            background-color: var(--maroon-bg);
            color: var(--dark-blue);
        }
        .maroon-header {
            background: linear-gradient(180deg, var(--maroon-dark) 0%, var(--maroon-bg) 100%);
            border-bottom: 3px solid var(--maroon-border);
        }
        .softpink-highlight-box {
            background-color: var(--soft-pink-light);
            border: 3px solid var(--maroon-border);
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.45);
        }
        .maroon-panel {
            background-color: var(--maroon-dark);
            border: 2px solid var(--soft-pink);
            box-shadow: 0 18px 38px rgba(0, 0, 0, 0.5);
        }
        .softpink-box {
            background-color: var(--soft-pink);
            border: 2px solid var(--maroon-border);
        }
        .softpink-btn {
            background-color: var(--soft-pink);
            border: 2px solid var(--maroon-border);
            color: var(--dark-blue);
        }
        .softpink-btn:hover {
            background-color: var(--soft-pink-light);
        }
        .softpink-btn-active {
            background-color: var(--soft-pink-light);
            border: 3px solid var(--maroon-border);
            color: var(--dark-blue);
            box-shadow: 0 0 0 2px var(--soft-pink-deep);
        }
        textarea::placeholder {
            color: #061437;
            opacity: 0.72;
        }
    </style>
</head>
<body class="min-h-screen flex flex-col">

    <header class="maroon-header shadow-xl">
        <div class="max-w-4xl mx-auto px-4 py-8 text-center">
            <div class="inline-flex items-center gap-2 softpink-btn px-4 py-1.5 rounded-full text-xs font-extrabold uppercase tracking-wider mb-4">
                <span>Zero-Retention Privacy • <?= $pdo ? 'Threat DB Connected' : 'Check MySQL Credentials' ?></span>
            </div>

            <div class="softpink-highlight-box inline-block px-8 py-3.5 rounded-2xl mb-4">
                <h1 class="text-4xl md:text-5xl font-extrabold tracking-tight">
                    UNMASK-QR
                </h1>
            </div>

            <div class="max-w-xl mx-auto">
                <p class="softpink-box px-4 py-2.5 rounded-xl text-sm md:text-base font-bold">
                    Auto-captures QR codes on sight and checks DuitNow payment stickers &amp; web URLs for SAFE or DANGER status before you click or pay.
                </p>
            </div>
        </div>
    </header>

    <main class="flex-grow max-w-4xl w-full mx-auto px-4 -mt-3 pb-12">
        <div class="maroon-panel rounded-3xl p-6 md:p-8">

            <div class="softpink-highlight-box rounded-2xl p-3.5 mb-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div class="flex items-center gap-2">
                    <span class="softpink-btn px-2.5 py-1 rounded-lg text-xs font-extrabold uppercase">Step 1</span>
                    <span class="text-xs md:text-sm font-extrabold">Pick how to scan or enter a QR code below</span>
                </div>
                <div class="flex items-center gap-2">
                    <span class="softpink-btn px-2.5 py-1 rounded-lg text-xs font-extrabold uppercase">Step 2</span>
                    <span class="text-xs md:text-sm font-extrabold">Get instant SAFE or DANGER verdict</span>
                </div>
            </div>

            <div class="grid grid-cols-3 gap-2 softpink-box p-1.5 rounded-2xl mb-6">
                <button onclick="switchTab('camera')" id="tab-camera" class="py-2.5 px-3 rounded-xl font-extrabold text-sm transition softpink-btn-active">
                    1. Auto Camera
                </button>
                <button onclick="switchTab('upload')" id="tab-upload" class="py-2.5 px-3 rounded-xl font-extrabold text-sm transition softpink-btn">
                    2. Upload QR Image
                </button>
                <button onclick="switchTab('manual')" id="tab-manual" class="py-2.5 px-3 rounded-xl font-extrabold text-sm transition softpink-btn">
                    3. Type / Paste / Demo
                </button>
            </div>

            <div id="panel-camera" class="space-y-4">
                <div class="flex flex-wrap items-center justify-between gap-2 softpink-highlight-box rounded-xl px-4 py-2.5 text-xs font-extrabold">
                    <span id="auto-status">Hold DuitNow QR ~15–25 cm away with a clear border inside the box</span>
                    <label class="inline-flex items-center gap-1.5 cursor-pointer">
                        <input type="checkbox" id="auto-capture-toggle" checked class="rounded accent-[#061437]">
                        <span>Auto-Capture ON</span>
                    </label>
                </div>

                <div id="reader" class="w-full max-w-md mx-auto rounded-2xl overflow-hidden softpink-highlight-box min-h-[280px] flex items-center justify-center text-center px-4 text-sm font-extrabold">
                    Click "Start Auto Camera" below, then hold a DuitNow QR code here to auto-capture
                </div>

                <div class="flex flex-wrap justify-center gap-3">
                    <button onclick="startCamera()" class="softpink-btn-active font-extrabold py-3 px-6 rounded-xl transition">
                        Start Auto Camera
                    </button>
                    <button onclick="resumeAutoScan()" id="btn-scan-again" class="hidden softpink-btn-active font-extrabold py-3 px-5 rounded-xl transition">
                        Scan Next QR
                    </button>
                    <button onclick="stopCamera()" class="softpink-btn font-extrabold py-3 px-5 rounded-xl transition">
                        Stop
                    </button>
                </div>
            </div>

            <div id="panel-upload" class="hidden space-y-4">
                <label class="flex flex-col items-center justify-center w-full h-52 rounded-2xl cursor-pointer softpink-highlight-box hover:brightness-105 transition">
                    <div class="flex flex-col items-center justify-center pt-5 pb-6 text-center px-4">
                        <span class="softpink-btn px-3 py-1 rounded-full text-xs font-extrabold uppercase mb-2">Drop or Click Here</span>
                        <p class="mb-1 text-sm font-extrabold">Choose a QR Code image file (PNG, JPG, WEBP)</p>
                        <p class="text-xs font-bold">Scanned automatically right after selection—never stored on server</p>
                    </div>
                    <input id="qr-input-file" type="file" accept="image/*" class="hidden" onchange="scanImageFile(event)" />
                </label>
                <div id="file-reader-hidden" class="hidden"></div>
            </div>

            <div id="panel-manual" class="hidden space-y-4">
                <div class="softpink-highlight-box rounded-2xl p-4">
                    <label for="manual-payload" class="block text-sm font-extrabold mb-1.5">
                        Fill In Box Below — Paste QR String or Website Link:
                    </label>
                    <textarea id="manual-payload" rows="3" class="w-full rounded-xl softpink-box focus:outline-none p-3 text-sm font-mono font-bold" placeholder="Example: 000201010211... or https://example.com"></textarea>
                    <button onclick="analyzePayload(document.getElementById('manual-payload').value)" class="mt-3 w-full softpink-btn-active font-extrabold py-3 rounded-xl transition">
                        Inspect &amp; Unmask Entered Payload
                    </button>
                </div>

                <div class="softpink-box rounded-2xl p-4">
                    <p class="text-xs font-extrabold uppercase tracking-wider mb-2">Or Click a Sample Below to Auto-Fill &amp; Test:</p>
                    <div class="flex flex-wrap gap-2">
                        <button onclick="loadDemo('duitnow_valid')" class="text-xs softpink-btn font-extrabold px-3 py-1.5 rounded-lg transition">
                            Safe DuitNow Merchant
                        </button>
                        <button onclick="loadDemo('duitnow_tampered')" class="text-xs softpink-btn font-extrabold px-3 py-1.5 rounded-lg transition">
                            Danger: Tampered DuitNow CRC
                        </button>
                        <button onclick="loadDemo('phishing_url')" class="text-xs softpink-btn font-extrabold px-3 py-1.5 rounded-lg transition">
                            Danger: Fake DuitNow URL
                        </button>
                        <button onclick="loadDemo('safe_url')" class="text-xs softpink-btn font-extrabold px-3 py-1.5 rounded-lg transition">
                            Safe: Official PayNet URL
                        </button>
                    </div>
                </div>
            </div>

            <div id="loading-box" class="hidden mt-8 text-center py-6 softpink-highlight-box rounded-2xl">
                <div class="inline-block animate-spin rounded-full h-10 w-10 border-4 border-[#061437] border-t-transparent"></div>
                <p class="mt-2 text-sm font-extrabold">Auto-captured! Running Dual-Branch Security Checks...</p>
            </div>

            <div id="result-box" class="hidden mt-8 rounded-2xl softpink-highlight-box overflow-hidden transition-all">
                <div id="result-header" class="p-5 flex items-center justify-between softpink-box border-b-2 border-[#260000]">
                    <div>
                        <span id="result-category" class="text-xs font-extrabold uppercase tracking-wider"></span>
                        <h2 id="result-verdict" class="text-2xl md:text-3xl font-extrabold mt-0.5"></h2>
                    </div>
                    <span id="result-icon" class="text-xl font-extrabold px-3.5 py-1.5 rounded-lg softpink-highlight-box"></span>
                </div>

                <div class="p-6 space-y-5">
                    <p id="result-summary" class="font-extrabold text-base"></p>

                    <div class="softpink-box rounded-xl p-4">
                        <h3 class="text-xs font-extrabold uppercase tracking-wider mb-3">Decoded Payload Inspection</h3>
                        <dl id="result-details" class="grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm"></dl>
                    </div>

                    <div>
                        <h3 class="text-xs font-extrabold uppercase tracking-wider mb-2">Security Engine Findings</h3>
                        <ul id="result-reasons" class="space-y-2 text-sm font-bold"></ul>
                    </div>
                </div>
            </div>

        </div>
    </main>

    <footer class="text-center py-6 px-4 text-xs font-extrabold maroon-header border-t-2 border-[#260000]">
        <span class="softpink-box px-4 py-2 rounded-xl inline-block">
            UNMASK-QR • Final Year Project by Nur Farzana Nisa bt Mohamad Fadzil • Zero-Retention Security Architecture
        </span>
    </footer>

    <script>
        let html5QrCode = null;
        let isHandlingCapture = false;
        let lastCapturedText = '';
        let lastCaptureTime = 0;

        function createQrScannerInstance() {
            return new Html5Qrcode("reader", {
                formatsToSupport: [Html5QrcodeSupportedFormats.QR_CODE],
                experimentalFeatures: {
                    useBarCodeDetectorIfSupported: true
                }
            });
        }

        function dynamicQrBox(viewfinderWidth, viewfinderHeight) {
            const minEdge = Math.min(viewfinderWidth, viewfinderHeight);
            const size = Math.max(200, Math.floor(minEdge * 0.75));
            return { width: size, height: size };
        }

        function switchTab(tab) {
            ['camera', 'upload', 'manual'].forEach(t => {
                document.getElementById('panel-' + t).classList.add('hidden');
                const btn = document.getElementById('tab-' + t);
                btn.className = 'py-2.5 px-3 rounded-xl font-extrabold text-sm transition softpink-btn';
            });
            document.getElementById('panel-' + tab).classList.remove('hidden');
            const activeBtn = document.getElementById('tab-' + tab);
            activeBtn.className = 'py-2.5 px-3 rounded-xl font-extrabold text-sm transition softpink-btn-active';

            if (tab !== 'camera') stopCamera();
        }

        function setAutoStatus(msg) {
            const el = document.getElementById('auto-status');
            if (el) el.textContent = msg;
        }

        function startCamera() {
            isHandlingCapture = false;
            document.getElementById('btn-scan-again').classList.add('hidden');
            if (!html5QrCode) {
                html5QrCode = createQrScannerInstance();
            }
            if (html5QrCode.isScanning) {
                setAutoStatus("Auto-Capture ACTIVE: Hold DuitNow QR ~15–25 cm away");
                return;
            }
            setAutoStatus("Starting camera for instant DuitNow QR auto-capture...");
            html5QrCode.start(
                { facingMode: "environment" },
                { fps: 10, qrbox: dynamicQrBox },
                (decodedText) => {
                    const autoEnabled = document.getElementById('auto-capture-toggle').checked;
                    const now = Date.now();
                    if (!autoEnabled || isHandlingCapture) return;
                    if (decodedText === lastCapturedText && (now - lastCaptureTime) < 3000) return;

                    isHandlingCapture = true;
                    lastCapturedText = decodedText;
                    lastCaptureTime = now;
                    setAutoStatus("QR AUTO-CAPTURED! Pausing camera to inspect...");

                    if (html5QrCode && html5QrCode.isScanning) {
                        html5QrCode.pause(true);
                    }
                    document.getElementById('btn-scan-again').classList.remove('hidden');
                    analyzePayload(decodedText);
                },
                () => {}
            ).then(() => {
                setAutoStatus("Auto-Capture ACTIVE: Hold DuitNow QR inside the box with clear lighting");
            }).catch(() => {
                setAutoStatus("Camera unavailable—use '2. Upload QR Image' or '3. Type / Paste / Demo'");
                alert("Camera access denied or unavailable on this device. Try 'Upload QR Image' or 'Type / Paste / Demo'.");
            });
        }

        function resumeAutoScan() {
            isHandlingCapture = false;
            document.getElementById('btn-scan-again').classList.add('hidden');
            if (html5QrCode && html5QrCode.isScanning) {
                try {
                    html5QrCode.resume();
                    setAutoStatus("Auto-Capture ACTIVE: Ready for next QR code");
                } catch (e) {
                    startCamera();
                }
            } else {
                startCamera();
            }
        }

        function stopCamera() {
            isHandlingCapture = false;
            document.getElementById('btn-scan-again').classList.add('hidden');
            if (html5QrCode && html5QrCode.isScanning) {
                html5QrCode.stop().catch(() => {});
            }
            setAutoStatus("Camera stopped");
        }

        function scanImageFile(event) {
            const file = event.target.files[0];
            if (!file) return;
            const fileScanner = new Html5Qrcode("file-reader-hidden", {
                formatsToSupport: [Html5QrcodeSupportedFormats.QR_CODE],
                experimentalFeatures: {
                    useBarCodeDetectorIfSupported: true
                }
            });
            fileScanner.scanFile(file, true)
                .then(decodedText => analyzePayload(decodedText))
                .catch(() => alert("Could not detect a valid QR code in that image. Please try a clearer image."));
        }

        function loadDemo(type) {
            const box = document.getElementById('manual-payload');
            const demos = {
                'duitnow_valid': '00020101021126370013MY.COM.PAYNET011601234567890123455204581253034585802MY5917KEDAI KOPI MAKCIK6009SHAH ALAM630438E6',
                'duitnow_tampered': '00020101021126370013MY.COM.PAYNET011601234567890123455204581253034585802MY5917SCAMMER SYNDICATE6009SHAH ALAM630438E6',
                'phishing_url': 'http://duitnow-claim-my.com/verify-reward',
                'safe_url': 'https://paynet.my'
            };
            box.value = demos[type];
            analyzePayload(demos[type]);
        }

        async function analyzePayload(payload) {
            if (!payload || !payload.trim()) {
                alert("Please scan or enter a QR payload first.");
                return;
            }

            document.getElementById('loading-box').classList.remove('hidden');
            document.getElementById('result-box').classList.add('hidden');

            try {
                const response = await fetch(window.location.href, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ payload: payload.trim() })
                });
                const data = await response.json();

                document.getElementById('loading-box').classList.add('hidden');
                if (data.error) {
                    alert("Error: " + data.error);
                    return;
                }
                renderResult(data);
            } catch (err) {
                document.getElementById('loading-box').classList.add('hidden');
                alert("Failed to process request. Please try again.");
            }
        }

        function renderResult(data) {
            const box = document.getElementById('result-box');
            const icon = document.getElementById('result-icon');

            icon.textContent = (data.verdict === 'Safe') ? 'SAFE' : 'DANGER';

            document.getElementById('result-category').textContent = data.category;
            document.getElementById('result-verdict').textContent = data.verdict_label || ('VERDICT: ' + data.verdict.toUpperCase());
            document.getElementById('result-summary').textContent = data.summary;

            const detailsEl = document.getElementById('result-details');
            detailsEl.innerHTML = '';
            for (const [key, val] of Object.entries(data.details)) {
                detailsEl.innerHTML += `
                    <div class="softpink-highlight-box p-2.5 rounded-lg">
                        <dt class="text-xs font-extrabold uppercase">${key}</dt>
                        <dd class="font-bold break-all mt-0.5">${val}</dd>
                    </div>
                `;
            }

            const reasonsEl = document.getElementById('result-reasons');
            reasonsEl.innerHTML = '';
            data.reasons.forEach(reason => {
                reasonsEl.innerHTML += `
                    <li class="flex items-start gap-2 softpink-box p-2.5 rounded-lg">
                        <span class="font-extrabold">-</span>
                        <span>${reason}</span>
                    </li>
                `;
            });

            box.classList.remove('hidden');
            box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
    </script>
</body>
</html>