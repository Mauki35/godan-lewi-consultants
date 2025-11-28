<?php
// backend/book.php
// Booking handler using PHP mail() instead of PHPMailer
// Stores bookings in MySQL, CSV backup, validates inputs, rate-limits, reCAPTCHA

// Load .env if available
if (file_exists(__DIR__ . '/../vendor/autoload.php')) {
    require_once __DIR__ . '/../vendor/autoload.php';
    if (file_exists(__DIR__ . '/../.env')) {
        $dotenv = Dotenv\Dotenv::createImmutable(dirname(__DIR__));
        $dotenv->safeLoad();
    }
}

// ====== CONFIG ======
$ADMIN_EMAIL = getenv('ADMIN_EMAIL') ?: 'lewiconsultantsltd@gmail.com';
$FROM_EMAIL  = getenv('FROM_EMAIL') ?: 'no-reply@godanandlewiconsultants.com';
$SITE_NAME   = getenv('SITE_NAME') ?: 'Godan & Lewi Consultants';

// DB
$db_host = getenv('DB_HOST') ?: '127.0.0.1';
$db_port = getenv('DB_PORT') ?: '3306';
$db_name = getenv('DB_NAME') ?: 'bookings_db';
$db_user = getenv('DB_USER') ?: 'root';
$db_pass = getenv('DB_PASS') ?: '';

// reCAPTCHA
$recaptcha_secret = getenv('RECAPTCHA_SECRET') ?: '';
$recaptcha_threshold = floatval(getenv('RECAPTCHA_THRESHOLD') ?: 0.5);

// Rate limit
$RATE_LIMIT_PER_HOUR = intval(getenv('RATE_LIMIT_PER_HOUR') ?: 5);

// Paths
$csvPath = __DIR__ . '/data/bookings.csv';
$logPath = __DIR__ . '/logs/bookings.log';
@mkdir(dirname($csvPath), 0755, true);
@mkdir(dirname($logPath), 0755, true);

// ====== Helpers ======
function log_msg($msg){
    global $logPath;
    $time = (new DateTime())->format(DateTime::ATOM);
    error_log("[{$time}] " . $msg . "\n", 3, $logPath);
}

function respond_and_exit($success=true, $message='', $redirect = '../thankyou.html'){
    $accept = $_SERVER['HTTP_ACCEPT'] ?? '';
    if (strpos($accept,'application/json') !== false || (isset($_SERVER['HTTP_X_REQUESTED_WITH']) && strtolower($_SERVER['HTTP_X_REQUESTED_WITH']) === 'xmlhttprequest')){
        header('Content-Type: application/json');
        echo json_encode(['success'=>$success,'message'=>$message]);
        exit;
    }
    if ($success){
        header('Location: ' . $redirect);
        exit;
    }
    http_response_code(400);
    echo "<h2>There was a problem with your booking:</h2>";
    echo "<p>".htmlspecialchars($message, ENT_QUOTES, 'UTF-8')."</p>";
    echo "<p><a href='../booking.html'>Go back to booking</a></p>";
    exit;
}

function sanitize_text($v){
    return mb_substr(trim(htmlspecialchars($v ?? '', ENT_QUOTES, 'UTF-8')), 0, 1000);
}

// ====== ENTRY ======
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: ../booking.html');
    exit;
}

// Collect inputs
$name_raw    = $_POST['name'] ?? '';
$email_raw   = $_POST['email'] ?? '';
$phone_raw   = $_POST['phone'] ?? '';
$service_raw = $_POST['service'] ?? '';
$date_raw    = $_POST['date'] ?? '';
$time_raw    = $_POST['time'] ?? '';
$notes_raw   = $_POST['notes'] ?? '';
$recaptcha_response = $_POST['g-recaptcha-response'] ?? '';

// Sanitize + validate
$name    = sanitize_text($name_raw);
$email   = filter_var(trim($email_raw), FILTER_VALIDATE_EMAIL) ? trim($email_raw) : '';
$phone   = sanitize_text($phone_raw);
$service = sanitize_text($service_raw);
$notes   = sanitize_text($notes_raw);

$date = null;
$time = null;
$errors = [];

if (!$name)    $errors[] = 'Name is required';
if (!$email)   $errors[] = 'A valid email is required';
if (!$phone)   $errors[] = 'Phone is required';
if (!$service) $errors[] = 'Service is required';

// Date validation
if ($date_raw){
    $d = DateTime::createFromFormat('Y-m-d', $date_raw);
    if ($d && $d->format('Y-m-d') === $date_raw){
        $date = $d->format('Y-m-d');
    } else {
        $errors[] = 'Date must be in YYYY-MM-DD format';
    }
} else $errors[] = 'Date is required';

// Time validation
if ($time_raw){
    $t = DateTime::createFromFormat('H:i', $time_raw) ?: DateTime::createFromFormat('H:i:s', $time_raw);
    if ($t) $time = $t->format('H:i:s');
    else $errors[] = 'Time must be in HH:MM format';
} else $errors[] = 'Time is required';

// Loose phone check
if ($phone && !preg_match('/^[0-9\s+\-()]{6,20}$/', $phone)){
    $errors[] = 'Phone number looks invalid';
}

// reCAPTCHA
if ($recaptcha_secret && $recaptcha_response){
    $rec_url = 'https://www.google.com/recaptcha/api/siteverify';
    $data = http_build_query([
        'secret' => $recaptcha_secret,
        'response' => $recaptcha_response,
        'remoteip' => $_SERVER['REMOTE_ADDR'] ?? ''
    ]);
    $opts = ['http' => [
        'method' => 'POST',
        'header' => "Content-type: application/x-www-form-urlencoded\r\n",
        'content' => $data,
        'timeout' => 5
    ]];
    $context  = stream_context_create($opts);
    $result = @file_get_contents($rec_url, false, $context);
    if ($result === false){
        log_msg('Failed contacting reCAPTCHA server');
        $errors[] = 'reCAPTCHA verification failed (network)';
    } else {
        $res = json_decode($result, true);
        if (!isset($res['success']) || $res['success'] !== true){
            log_msg('reCAPTCHA failed: '.json_encode($res));
            $errors[] = 'reCAPTCHA verification failed';
        } else if (isset($res['score']) && $res['score'] < $recaptcha_threshold){
            log_msg('reCAPTCHA score too low: '.$res['score']);
            $errors[] = 'reCAPTCHA verification failed (low score)';
        }
    }
} elseif ($recaptcha_secret) {
    $errors[] = 'reCAPTCHA verification failed (no response)';
}

if (!empty($errors)){
    log_msg('Validation errors: '.implode('; ',$errors));
    respond_and_exit(false, implode("\n", $errors));
}

$ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';

// ====== Connect to DB ======
$pdo = null;
try{
    $dsn = "mysql:host={$db_host};port={$db_port};dbname={$db_name};charset=utf8mb4";
    $pdo = new PDO($dsn, $db_user, $db_pass, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
} catch (Exception $e){
    log_msg('DB connection failed: '.$e->getMessage());
    $pdo = null; // fallback to CSV only
}

// ====== Rate limiting ======
try{
    if ($pdo){
        $stmt = $pdo->prepare("SELECT COUNT(*) AS cnt FROM bookings WHERE ip=? AND created_at >= (NOW() - INTERVAL 1 HOUR)");
        $stmt->execute([$ip]);
        $row = $stmt->fetch();
        if ($row && $row['cnt'] >= $RATE_LIMIT_PER_HOUR){
            log_msg("Rate-limit blocked for IP: $ip");
            respond_and_exit(false, "You have reached the booking limit. Try again later.");
        }
    }
}catch(Exception $e){
    log_msg("Rate-limit check failed: ".$e->getMessage());
}

// ====== Insert booking ======
$booking_id = null;
try{
    if ($pdo){
        $stmt = $pdo->prepare("INSERT INTO bookings (name,email,phone,service,date,time,notes,ip) VALUES (?,?,?,?,?,?,?,?)");
        $stmt->execute([$name,$email,$phone,$service,$date,$time,$notes,$ip]);
        $booking_id = $pdo->lastInsertId();
    }
}catch(Exception $e){
    log_msg("DB insert failed: ".$e->getMessage());
    $pdo = null; // fallback
}

// ====== CSV Backup ======
try{
    $csv = fopen($csvPath, 'a');
    fputcsv($csv, [$name,$email,$phone,$service,$date,$time,$notes,$ip,date('Y-m-d H:i:s')]);
    fclose($csv);
}catch(Exception $e){
    log_msg("CSV backup failed: ".$e->getMessage());
}

// ====== Send email using mail() ======
$to = $ADMIN_EMAIL;
$subject = "New Booking - $SITE_NAME";
$message = "New booking received:\n\nName: $name\nEmail: $email\nPhone: $phone\nService: $service\nDate: $date\nTime: $time\nNotes: $notes\n\nIP: $ip\nBooking ID: $booking_id";
$headers = "From: $FROM_EMAIL\r\nReply-To: $email\r\nContent-Type: text/plain; charset=UTF-8\r\n";

@mail($to, $subject, $message, $headers);

// ====== Final Response ======
respond_and_exit(true, "Booking successful!");
?>
