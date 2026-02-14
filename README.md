-- Create database
CREATE DATABASE IF NOT EXISTS bizgenie_secure;
USE bizgenie_secure;

-- Users table with enhanced security
CREATE TABLE users (
    id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    salt VARCHAR(64) NOT NULL,
    two_factor_secret VARCHAR(255),
    two_factor_enabled BOOLEAN DEFAULT FALSE,
    role ENUM('admin', 'manager', 'viewer') DEFAULT 'viewer',
    login_attempts INT DEFAULT 0,
    last_login_ip VARCHAR(45),
    last_login_time DATETIME,
    account_locked BOOLEAN DEFAULT FALSE,
    lock_reason TEXT,
    password_last_changed DATETIME,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_email (email),
    INDEX idx_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Session management
CREATE TABLE sessions (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT NOT NULL,
    session_token VARCHAR(255) UNIQUE NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    user_agent TEXT,
    expires_at DATETIME NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_token (session_token),
    INDEX idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Audit logs
CREATE TABLE audit_logs (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT,
    action VARCHAR(100) NOT NULL,
    ip_address VARCHAR(45),
    user_agent TEXT,
    details JSON,
    severity ENUM('info', 'warning', 'critical') DEFAULT 'info',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_user (user_id),
    INDEX idx_action (action),
    INDEX idx_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Failed login attempts
CREATE TABLE failed_logins (
    id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(100),
    ip_address VARCHAR(45),
    attempted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_ip (ip_address),
    INDEX idx_attempted (attempted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Rate limiting
CREATE TABLE rate_limits (
    id INT PRIMARY KEY AUTO_INCREMENT,
    ip_address VARCHAR(45) NOT NULL,
    endpoint VARCHAR(100) NOT NULL,
    request_count INT DEFAULT 1,
    first_request TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_request TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY unique_ip_endpoint (ip_address, endpoint),
    INDEX idx_ip (ip_address),
    INDEX idx_last_request (last_request)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- API keys for integrations
CREATE TABLE api_keys (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT NOT NULL,
    api_key VARCHAR(255) UNIQUE NOT NULL,
    api_secret VARCHAR(255) NOT NULL,
    name VARCHAR(100) NOT NULL,
    permissions JSON,
    last_used DATETIME,
    expires_at DATETIME,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_api_key (api_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Encrypted business data
CREATE TABLE business_data (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT NOT NULL,
    data_key VARCHAR(100) NOT NULL,
    encrypted_data TEXT NOT NULL,
    iv VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_user_key (user_id, data_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Insert default admin user (password: Admin@123456 - CHANGE THIS!)
INSERT INTO users (username, email, password_hash, salt, role, two_factor_enabled) VALUES 
('admin', 'admin@bizgenie.ai', 
 '$2y$10$YourHashedPasswordHere', 
 'random_salt_here', 
 'admin', 
 FALSE);
 <?php
// config.php - Secure configuration

// Error reporting (disable in production)
error_reporting(E_ALL);
ini_set('display_errors', 0);
ini_set('log_errors', 1);
ini_set('error_log', '/var/log/bizgenie/error.log');

// Security headers
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("X-XSS-Protection: 1; mode=block");
header("Referrer-Policy: strict-origin-when-cross-origin");
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; img-src 'self' data:; font-src 'self' https://cdnjs.cloudflare.com; connect-src 'self'");

// Database configuration
define('DB_HOST', 'localhost');
define('DB_NAME', 'bizgenie_secure');
define('DB_USER', 'bizgenie_user');
define('DB_PASS', 'StrongPassword123!');
define('DB_CHARSET', 'utf8mb4');

// Security configuration
define('SALT_LENGTH', 32);
define('HASH_ALGO', PASSWORD_ARGON2ID);
define('SESSION_TIMEOUT', 3600); // 1 hour
define('MAX_LOGIN_ATTEMPTS', 5);
define('LOCKOUT_TIME', 900); // 15 minutes
define('RATE_LIMIT', 100); // requests per minute
define('CSRF_TOKEN_LENGTH', 32);
define('ENCRYPTION_KEY', 'Your-32-Character-Encryption-Key-Here!');
define('ENCRYPTION_METHOD', 'AES-256-CBC');

// Paths
define('BASE_PATH', dirname(__FILE__));
define('UPLOAD_PATH', BASE_PATH . '/uploads');
define('LOG_PATH', '/var/log/bizgenie');

// Create log directory if not exists
if (!file_exists(LOG_PATH)) {
    mkdir(LOG_PATH, 0750, true);
}

// Session configuration
ini_set('session.cookie_httponly', 1);
ini_set('session.cookie_secure', 1);
ini_set('session.use_only_cookies', 1);
ini_set('session.cookie_samesite', 'Strict');
ini_set('session.gc_maxlifetime', SESSION_TIMEOUT);
ini_set('session.cookie_lifetime', 0);

// Time zone
date_default_timezone_set('UTC');

// Database connection with error handling
class Database {
    private static $instance = null;
    private $connection;
    
    private function __construct() {
        try {
            $dsn = "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=" . DB_CHARSET;
            $options = [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
                PDO::MYSQL_ATTR_FOUND_ROWS => true,
                PDO::MYSQL_ATTR_SSL_CA => '/etc/ssl/certs/ca-certificates.crt',
                PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true,
            ];
            
            $this->connection = new PDO($dsn, DB_USER, DB_PASS, $options);
        } catch (PDOException $e) {
            error_log("Database connection failed: " . $e->getMessage());
            throw new Exception("Database connection failed");
        }
    }
    
    public static function getInstance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance->connection;
    }
}
?>
<?php
// Security.php - Core security functions

require_once 'config.php';

class Security {
    
    // Generate CSRF token
    public static function generateCSRFToken() {
        if (!isset($_SESSION['csrf_token'])) {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(CSRF_TOKEN_LENGTH));
            $_SESSION['csrf_token_time'] = time();
        }
        return $_SESSION['csrf_token'];
    }
    
    // Verify CSRF token
    public static function verifyCSRFToken($token) {
        if (!isset($_SESSION['csrf_token']) || $token !== $_SESSION['csrf_token']) {
            self::logSecurityEvent('CSRF token mismatch', 'warning');
            return false;
        }
        
        // Token expires after 1 hour
        if (time() - $_SESSION['csrf_token_time'] > 3600) {
            unset($_SESSION['csrf_token']);
            return false;
        }
        
        return true;
    }
    
    // Rate limiting
    public static function checkRateLimit($endpoint = 'default') {
        $ip = $_SERVER['REMOTE_ADDR'];
        $db = Database::getInstance();
        
        // Clean old entries
        $stmt = $db->prepare("DELETE FROM rate_limits WHERE last_request < DATE_SUB(NOW(), INTERVAL 1 HOUR)");
        $stmt->execute();
        
        // Get current count
        $stmt = $db->prepare("SELECT request_count FROM rate_limits WHERE ip_address = ? AND endpoint = ?");
        $stmt->execute([$ip, $endpoint]);
        $result = $stmt->fetch();
        
        if ($result) {
            if ($result['request_count'] >= RATE_LIMIT) {
                self::logSecurityEvent("Rate limit exceeded for IP: $ip", 'warning');
                return false;
            }
            
            $stmt = $db->prepare("UPDATE rate_limits SET request_count = request_count + 1 WHERE ip_address = ? AND endpoint = ?");
            $stmt->execute([$ip, $endpoint]);
        } else {
            $stmt = $db->prepare("INSERT INTO rate_limits (ip_address, endpoint) VALUES (?, ?)");
            $stmt->execute([$ip, $endpoint]);
        }
        
        return true;
    }
    
    // Encrypt data
    public static function encryptData($data) {
        $iv = openssl_random_pseudo_bytes(openssl_cipher_iv_length(ENCRYPTION_METHOD));
        $encrypted = openssl_encrypt(
            $data,
            ENCRYPTION_METHOD,
            ENCRYPTION_KEY,
            0,
            $iv
        );
        
        return [
            'data' => base64_encode($encrypted),
            'iv' => base64_encode($iv)
        ];
    }
    
    // Decrypt data
    public static function decryptData($encryptedData, $iv) {
        return openssl_decrypt(
            base64_decode($encryptedData),
            ENCRYPTION_METHOD,
            ENCRYPTION_KEY,
            0,
            base64_decode($iv)
        );
    }
    
    // Hash password with Argon2id
    public static function hashPassword($password) {
        return password_hash($password, PASSWORD_ARGON2ID, [
            'memory_cost' => 1<<17, // 128MB
            'time_cost' => 4,
            'threads' => 3
        ]);
    }
    
    // Generate secure random string
    public static function generateSecureString($length = 32) {
        return bin2hex(random_bytes($length / 2));
    }
    
    // Log security events
    public static function logSecurityEvent($action, $severity = 'info', $details = []) {
        $db = Database::getInstance();
        $userId = $_SESSION['user_id'] ?? null;
        $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
        $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? 'unknown';
        
        $stmt = $db->prepare("
            INSERT INTO audit_logs (user_id, action, ip_address, user_agent, details, severity) 
            VALUES (?, ?, ?, ?, ?, ?)
        ");
        
        $stmt->execute([
            $userId,
            $action,
            $ip,
            $userAgent,
            json_encode($details),
            $severity
        ]);
        
        // Also log to file for critical events
        if ($severity === 'critical') {
            error_log("[SECURITY][CRITICAL] $action - IP: $ip - User: $userId");
        }
    }
    
    // Check if IP is blocked
    public static function isIPBlocked() {
        $ip = $_SERVER['REMOTE_ADDR'];
        $db = Database::getInstance();
        
        $stmt = $db->prepare("
            SELECT COUNT(*) as attempts 
            FROM failed_logins 
            WHERE ip_address = ? 
            AND attempted_at > DATE_SUB(NOW(), INTERVAL 15 MINUTE)
        ");
        $stmt->execute([$ip]);
        $result = $stmt->fetch();
        
        return $result['attempts'] >= MAX_LOGIN_ATTEMPTS;
    }
    
    // Sanitize input
    public static function sanitizeInput($data) {
        if (is_array($data)) {
            return array_map([self::class, 'sanitizeInput'], $data);
        }
        
        $data = trim($data);
        $data = stripslashes($data);
        $data = htmlspecialchars($data, ENT_QUOTES, 'UTF-8');
        
        return $data;
    }
    
    // Validate email
    public static function validateEmail($email) {
        return filter_var($email, FILTER_VALIDATE_EMAIL) && 
               preg_match('/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/', $email);
    }
    
    // Password strength check
    public static function checkPasswordStrength($password) {
        $strength = 0;
        $messages = [];
        
        if (strlen($password) < 12) {
            $messages[] = "Password must be at least 12 characters";
        } else {
            $strength += 20;
        }
        
        if (preg_match('/[A-Z]/', $password)) {
            $strength += 20;
        } else {
            $messages[] = "Include at least one uppercase letter";
        }
        
        if (preg_match('/[a-z]/', $password)) {
            $strength += 20;
        } else {
            $messages[] = "Include at least one lowercase letter";
        }
        
        if (preg_match('/[0-9]/', $password)) {
            $strength += 20;
        } else {
            $messages[] = "Include at least one number";
        }
        
        if (preg_match('/[^a-zA-Z0-9]/', $password)) {
            $strength += 20;
        } else {
            $messages[] = "Include at least one special character";
        }
        
        return [
            'strength' => $strength,
            'messages' => $messages,
            'is_strong' => $strength >= 80
        ];
    }
}
?>
<?php
// Auth.php - Authentication handling

require_once 'Security.php';

class Auth {
    private $db;
    
    public function __construct() {
        $this->db = Database::getInstance();
        
        // Start secure session
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
        
        // Regenerate session ID periodically
        if (!isset($_SESSION['last_regeneration'])) {
            $this->regenerateSession();
        } else {
            $interval = time() - $_SESSION['last_regeneration'];
            if ($interval > 300) { // Regenerate every 5 minutes
                $this->regenerateSession();
            }
        }
    }
    
    private function regenerateSession() {
        session_regenerate_id(true);
        $_SESSION['last_regeneration'] = time();
    }
    
    // Login function
    public function login($username, $password, $remember = false) {
        try {
            // Check rate limit
            if (!Security::checkRateLimit('login')) {
                Security::logSecurityEvent('Rate limit exceeded for login', 'warning');
                return ['success' => false, 'message' => 'Too many login attempts. Please try again later.'];
            }
            
            // Check if IP is blocked
            if (Security::isIPBlocked()) {
                Security::logSecurityEvent('Blocked IP attempted login', 'critical');
                return ['success' => false, 'message' => 'IP address temporarily blocked'];
            }
            
            // Get user
            $stmt = $this->db->prepare("SELECT * FROM users WHERE username = ? OR email = ?");
            $stmt->execute([$username, $username]);
            $user = $stmt->fetch();
            
            if (!$user) {
                $this->logFailedAttempt($username);
                return ['success' => false, 'message' => 'Invalid credentials'];
            }
            
            // Check if account is locked
            if ($user['account_locked']) {
                Security::logSecurityEvent('Attempted login to locked account', 'warning', ['user_id' => $user['id']]);
                return ['success' => false, 'message' => 'Account is locked. Contact administrator.'];
            }
            
            // Verify password
            if (!password_verify($password, $user['password_hash'])) {
                $this->logFailedAttempt($username);
                
                // Increment login attempts
                $stmt = $this->db->prepare("UPDATE users SET login_attempts = login_attempts + 1 WHERE id = ?");
                $stmt->execute([$user['id']]);
                
                // Lock account if too many attempts
                if ($user['login_attempts'] + 1 >= MAX_LOGIN_ATTEMPTS) {
                    $this->lockAccount($user['id'], 'Too many failed login attempts');
                }
                
                return ['success' => false, 'message' => 'Invalid credentials'];
            }
            
            // Check if password needs to be changed (every 90 days)
            if ($user['password_last_changed']) {
                $daysSinceChange = (time() - strtotime($user['password_last_changed'])) / 86400;
                if ($daysSinceChange > 90) {
                    $_SESSION['require_password_change'] = true;
                }
            }
            
            // Reset login attempts
            $stmt = $this->db->prepare("UPDATE users SET login_attempts = 0, last_login_ip = ?, last_login_time = NOW() WHERE id = ?");
            $stmt->execute([$_SERVER['REMOTE_ADDR'], $user['id']]);
            
            // Set session
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['user_role'] = $user['role'];
            $_SESSION['login_time'] = time();
            $_SESSION['fingerprint'] = $this->generateFingerprint();
            
            // Create session token for remember me
            if ($remember) {
                $this->createRememberToken($user['id']);
            }
            
            // Log successful login
            Security::logSecurityEvent('Successful login', 'info', ['username' => $username]);
            
            return ['success' => true, 'user' => $user];
            
        } catch (Exception $e) {
            error_log("Login error: " . $e->getMessage());
            return ['success' => false, 'message' => 'Login failed. Please try again.'];
        }
    }
    
    // Logout
    public function logout() {
        // Delete session from database
        if (isset($_SESSION['session_token'])) {
            $stmt = $this->db->prepare("DELETE FROM sessions WHERE session_token = ?");
            $stmt->execute([$_SESSION['session_token']]);
        }
        
        // Clear remember me cookie
        if (isset($_COOKIE['remember_token'])) {
            setcookie('remember_token', '', time() - 3600, '/', '', true, true);
        }
        
        Security::logSecurityEvent('User logout', 'info');
        
        // Destroy session
        $_SESSION = array();
        session_destroy();
    }
    
    // Check if user is authenticated
    public function isAuthenticated() {
        if (!isset($_SESSION['user_id'])) {
            return $this->checkRememberToken();
        }
        
        // Verify session fingerprint
        if (!isset($_SESSION['fingerprint']) || $_SESSION['fingerprint'] !== $this->generateFingerprint()) {
            $this->logout();
            return false;
        }
        
        // Check session timeout
        if (time() - $_SESSION['login_time'] > SESSION_TIMEOUT) {
            $this->logout();
            return false;
        }
        
        return true;
    }
    
    // Generate browser fingerprint
    private function generateFingerprint() {
        return hash('sha256', 
            $_SERVER['HTTP_USER_AGENT'] . 
            $_SERVER['REMOTE_ADDR'] . 
            session_id()
        );
    }
    
    // Create remember me token
    private function createRememberToken($userId) {
        $token = Security::generateSecureString(64);
        $hashedToken = password_hash($token, PASSWORD_DEFAULT);
        $expires = date('Y-m-d H:i:s', strtotime('+30 days'));
        
        $stmt = $this->db->prepare("
            INSERT INTO sessions (user_id, session_token, ip_address, user_agent, expires_at) 
            VALUES (?, ?, ?, ?, ?)
        ");
        
        $stmt->execute([
            $userId,
            $hashedToken,
            $_SERVER['REMOTE_ADDR'],
            $_SERVER['HTTP_USER_AGENT'],
            $expires
        ]);
        
        // Set cookie (secure, httponly)
        setcookie('remember_token', $token, time() + (86400 * 30), '/', '', true, true);
        $_SESSION['session_token'] = $hashedToken;
    }
    
    // Check remember me token
    private function checkRememberToken() {
        if (!isset($_COOKIE['remember_token'])) {
            return false;
        }
        
        $token = $_COOKIE['remember_token'];
        
        $stmt = $this->db->prepare("
            SELECT s.*, u.* 
            FROM sessions s 
            JOIN users u ON s.user_id = u.id 
            WHERE s.expires_at > NOW() 
            ORDER BY s.created_at DESC 
            LIMIT 1
        ");
        $stmt->execute();
        
        while ($session = $stmt->fetch()) {
            if (password_verify($token, $session['session_token'])) {
                // Restore session
                $_SESSION['user_id'] = $session['user_id'];
                $_SESSION['username'] = $session['username'];
                $_SESSION['user_role'] = $session['role'];
                $_SESSION['login_time'] = time();
                $_SESSION['fingerprint'] = $this->generateFingerprint();
                
                Security::logSecurityEvent('Session restored via remember token', 'info');
                return true;
            }
        }
        
        return false;
    }
    
    // Log failed attempt
    private function logFailedAttempt($username) {
        $stmt = $this->db->prepare("
            INSERT INTO failed_logins (username, ip_address) 
            VALUES (?, ?)
        ");
        $stmt->execute([$username, $_SERVER['REMOTE_ADDR']]);
    }
    
    // Lock account
    private function lockAccount($userId, $reason) {
        $stmt = $this->db->prepare("
            UPDATE users 
            SET account_locked = TRUE, lock_reason = ? 
            WHERE id = ?
        ");
        $stmt->execute([$reason, $userId]);
        
        Security::logSecurityEvent('Account locked', 'critical', ['user_id' => $userId, 'reason' => $reason]);
    }
    
    // 2FA setup
    public function setupTwoFactor($userId) {
        require_once 'vendor/robthree/twofactorauth/php'; // Use TwoFactorAuth library
        
        $tfa = new RobThree\Auth\TwoFactorAuth('BizGenie AI');
        $secret = $tfa->createSecret();
        
        $stmt = $this->db->prepare("UPDATE users SET two_factor_secret = ? WHERE id = ?");
        $stmt->execute([$secret, $userId]);
        
        return [
            'secret' => $secret,
            'qr' => $tfa->getQRCodeImageAsDataUri('BizGenie AI', $secret)
        ];
    }
    
    // Verify 2FA
    public function verifyTwoFactor($userId, $code) {
        $stmt = $this->db->prepare("SELECT two_factor_secret FROM users WHERE id = ?");
        $stmt->execute([$userId]);
        $user = $stmt->fetch();
        
        if (!$user || !$user['two_factor_secret']) {
            return false;
        }
        
        $tfa = new RobThree\Auth\TwoFactorAuth('BizGenie AI');
        return $tfa->verifyCode($user['two_factor_secret'], $code);
    }
}
?>
<?php
// admin/login.php - Secure admin login page

require_once '../Security.php';
require_once '../Auth.php';

$auth = new Auth();

// Redirect if already logged in
if ($auth->isAuthenticated()) {
    header('Location: dashboard.php');
    exit();
}

// Generate CSRF token
$csrf_token = Security::generateCSRFToken();

$error = '';
$success = '';

// Handle login
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Verify CSRF
    if (!Security::verifyCSRFToken($_POST['csrf_token'] ?? '')) {
        $error = 'Invalid security token';
    } else {
        $username = Security::sanitizeInput($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';
        $remember = isset($_POST['remember']);
        
        $result = $auth->login($username, $password, $remember);
        
        if ($result['success']) {
            // Check if 2FA is enabled
            if ($result['user']['two_factor_enabled']) {
                $_SESSION['2fa_user_id'] = $result['user']['id'];
                header('Location: 2fa-verify.php');
                exit();
            }
            
            header('Location: dashboard.php');
            exit();
        } else {
            $error = $result['message'];
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Admin Login - BizGenie AI</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            background: linear-gradient(135deg, #0a0a0f 0%, #1a1a2f 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
        }

        .login-container {
            max-width: 400px;
            width: 100%;
        }

        .login-box {
            background: rgba(26, 26, 36, 0.95);
            backdrop-filter: blur(10px);
            border: 1px solid rgba(139, 92, 246, 0.3);
            border-radius: 20px;
            padding: 40px;
            box-shadow: 0 20px 40px rgba(0, 0, 0, 0.5);
        }

        .login-header {
            text-align: center;
            margin-bottom: 30px;
        }

        .login-header h1 {
            background: linear-gradient(135deg, #8b5cf6 0%, #ec4899 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            font-size: 2rem;
            margin-bottom: 10px;
        }

        .login-header p {
            color: #a0a0b0;
        }

        .security-badge {
            display: flex;
            gap: 15px;
            justify-content: center;
            margin-bottom: 30px;
            padding: 10px;
            background: rgba(0, 0, 0, 0.3);
            border-radius: 10px;
        }

        .security-badge span {
            color: #10b981;
            font-size: 0.9rem;
            display: flex;
            align-items: center;
            gap: 5px;
        }

        .security-badge i {
            color: #8b5cf6;
        }

        .form-group {
            margin-bottom: 20px;
        }

        .form-group label {
            display: block;
            color: #ffffff;
            margin-bottom: 8px;
            font-size: 0.9rem;
        }

        .input-group {
            position: relative;
        }

        .input-group i {
            position: absolute;
            left: 15px;
            top: 50%;
            transform: translateY(-50%);
            color: #6b6b7b;
        }

        .input-group input {
            width: 100%;
            padding: 12px 15px 12px 45px;
            background: rgba(10, 10, 15, 0.8);
            border: 1px solid #2a2a35;
            border-radius: 10px;
            color: #ffffff;
            font-size: 1rem;
            transition: all 0.3s;
        }

        .input-group input:focus {
            outline: none;
            border-color: #8b5cf6;
            box-shadow: 0 0 0 3px rgba(139, 92, 246, 0.2);
        }

        .password-toggle {
            position: absolute;
            right: 15px;
            top: 50%;
            transform: translateY(-50%);
            color: #6b6b7b;
            cursor: pointer;
        }

        .form-options {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
        }

        .remember-me {
            display: flex;
            align-items: center;
            gap: 8px;
            color: #a0a0b0;
            font-size: 0.9rem;
        }

        .remember-me input[type="checkbox"] {
            width: 16px;
            height: 16px;
            accent-color: #8b5cf6;
        }

        .forgot-password {
            color: #8b5cf6;
            text-decoration: none;
            font-size: 0.9rem;
        }

        .forgot-password:hover {
            text-decoration: underline;
        }

        .btn-login {
            width: 100%;
            padding: 14px;
            background: linear-gradient(135deg, #8b5cf6 0%, #ec4899 100%);
            border: none;
            border-radius: 10px;
            color: white;
            font-size: 1rem;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s;
            box-shadow: 0 4px 15px rgba(139, 92, 246, 0.3);
        }

        .btn-login:hover {
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(139, 92, 246, 0.4);
        }

        .error-message {
            background: rgba(239, 68, 68, 0.2);
            border: 1px solid #ef4444;
            color: #ef4444;
            padding: 12px;
            border-radius: 10px;
            margin-bottom: 20px;
            font-size: 0.9rem;
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .success-message {
            background: rgba(16, 185, 129, 0.2);
            border: 1px solid #10b981;
            color: #10b981;
            padding: 12px;
            border-radius: 10px;
            margin-bottom: 20px;
            font-size: 0.9rem;
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .login-footer {
            text-align: center;
            margin-top: 20px;
            color: #6b6b7b;
            font-size: 0.9rem;
        }

        .login-footer a {
            color: #8b5cf6;
            text-decoration: none;
        }

        .login-footer a:hover {
            text-decoration: underline;
        }

        .security-note {
            background: rgba(139, 92, 246, 0.1);
            border: 1px solid rgba(139, 92, 246, 0.3);
            border-radius: 10px;
            padding: 15px;
            margin-top: 20px;
            color: #a0a0b0;
            font-size: 0.9rem;
        }

        .security-note i {
            color: #8b5cf6;
            margin-right: 5px;
        }
    </style>
</head>
<body>
    <div class="login-container">
        <div class="login-box">
            <div class="login-header">
                <h1>BizGenie AI</h1>
                <p>Secure Admin Portal</p>
            </div>

            <div class="security-badge">
                <span><i class="fas fa-shield-alt"></i> 256-bit SSL</span>
                <span><i class="fas fa-lock"></i> Encrypted</span>
                <span><i class="fas fa-fingerprint"></i> 2FA Ready</span>
            </div>

            <?php if ($error): ?>
                <div class="error-message">
                    <i class="fas fa-exclamation-circle"></i>
                    <?php echo htmlspecialchars($error); ?>
                </div>
            <?php endif; ?>

            <?php if ($success): ?>
                <div class="success-message">
                    <i class="fas fa-check-circle"></i>
                    <?php echo htmlspecialchars($success); ?>
                </div>
            <?php endif; ?>

            <form method="POST" action="" id="loginForm">
                <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf_token); ?>">
                
                <div class="form-group">
                    <label>Username or Email</label>
                    <div class="input-group">
                        <i class="fas fa-user"></i>
                        <input type="text" name="username" placeholder="Enter username or email" required 
                               autocomplete="username" autofocus>
                    </div>
                </div>

                <div class="form-group">
                    <label>Password</label>
                    <div class="input-group">
                        <i class="fas fa-lock"></i>
                        <input type="password" name="password" id="password" 
                               placeholder="Enter password" required autocomplete="current-password">
                        <i class="fas fa-eye password-toggle" onclick="togglePassword()"></i>
                    </div>
                </div>

                <div class="form-options">
                    <label class="remember-me">
                        <input type="checkbox" name="remember" value="1">
                        <span>Remember me (30 days)</span>
                    </label>
                    <a href="forgot-password.php" class="forgot-password">Forgot password?</a>
                </div>

                <button type="submit" class="btn-login">
                    <i class="fas fa-sign-in-alt" style="margin-right: 8px;"></i>
                    Secure Login
                </button>
            </form>

            <div class="security-note">
                <i class="fas fa-shield-alt"></i>
                <strong>Security Notice:</strong> This is a secured area. All access attempts are logged 
                and monitored. Unauthorized access is prohibited.
            </div>

            <div class="login-footer">
                <p>© 2024 BizGenie AI. All rights reserved.</p>
                <p style="margin-top: 5px;">
                    <a href="#">Privacy Policy</a> • 
                    <a href="#">Security</a> • 
                    <a href="#">Accessibility</a>
                </p>
            </div>
        </div>
    </div>

    <script>
        function togglePassword() {
            const password = document.getElementById('password');
            const toggle = document.querySelector('.password-toggle');
            
            if (password.type === 'password') {
                password.type = 'text';
                toggle.classList.remove('fa-eye');
                toggle.classList.add('fa-eye-slash');
            } else {
                password.type = 'password';
                toggle.classList.remove('fa-eye-slash');
                toggle.classList.add('fa-eye');
            }
        }

        // Prevent form resubmission on page refresh
        if (window.history.replaceState) {
            window.history.replaceState(null, null, window.location.href);
        }

        // Add loading state to form
        document.getElementById('loginForm').addEventListener('submit', function(e) {
            const button = this.querySelector('.btn-login');
            button.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Authenticating...';
            button.disabled = true;
        });
    </script>
</body>
</html>
<?php
// admin/logout.php - Secure logout

require_once '../Security.php';
require_once '../Auth.php';

$auth = new Auth();

// Verify CSRF if POST request
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!Security::verifyCSRFToken($_POST['csrf_token'] ?? '')) {
        die('Invalid security token');
    }
}

$auth->logout();

// Redirect to login with success message
session_start();
$_SESSION['logout_message'] = 'You have been successfully logged out.';
header('Location: login.php');
exit();
?>
# admin/.htaccess - Apache security configuration

# Deny access to sensitive files
<FilesMatch "^\.">
    Order allow,deny
    Deny from all
</FilesMatch>

# Protect configuration files
<FilesMatch "^(config\.php|database\.php|security\.php|auth\.php)$">
    Order allow,deny
    Deny from all
</FilesMatch>

# Enable rewrite engine
RewriteEngine On

# Force HTTPS
RewriteCond %{HTTPS} off
RewriteRule ^(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]

# Security headers
<IfModule mod_headers.c>
    Header set X-Frame-Options "DENY"
    Header set X-Content-Type-Options "nosniff"
    Header set X-XSS-Protection "1; mode=block"
    Header set Referrer-Policy "strict-origin-when-cross-origin"
    Header set Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; img-src 'self' data:; font-src 'self' https://cdnjs.cloudflare.com; connect-src 'self'"
    Header always edit Set-Cookie (.*) "$1; HttpOnly; Secure; SameSite=Strict"
</IfModule>

# Disable directory browsing
Options -Indexes

# Protect against SQL injection
<IfModule mod_rewrite.c>
    RewriteCond %{QUERY_STRING} (\<|%3C).*script.*(\>|%3E) [NC,OR]
    RewriteCond %{QUERY_STRING} GLOBALS(=|\[|\%[0-9A-Z]{0,2}) [OR]
    RewriteCond %{QUERY_STRING} _REQUEST(=|\[|\%[0-9A-Z]{0,2})
    RewriteRule .* index.php [F,L]
</IfModule>

# Limit file upload size
php_value upload_max_filesize 10M
php_value post_max_size 10M
php_value max_execution_time 300
php_value max_input_time 300

# Disable PHP execution in uploads directory
<IfModule mod_alias.c>
    RedirectMatch 403 /uploads/.*\.php$
</IfModule>
# BizGenie AI - Secure Installation Guide

## System Requirements
- PHP 8.0 or higher
- MySQL 5.7 or higher
- Apache/Nginx web server
- SSL Certificate (Let's Encrypt recommended)
- 2GB RAM minimum
- 10GB storage minimum

## Security Requirements
- HTTPS enabled
- Firewall configured
- Regular backups setup
- Intrusion detection system (optional)

## Installation Steps

### 1. Server Setup
```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install required packages
sudo apt install apache2 mysql-server php8.0 php8.0-mysql php8.0-mbstring \
php8.0-xml php8.0-curl php8.0-zip php8.0-bcmath php8.0-gd -y

# Enable Apache modules
sudo a2enmod rewrite headers ssl

# Install SSL certificate (Let's Encrypt)
sudo apt install certbot python3-certbot-apache
sudo certbot --apache -d yourdomain.com
# Secure MySQL installation
sudo mysql_secure_installation

# Create database and user
mysql -u root -p
CREATE DATABASE bizgenie_secure CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'bizgenie_user'@'localhost' IDENTIFIED BY 'StrongPassword123!';
GRANT ALL PRIVILEGES ON bizgenie_secure.* TO 'bizgenie_user'@'localhost';
FLUSH PRIVILEGES;
EXIT;
# Import database structure
mysql -u bizgenie_user -p bizgenie_secure < database.sql
# Copy configuration files
cp config.example.php config.php

# Edit configuration
nano config.php

# Set proper permissions
chmod 640 config.php
chmod 750 uploads/
# Add to crontab (crontab -e)
# Daily backup at 2 AM
0 2 * * * /usr/bin/php /var/www/html/scripts/backup.php

# Clean old sessions every hour
0 * * * * /usr/bin/php /var/www/html/scripts/clean-sessions.php

# Security scan daily at 3 AM
0 3 * * * /usr/bin/php /var/www/html/scripts/security-scan.php
# Configure firewall
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable

# Install Fail2ban
sudo apt install fail2ban
sudo systemctl enable fail2ban

# Configure PHP security
sudo nano /etc/php/8.0/apache2/php.ini
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source
max_execution_time = 300
max_input_time = 300
memory_limit = 256M
post_max_size = 10M
upload_max_filesize = 10M
session.cookie_httponly = 1
session.cookie_secure = 1
session.use_only_cookies = 1
session.cookie_samesite = "Strict"
# Set proper ownership
sudo chown -R www-data:www-data /var/www/html/
sudo chmod -R 755 /var/www/html/
sudo chmod -R 750 /var/www/html/uploads/
sudo chmod -R 750 /var/www/html/logs/
sudo chmod 640 /var/www/html/config.php
# Generate secure password
openssl rand -base64 32

# Create admin user via command line
php scripts/create-admin.php
# Run security scan
php scripts/security-scan.php

# Check SSL configuration
https://www.ssllabs.com/ssltest/

# Test headers
curl -I https://yourdomain.com
chmod 750 logs/
