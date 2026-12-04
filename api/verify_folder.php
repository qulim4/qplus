<?php
session_start();
header('Content-Type: application/json; charset=utf-8');
require_once __DIR__ . '/../session_presence.php';
enforceSessionIdleTimeout();
recordSessionPresence();
require_once __DIR__ . '/../folder_access.php';

if (!isset($_SESSION['logged_in']) || $_SESSION['logged_in'] !== true) {
    http_response_code(401);
    echo json_encode(array('success' => false, 'message' => 'Login required.'));
    exit;
}

$config = include QPLUS_CONFIG_FILE;
$folderPasswords = $config['folder_pws'] ?? array();
$folderIdPasswords = $config['folder_id_pws'] ?? array();

$input = json_decode(file_get_contents('php://input'), true);
$folderName = normalizeFolderPath($input['folder'] ?? '');
$password = trim($input['password'] ?? '');

$entry = getFolderPasswordEntry($folderName, $folderPasswords, $folderIdPasswords);
if ($_SESSION['role'] === 'admin' || $entry === null) {
    echo json_encode(array('success' => true));
    exit;
}

if (isFolderEntryUnlocked($folderName, $entry, $_SESSION['unlocked_folders'] ?? array())) {
    echo json_encode(array('success' => true));
    exit;
}

$now = time();
$folderFailKey = 'folder_fail_' . md5($entry['key']);
$failInfo = $_SESSION[$folderFailKey] ?? array('count' => 0, 'last' => 0);
if ($failInfo['count'] >= 5 && ($now - $failInfo['last']) < 60) {
    $remaining = 60 - ($now - $failInfo['last']);
    http_response_code(429);
    echo json_encode(array('success' => false, 'message' => "Too many attempts. Please try again after {$remaining}s."));
    exit;
}

if (verifyPassword($password, $entry['hash'])) {
    unset($_SESSION[$folderFailKey]);
    $_SESSION['unlocked_folders'][$entry['key']] = true;
    $_SESSION['unlocked_folders'][$folderName] = true;
    echo json_encode(array('success' => true));
} else {
    $newCount = ($failInfo['count'] >= 5 && ($now - $failInfo['last']) >= 60) ? 1 : ($failInfo['count'] + 1);
    $_SESSION[$folderFailKey] = array('count' => $newCount, 'last' => $now);
    echo json_encode(array('success' => false, 'message' => 'Invalid password.'));
}
exit;
