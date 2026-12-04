<?php

define('QPLUS_FOLDER_ID_FILE', '.qplus_id');

function verifyPassword($input, $hashOrPlain) {
    if ($hashOrPlain === null || $hashOrPlain === '') return false;
    $input = (string)$input;
    $hashOrPlain = (string)$hashOrPlain;

    $info = password_get_info($hashOrPlain);
    if (!empty($info['algo'])) {
        return password_verify($input, $hashOrPlain);
    }

    return hash_equals($hashOrPlain, $input);
}

function normalizeFolderPath($path) {
    $path = trim(str_replace('\\', '/', (string)$path), '/');
    $path = preg_replace('#/+#', '/', $path);
    if ($path === '' || preg_match('#(^|/)\.\.?(/|$)#', $path)) return '';
    return $path;
}

function resolveDirectoryFolderPath($path, $basePath) {
    $normalizedPath = normalizeFolderPath($path);
    if ($normalizedPath === '') {
        return array('path' => '', 'error' => 'Folder path is required.');
    }

    $baseSystemPath = $basePath;
    $targetSystemPath = $basePath . '/' . $normalizedPath;
    if (function_exists('mb_convert_encoding')) {
        $baseSystemPath = mb_convert_encoding($baseSystemPath, 'CP949', 'UTF-8');
        $targetSystemPath = mb_convert_encoding($targetSystemPath, 'CP949', 'UTF-8');
    }
    $baseRealPath = realpath($baseSystemPath);
    $targetRealPath = realpath($targetSystemPath);
    if ($baseRealPath === false || $targetRealPath === false) {
        return array('path' => '', 'error' => 'Folder path does not exist.');
    }

    $baseRealPath = rtrim(str_replace('\\', '/', $baseRealPath), '/');
    $targetRealPath = rtrim(str_replace('\\', '/', $targetRealPath), '/');
    if (strcasecmp($targetRealPath, $baseRealPath) === 0
        || strncasecmp($targetRealPath, $baseRealPath . '/', strlen($baseRealPath) + 1) !== 0) {
        return array('path' => '', 'error' => 'Target must be inside the directory folder.');
    }
    if (!is_dir($targetRealPath)) {
        return array('path' => '', 'error' => 'Target path must be a folder, not a file.');
    }

    return array('path' => $normalizedPath, 'error' => '');
}

function resolveFolderSystemDir($folderPath, $basePath = null) {
    $normalized = normalizeFolderPath($folderPath);
    if ($normalized === '') return null;

    if ($basePath === null) {
        if (!defined('QPLUS_STORAGE_DIR')) return null;
        $basePath = QPLUS_STORAGE_DIR;
    }

    $basePath = rtrim(str_replace('\\', '/', $basePath), '/') . '/';
    $utf8Dir = $basePath . $normalized;
    if (is_dir($utf8Dir)) return $utf8Dir;

    if (function_exists('mb_convert_encoding')) {
        $sysDir = @mb_convert_encoding($utf8Dir, 'CP949', 'UTF-8');
        if ($sysDir !== false && is_dir($sysDir)) return $sysDir;
    }
    return null;
}

function readFolderId($folderPath, $basePath = null) {
    $dir = resolveFolderSystemDir($folderPath, $basePath);
    if ($dir === null) return null;

    $idFile = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . QPLUS_FOLDER_ID_FILE;
    if (!is_file($idFile) || is_link($idFile)) return null;

    $raw = @file_get_contents($idFile);
    if ($raw === false) return null;
    $id = trim($raw);
    return preg_match('/^[a-f0-9]{32}$/', $id) ? $id : null;
}

function ensureFolderId($folderPath, $basePath = null) {
    $existing = readFolderId($folderPath, $basePath);
    if ($existing !== null) return $existing;

    $dir = resolveFolderSystemDir($folderPath, $basePath);
    if ($dir === null) return null;

    $id = bin2hex(random_bytes(16));
    $idFile = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . QPLUS_FOLDER_ID_FILE;
    if (@file_put_contents($idFile, $id, LOCK_EX) === false) {
        return null;
    }
    if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' && function_exists('exec')) {
        @exec('attrib +h ' . escapeshellarg($idFile));
    }
    return $id;
}

function removeFolderIdFile($folderPath, $basePath = null) {
    $dir = resolveFolderSystemDir($folderPath, $basePath);
    if ($dir === null) return;

    $idFile = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . QPLUS_FOLDER_ID_FILE;
    if (!file_exists($idFile)) return;
    if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' && function_exists('exec')) {
        @exec('attrib -h ' . escapeshellarg($idFile));
    }
    @unlink($idFile);
}

function getFolderPasswordEntry($folderPath, $folderPasswords, $folderIdPasswords = array(), $basePath = null) {
    $folderPath = normalizeFolderPath($folderPath);
    if ($folderPath === '') return null;

    if (is_array($folderIdPasswords) && !empty($folderIdPasswords)) {
        $folderId = readFolderId($folderPath, $basePath);
        if ($folderId !== null && !empty($folderIdPasswords[$folderId])) {
            return array(
                'key' => 'id:' . $folderId,
                'id' => $folderId,
                'hash' => $folderIdPasswords[$folderId]
            );
        }
    }

    if (is_array($folderPasswords) && !empty($folderPasswords[$folderPath])) {
        return array(
            'key' => $folderPath,
            'id' => null,
            'hash' => $folderPasswords[$folderPath]
        );
    }

    return null;
}

function isFolderEntryUnlocked($folderPath, $entry, $unlockedFolders) {
    if ($entry === null) return true;
    if (!is_array($unlockedFolders)) return false;
    return !empty($unlockedFolders[$entry['key']]) || !empty($unlockedFolders[$folderPath]);
}

function findLockedFolderPath($path, $folderPasswords, $unlockedFolders, $isAdmin = false, $folderIdPasswords = array(), $basePath = null) {
    if ($isAdmin) return null;

    $path = normalizeFolderPath($path);
    if ($path === '') return null;

    $parts = explode('/', $path);
    $prefix = array();
    foreach ($parts as $part) {
        $prefix[] = $part;
        $folderPath = implode('/', $prefix);
        $entry = getFolderPasswordEntry($folderPath, $folderPasswords, $folderIdPasswords, $basePath);
        if ($entry !== null && !isFolderEntryUnlocked($folderPath, $entry, $unlockedFolders)) {
            return $folderPath;
        }
    }

    return null;
}

function isConfiguredFolderPath($path, $folderPasswords, $folderIdPasswords = array(), $basePath = null) {
    return getFolderPasswordEntry($path, $folderPasswords, $folderIdPasswords, $basePath) !== null;
}

function isFolderPathUnlocked($path, $folderPasswords, $unlockedFolders, $isAdmin = false, $folderIdPasswords = array(), $basePath = null) {
    if ($isAdmin) return true;
    $folderPath = normalizeFolderPath($path);
    if ($folderPath === '') return true;

    $entry = getFolderPasswordEntry($folderPath, $folderPasswords, $folderIdPasswords, $basePath);
    return isFolderEntryUnlocked($folderPath, $entry, $unlockedFolders);
}

function remapFolderAccessPath($accessMap, $oldPath, $newPath) {
    $oldPath = normalizeFolderPath($oldPath);
    $newPath = normalizeFolderPath($newPath);
    if ($oldPath === '' || $newPath === '' || !is_array($accessMap)) return $accessMap;

    $updatedMap = array();
    foreach ($accessMap as $path => $value) {
        $path = normalizeFolderPath($path);
        if ($path === '') continue;

        if ($path === $oldPath || strpos($path, $oldPath . '/') === 0) {
            $relativePath = substr($path, strlen($oldPath));
            $path = $newPath . $relativePath;
        }
        $updatedMap[$path] = $value;
    }

    return $updatedMap;
}
