<?php
declare(strict_types=1);

require_once __DIR__ . '/../includes/AuthStorage.php';

$storage = new AuthStorage([
    'driver' => getenv('APP_STORAGE_DRIVER') ?: 'auto',
    'host' => getenv('APP_DB_HOST') ?: '127.0.0.1',
    'port' => getenv('APP_DB_PORT') ?: '3306',
    'database' => getenv('APP_DB_NAME') ?: 'login_system',
    'username' => getenv('APP_DB_USER') ?: 'root',
    'password' => getenv('APP_DB_PASS') ?: '',
    'charset' => 'utf8mb4',
    'collation' => 'utf8mb4_unicode_ci',
    'json_path' => __DIR__ . '/../storage/auth.json',
]);
