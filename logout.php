<?php
declare(strict_types=1);

session_start();

require_once __DIR__ . '/includes/functions.php';
require_once __DIR__ . '/config/database.php';

processarLogout($storage);
redirecionar('index.php?modo=login');
