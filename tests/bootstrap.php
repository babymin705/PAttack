<?php
$composer = __DIR__ . '/../vendor/autoload.php';
if (is_file($composer)) {
    require $composer;
} else {
    require __DIR__ . '/../autoload.php';
}
date_default_timezone_set('Asia/Kuala_Lumpur');
