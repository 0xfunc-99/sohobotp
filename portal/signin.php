<?php
/**
 * SohobOTP: the sign-in page applications send their users to (OpenID Connect, Portal\SignInPage).
 */
declare(strict_types=1);

define('PORTAL_ROOT', __DIR__);
require PORTAL_ROOT . '/src/bootstrap.php';

(new Portal\SignInPage())->run();
