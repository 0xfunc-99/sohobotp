<?php
/**
 * SohobOTP OpenID Connect endpoints for applications: discovery, keys, token, userinfo
 * (Portal\OidcEndpoint). Issuer: https://<portal>/portal/oidc.php
 */
declare(strict_types=1);

define('PORTAL_ROOT', __DIR__);
require PORTAL_ROOT . '/src/bootstrap.php';

Portal\OidcEndpoint::run();
