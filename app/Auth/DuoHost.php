<?php

namespace App\Auth;

use App\Config\Config;
use App\Support\HttpClient;

/**
 * Kennword: the API hosts that a user's own Duo keys may name. Bitwarden's
 * server takes only Duo's own (DuoUniversalTokenService.ValidDuoHost:
 * api-….duosecurity.com or api-….duofederal.com, without a path); here
 * without a port either. The host of the operator's DUO_HOST is taken too,
 * as the global keys reach it anyway. Vaultwarden takes any host.
 */
final class DuoHost
{
    public static function allowed(string $host): bool
    {
        // A DNS name in lower case, with no port, path or user name.
        $name = HttpClient::validHost($host);
        if ($name !== null && str_starts_with($name, 'api-')
            && (str_ends_with($name, '.duosecurity.com') || str_ends_with($name, '.duofederal.com'))) {
            return true;
        }
        $global = app(Config::class)->optionalString('duo_host');

        return $global !== null && strtolower($host) === strtolower($global);
    }
}
