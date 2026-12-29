<?php

namespace App\Support;

use App\Config\Url;

/**
 * Email address checks of Vaultwarden (util::is_valid_email, based on the
 * email_address crate).
 */
final class EmailAddress
{
    private const int LOCAL_MAX_LENGTH = 64;

    private const int DOMAIN_MAX_LENGTH = 254;

    /**
     * The longest address the crate accepts, in bytes.
     */
    public const int MAX_LENGTH = self::LOCAL_MAX_LENGTH + 1 + self::DOMAIN_MAX_LENGTH;

    private const string ATOM = "[A-Za-z0-9!#$%&'*+\\/=?^_`{|}~-]+";

    /**
     * A syntactically valid address whose domain is a domain name.
     */
    public static function isValid(string $email): bool
    {
        $at = strrpos($email, '@');
        if ($at === false) {
            return false;
        }

        $local = substr($email, 0, $at);
        $domain = substr($email, $at + 1);

        $dotAtom = '/^'.self::ATOM.'(?:\.'.self::ATOM.')*$/D';
        // Quoted: no control characters but the tab, and only a visible character after a backslash.
        $quoted = '/^"(?:[^"\\\\\x00-\x08\x0A-\x1F\x7F]|\\\\[\x21-\x7E])*"$/D';
        if ($local === '' || strlen($local) > self::LOCAL_MAX_LENGTH || (! preg_match($dotAtom, $local) && ! preg_match($quoted, $local))) {
            return false;
        }
        if ($domain === '' || strlen($domain) > self::DOMAIN_MAX_LENGTH || ! preg_match($dotAtom, $domain)) {
            return false;
        }

        return Url::domain("https://{$domain}") !== null
            && Url::pathWithoutTrailingSlash("https://{$domain}") === ''
            && ! str_contains($domain, '?');
    }
}
