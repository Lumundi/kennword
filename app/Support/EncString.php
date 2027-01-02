<?php

namespace App\Support;

/**
 * The form of the clients' encrypted strings, `<type>.<piece>|<piece>...`
 * (src/util.rs). The server cannot read them, only tell whether they look
 * like one.
 */
final class EncString
{
    /**
     * AesCbc256_HmacSha256_B64, wrapped by a V1 user key.
     */
    public const string TYPE_AES_CBC_256_HMAC_SHA256 = '2';

    /**
     * CoseEncrypt0B64, wrapped by a V2 user key.
     */
    public const string TYPE_COSE_ENCRYPT0 = '7';

    private const int IV = 16;

    private const int MAC = 32;

    /**
     * accounts::enc_string_type: what stands before the first dot.
     */
    public static function type(string $value): ?string
    {
        $type = strstr($value, '.', true);

        return $type === false ? null : $type;
    }

    /**
     * util::is_valid_enc_string: a known type with its number of pieces, and
     * IV and MAC of their lengths. Without a type it is the legacy
     * `iv|ct[|mac]`.
     */
    public static function isValid(string $value): bool
    {
        $type = self::type($value);
        if ($type === null) {
            $lengths = substr_count($value, '|') === 2 ? [self::IV, null, self::MAC] : [self::IV, null];

            return self::piecesMatch($value, $lengths, canonical: false);
        }

        // u8::from_str takes a sign and leading zeros.
        $lengths = match (preg_match('/^\+?0*([0-9])$/D', $type, $digits) === 1 ? $digits[1] : null) {
            '0' => [self::IV, null],
            '2' => [self::IV, null, self::MAC],
            '3', '4', '7' => [null],
            '5', '6' => [null, null],
            default => null,
        };

        return $lengths !== null && self::piecesMatch(substr($value, strlen($type) + 1), $lengths, canonical: false);
    }

    /**
     * util::is_valid_rsa_encrypted_string: types 3 to 6, the form of an
     * account recovery key.
     */
    public static function isValidRsa(string $value): bool
    {
        $lengths = match (self::type($value)) {
            '3', '4' => [null],
            '5', '6' => [null, null],
            default => null,
        };

        return $lengths !== null && self::piecesMatch(substr($value, 2), $lengths, canonical: true);
    }

    /**
     * util::is_valid_symmetric_encrypted_string: a key wrapped by a symmetric key.
     */
    public static function isValidSymmetric(string $value): bool
    {
        $lengths = match (self::type($value)) {
            self::TYPE_AES_CBC_256_HMAC_SHA256 => [self::IV, null, self::MAC],
            self::TYPE_COSE_ENCRYPT0 => [null],
            default => null,
        };

        return $lengths !== null && self::piecesMatch(substr($value, 2), $lengths, canonical: true);
    }

    /**
     * Each piece is padded base64 of something, of the given decoded length
     * unless that is null. Canonical base64 leaves no unused bit set.
     *
     * @param  non-empty-list<?int>  $lengths
     */
    private static function piecesMatch(string $value, array $lengths, bool $canonical): bool
    {
        $pieces = explode('|', $value);
        if (count($pieces) !== count($lengths)) {
            return false;
        }
        foreach ($pieces as $index => $piece) {
            if (strlen($piece) % 4 !== 0 || preg_match('#^[A-Za-z0-9+/]+={0,2}$#D', $piece) !== 1) {
                return false;
            }
            $decoded = base64_decode($piece, true);
            $length = $lengths[$index] ?? null;
            if ($decoded === false || ($length !== null && strlen($decoded) !== $length) || ($canonical && base64_encode($decoded) !== $piece)) {
                return false;
            }
        }

        return true;
    }
}
