<?php

namespace App\Http\Data;

use App\Http\ApiError;

/**
 * Bitwarden's model validation as src/api/core/accounts.rs ports it.
 */
final class ModelRules
{
    /**
     * `[Required]` on a string: present and not blank.
     *
     * @throws ApiError
     */
    public static function required(?string $value, string $field): string
    {
        return self::isBlank($value) ? throw ApiError::message("The {$field} field is required.") : (string) $value;
    }

    /**
     * `[StringLength(max)]`, which counts UTF-16 code units.
     *
     * @throws ApiError
     */
    public static function maxLength(string $value, int $max, string $field): void
    {
        if (self::utf16Length($value) > $max) {
            throw ApiError::message("The field {$field} must be a string with a maximum length of {$max}.");
        }
    }

    /**
     * Missing, or nothing left after Rust's trim().
     */
    public static function isBlank(?string $value): bool
    {
        return $value === null || preg_match('/^\p{White_Space}*$/Du', $value) === 1;
    }

    public static function utf16Length(string $value): int
    {
        return intdiv(strlen(mb_convert_encoding($value, 'UTF-16LE', 'UTF-8')), 2);
    }
}
