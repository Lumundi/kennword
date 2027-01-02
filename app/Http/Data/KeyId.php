<?php

namespace App\Http\Data;

use App\Http\HttpStatus;

/**
 * KeyId in src/db/models/user.rs: 32 lowercase hex characters. Ids are
 * compared as strings, so one in any other format would never match what
 * the clients send; it fails the whole body like any mismatch.
 */
final class KeyId
{
    /**
     * @throws HttpStatus
     */
    public static function required(Fields $fields, string $name): string
    {
        return self::optional($fields, $name) ?? throw new HttpStatus(422, "Missing field `{$name}`.");
    }

    /**
     * @throws HttpStatus
     */
    public static function optional(Fields $fields, string $name): ?string
    {
        $value = $fields->optionalString($name);
        if ($value !== null && preg_match('/^[0-9a-f]{32}$/D', $value) !== 1) {
            throw new HttpStatus(422, 'Key id must be 32 lowercase hex characters');
        }

        return $value;
    }
}
