<?php

namespace App\Models;

/**
 * Ranks access assignments, given as [read only, hide passwords, manage]
 * (access_rank in src/db/models/collection.rs, Bitwarden's PermissionRank):
 * manage counts 4, edit 2 and view passwords 1. Where several assignments give
 * access, the highest ranked one decides as a whole; the flags of different
 * ones are never combined.
 */
final class AccessRank
{
    /**
     * @param  array{bool, bool, bool}  $access
     */
    public static function of(array $access): int
    {
        [$readOnly, $hidePasswords, $manage] = $access;

        return ($manage ? 4 : 0) + ($readOnly ? 0 : 2) + ($hidePasswords ? 0 : 1);
    }

    /**
     * @param  list<array{bool, bool, bool}>  $accesses
     * @return array{bool, bool, bool}|null Null without any
     */
    public static function highest(array $accesses): ?array
    {
        $highest = null;
        foreach ($accesses as $access) {
            if ($highest === null || self::of($access) > self::of($highest)) {
                $highest = $access;
            }
        }

        return $highest;
    }
}
