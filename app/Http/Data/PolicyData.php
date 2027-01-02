<?php

namespace App\Http\Data;

use App\Http\ApiError;
use App\Models\OrgPolicy;
use stdClass;

/**
 * organizations::validate_policy_data: the data of a policy must fit its type
 * when it is saved, as it is read back at every login. Fill Assist has checks
 * of its own, types without an entry here only need an object.
 */
final class PolicyData
{
    /**
     * @throws ApiError
     */
    public static function validate(int $type, mixed $data): void
    {
        if ($data === null) {
            return;
        }
        if (! $data instanceof stdClass) {
            throw ApiError::message('Invalid policy data');
        }

        $values = get_object_vars($data);
        [$name, $valid] = match ($type) {
            OrgPolicy::TYPE_MASTER_PASSWORD => ['MasterPassword', self::isMasterPasswordData($values)],
            OrgPolicy::TYPE_SEND_OPTIONS => ['SendOptions', self::isFlag($values, 'disableHideEmail', 'DisableHideEmail')],
            OrgPolicy::TYPE_RESET_PASSWORD => ['ResetPassword', self::isFlag($values, 'autoEnrollEnabled', 'AutoEnrollEnabled')],
            default => ['', true],
        };
        if (! $valid) {
            throw ApiError::message("Invalid data for {$name} policy.");
        }

        $errors = $type === OrgPolicy::TYPE_MASTER_PASSWORD ? self::rangeErrors($values) : [];
        if ($errors !== []) {
            throw ApiError::message("Invalid data for {$name} policy: ".implode(', ', $errors));
        }
    }

    /**
     * A `#[serde(default)] bool` with an alias: may be missing, but not null or given twice.
     *
     * @param  array<array-key, mixed>  $values
     */
    private static function isFlag(array $values, string $name, string $alias): bool
    {
        $given = array_values(array_intersect_key($values, [$name => true, $alias => true]));

        return $given === [] || (count($given) === 1 && is_bool($given[0]));
    }

    /**
     * MasterPasswordPolicyData
     *
     * @param  array<array-key, mixed>  $values
     */
    private static function isMasterPasswordData(array $values): bool
    {
        $isInt = static fn (mixed $value): bool => $value === null || (is_int($value) && $value >= -2_147_483_648 && $value <= 2_147_483_647);
        $isBool = static fn (mixed $value): bool => $value === null || is_bool($value);

        return array_all(['minComplexity', 'minLength'], static fn (string $name): bool => $isInt($values[$name] ?? null))
            && array_all(['requireLower', 'requireUpper', 'requireNumbers', 'requireSpecial', 'enforceOnLogin'], static fn (string $name): bool => $isBool($values[$name] ?? null));
    }

    /**
     * MasterPasswordPolicyData::range_errors
     *
     * @param  array<array-key, mixed>  $values
     * @return list<string>
     */
    private static function rangeErrors(array $values): array
    {
        $errors = [];
        $complexity = $values['minComplexity'] ?? null;
        if (is_int($complexity) && ($complexity < 0 || $complexity > 4)) {
            $errors[] = 'The field MinComplexity must be between 0 and 4.';
        }
        $length = $values['minLength'] ?? null;
        if (is_int($length) && ($length < 12 || $length > 128)) {
            $errors[] = 'The field MinLength must be between 12 and 128.';
        }

        return $errors;
    }
}
