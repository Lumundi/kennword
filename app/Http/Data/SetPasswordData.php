<?php

namespace App\Http\Data;

use App\Http\ApiError;
use App\Http\HttpStatus;

/**
 * SetPasswordData and SsoJitProvisionFinishPasswordData in
 * src/api/core/accounts.rs: the first password of an account made by an
 * invitation or SSO.
 */
final readonly class SetPasswordData
{
    /**
     * @param  array{publicKey: string, encryptedPrivateKey: string}|null  $keys
     */
    private function __construct(
        public PasswordSetupData $password,
        public ?array $keys,
        public ?AccountKeysData $accountKeys,
        public ?string $masterPasswordHint,
        public ?string $orgIdentifier,
        public bool $acceptInvitation,
    ) {}

    /**
     * POST /api/accounts/set-password
     *
     * @throws ApiError
     */
    public static function fromFields(Fields $fields): self
    {
        self::validateShape($fields);

        try {
            return self::create($fields, PasswordSetupData::fromFields($fields), $fields->optionalString('orgIdentifier'), true);
        } catch (HttpStatus) {
            throw ApiError::message('Unexpected SetPasswordData format', 422);
        }
    }

    /**
     * POST /api/sso-jit-provision-finish/password
     *
     * @throws ApiError
     * @throws HttpStatus
     */
    public static function fromSsoJitFields(Fields $fields): self
    {
        $data = self::create($fields, PasswordSetupData::currentFromFields($fields), $fields->string('orgIdentifier'), $fields->bool('acceptOrganizationInvite'));
        if (($data->accountKeys !== null) === ($data->keys !== null)) {
            throw ApiError::message('Must specify exactly one of AccountKeys or Keys.');
        }

        return $data;
    }

    /**
     * @throws HttpStatus
     */
    private static function create(Fields $fields, PasswordSetupData $password, ?string $orgIdentifier, bool $acceptInvitation): self
    {
        $accountKeys = $fields->optionalObject('accountKeys');

        return new self(
            $password,
            RegisterData::keys($fields->optionalObject('keys')),
            $accountKeys === null ? null : AccountKeysData::fromFields($accountKeys),
            $fields->optionalString('masterPasswordHint'),
            $orgIdentifier,
            $acceptInvitation,
        );
    }

    /**
     * validate_set_password_shape: on the body as it came, as the two shapes
     * of the password hide what else was sent.
     *
     * @throws ApiError
     */
    private static function validateShape(Fields $fields): void
    {
        if ($fields->has('accountKeys') && $fields->has('keys')) {
            throw ApiError::message('Cannot specify both AccountKeys and Keys. Provide exactly one keypair.');
        }
        $authentication = $fields->has('masterPasswordAuthentication');
        if ($authentication !== $fields->has('masterPasswordUnlock')) {
            throw ApiError::message('Must provide both MasterPasswordAuthentication and MasterPasswordUnlock together. Cannot provide one without the other.');
        }
        if ($authentication && ($fields->has('masterPasswordHash') || $fields->has('key') || $fields->has('kdf'))) {
            throw ApiError::message('Cannot mix modern (MasterPasswordAuthentication/MasterPasswordUnlock) and legacy (MasterPasswordHash/Key/Kdf) fields. Provide one shape or the other.');
        }
        if ($fields->has('accountKeys') && ! $authentication) {
            throw ApiError::message('AccountKeys requires MasterPasswordAuthentication and MasterPasswordUnlock.');
        }
    }
}
