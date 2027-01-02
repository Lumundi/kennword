<?php

namespace App\Http\Data;

use App\Http\ApiError;
use App\Http\HttpStatus;

/**
 * What both requests to rotate the user key share (src/api/core/accounts.rs):
 * the re-encrypted data (RotateAccountData), the new key for everyone who
 * can unlock the account (CommonUnlockData) and the ids of both keys.
 */
final readonly class KeyRotationData
{
    /**
     * @param  list<CipherData>  $ciphers
     * @param  list<array{id: ?string, name: string}>  $folders
     * @param  list<SendData>  $sends
     * @param  list<array{id: string, keyEncrypted: ?string, waitTimeDays: ?int}>  $emergencyAccess
     * @param  list<array{organizationId: string, resetPasswordKey: ?string}>  $accountRecovery
     * @param  list<array{id: string, encryptedUserKey: ?string, encryptedPublicKey: ?string}>  $passkeys
     * @param  list<array{deviceId: string, encryptedUserKey: string, encryptedPublicKey: string}>  $devices
     * @param  array{wrappedUserKey1: string, wrappedUserKey2: string}|null  $v2UpgradeToken
     * @param  ?string  $oldUserKeyId  Null from clients that do not send it
     * @param  ?string  $newUserKeyId  Null from clients that predate key ids
     */
    private function __construct(
        public array $ciphers,
        public array $folders,
        public array $sends,
        public array $emergencyAccess,
        public array $accountRecovery,
        public array $passkeys,
        public array $devices,
        public ?array $v2UpgradeToken,
        public ?string $oldUserKeyId,
        public ?string $newUserKeyId,
    ) {}

    /**
     * @param  Fields  $unlock  The object with the CommonUnlockData
     *
     * @throws HttpStatus
     */
    public static function fromFields(Fields $body, Fields $unlock): self
    {
        $account = $body->object('accountData');
        $token = $unlock->optionalObject('v2UpgradeToken');

        return new self(
            ciphers: array_map(CipherData::fromFields(...), $account->objectList('ciphers')),
            // A bug of the 2024.3 clients adds folders without an id.
            folders: array_map(static fn (Fields $f): array => ['id' => $f->optionalNonEmptyString('id'), 'name' => $f->string('name')], $account->objectList('folders')),
            sends: array_map(SendData::fromFields(...), $account->objectList('sends')),
            emergencyAccess: array_map(static fn (Fields $f): array => [
                'id' => $f->string('id'),
                'keyEncrypted' => $f->optionalString('keyEncrypted'),
                'waitTimeDays' => $f->optionalInt('waitTimeDays'),
            ], $unlock->objectList('emergencyAccessUnlockData')),
            accountRecovery: array_map(static fn (Fields $f): array => [
                'organizationId' => $f->string('organizationId'),
                'resetPasswordKey' => $f->optionalString('resetPasswordKey'),
            ], $unlock->objectList('organizationAccountRecoveryUnlockData')),
            passkeys: array_map(static fn (Fields $f): array => [
                'id' => $f->string('id'),
                'encryptedUserKey' => $f->optionalString('encryptedUserKey'),
                'encryptedPublicKey' => $f->optionalString('encryptedPublicKey'),
            ], $unlock->objectList('passkeyUnlockData')),
            devices: array_map(static fn (Fields $f): array => [
                'deviceId' => $f->string('deviceId'),
                'encryptedUserKey' => $f->string('encryptedUserKey'),
                'encryptedPublicKey' => $f->string('encryptedPublicKey'),
            ], $unlock->objectList('deviceKeyUnlockData')),
            v2UpgradeToken: $token === null ? null : ['wrappedUserKey1' => $token->string('wrappedUserKey1'), 'wrappedUserKey2' => $token->string('wrappedUserKey2')],
            oldUserKeyId: KeyId::optional($body, 'oldUserKeyId'),
            newUserKeyId: KeyId::optional($body, 'newUserKeyId'),
        );
    }

    /**
     * validate_rotation_request: Bitwarden's model validation, before anything else.
     *
     * @param  callable(list<CipherData>): void  $validateCiphers
     *
     * @throws ApiError
     */
    public function validate(callable $validateCiphers): void
    {
        foreach ($this->emergencyAccess as ['waitTimeDays' => $days]) {
            if ($days === null || $days < 1 || $days > 32_767) {
                throw ApiError::message('The field WaitTimeDays must be between 1 and 32767.');
            }
        }
        if ($this->v2UpgradeToken !== null) {
            ModelRules::required($this->v2UpgradeToken['wrappedUserKey1'], 'WrappedUserKey1');
            ModelRules::required($this->v2UpgradeToken['wrappedUserKey2'], 'WrappedUserKey2');
        }

        // Nothing is changed when one cipher is invalid.
        $validateCiphers($this->ciphers);

        if (array_any($this->ciphers, static fn (CipherData $cipher): bool => $cipher->id === null)
            || array_any($this->sends, static fn (SendData $send): bool => $send->id === null)) {
            throw ApiError::message('The Id field is required.');
        }
    }

    public function withoutUpgradeToken(): self
    {
        return clone($this, ['v2UpgradeToken' => null]);
    }

    /**
     * validate_contained_key_id: the unlock data must wrap the new user key.
     *
     * @throws ApiError
     */
    public function checkContainedKeyId(?string $containedKeyId): void
    {
        if ($containedKeyId !== $this->newUserKeyId) {
            throw ApiError::message('Invalid user key sent in master-password unlock data.');
        }
    }
}
