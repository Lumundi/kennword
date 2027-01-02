<?php

namespace App\Auth;

use App\Http\ApiError;
use App\Http\Data\AccountKeysData;
use App\Http\Data\PasswordSetupData;
use App\Models\User;
use App\Models\UserSignatureKeyPair;

/**
 * ValidatedAccountKeys in src/api/core/accounts.rs: the key pair of an
 * account and, with V2 encryption, its signature key pair and security state.
 */
final readonly class AccountKeys
{
    /**
     * @param  array{signedPublicKey: string, signingKey: string, verifyingKey: string, signatureAlgorithm: int, securityState: string, securityVersion: int}|null  $v2
     */
    public function __construct(
        public string $privateKey,
        public string $publicKey,
        public ?array $v2 = null,
    ) {}

    /**
     * The keys of a registration: `accountKeys` only count for a V2 account.
     *
     * @param  array{publicKey: string, encryptedPrivateKey: string}|null  $keys
     *
     * @throws ApiError
     */
    public static function forRegistration(?AccountKeysData $accountKeys, ?array $keys): self
    {
        $validated = $accountKeys?->validate();
        if ($validated?->isV2() === true) {
            return $validated;
        }

        return self::fromKeys($keys) ?? throw ApiError::message('PublicKey and WrappedPrivateKey not found in RequestModel');
    }

    /**
     * The keys of an initial password, if any: `accountKeys` select the V2 flow.
     *
     * @param  array{publicKey: string, encryptedPrivateKey: string}|null  $keys
     *
     * @throws ApiError
     */
    public static function forSetPassword(PasswordSetupData $password, ?AccountKeysData $accountKeys, ?array $keys): ?self
    {
        if ($accountKeys === null) {
            return self::fromKeys($keys);
        }
        if ($password->current === null) {
            throw ApiError::message('AccountKeys requires MasterPasswordAuthentication and MasterPasswordUnlock.');
        }

        return self::requireV2($accountKeys);
    }

    /**
     * @throws ApiError
     */
    public static function requireV2(AccountKeysData $accountKeys): self
    {
        $validated = $accountKeys->validate();

        return $validated->isV2() ? $validated : throw ApiError::message('AccountKeys are only supported for V2 encryption.');
    }

    public function isV2(): bool
    {
        return $this->v2 !== null;
    }

    /**
     * Sets the keys on the user. The signature key pair is saved before the
     * user: a V2 user without one cannot unlock, while one of a user who is
     * not V2 yet is ignored and replaced on the next try.
     */
    public function apply(User $user): void
    {
        $user->private_key = $this->privateKey;
        $user->public_key = $this->publicKey;
        $user->signed_public_key = $this->v2['signedPublicKey'] ?? null;
        $user->security_state = $this->v2['securityState'] ?? null;
        $user->security_version = $this->v2['securityVersion'] ?? null;
    }

    /**
     * Needs the user's row, for its foreign key.
     *
     * @throws ApiError
     */
    public function saveSignatureKeyPair(string $userUuid): void
    {
        if ($this->v2 === null) {
            return;
        }

        $keyPair = UserSignatureKeyPair::findByUser($userUuid) ?? UserSignatureKeyPair::new($userUuid);
        $keyPair->signature_algorithm = $this->v2['signatureAlgorithm'];
        $keyPair->signing_key = $this->v2['signingKey'];
        $keyPair->verifying_key = $this->v2['verifyingKey'];
        $keyPair->save();
    }

    /**
     * @param  array{publicKey: string, encryptedPrivateKey: string}|null  $keys
     */
    private static function fromKeys(?array $keys): ?self
    {
        return $keys === null ? null : new self($keys['encryptedPrivateKey'], $keys['publicKey']);
    }
}
