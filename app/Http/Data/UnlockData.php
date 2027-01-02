<?php

namespace App\Http\Data;

use App\Http\ApiError;
use App\Http\HttpStatus;
use App\Models\User;

/**
 * UnlockData in src/api/core/accounts.rs: the user key, wrapped with the
 * master key the client derived.
 */
final readonly class UnlockData
{
    public function __construct(
        public string $salt,
        public KdfData $kdf,
        public string $masterKeyWrappedUserKey,
        public ?string $containedKeyId,
    ) {}

    /**
     * @throws HttpStatus
     */
    public static function fromFields(Fields $fields): self
    {
        return new self(
            $fields->string('salt'),
            KdfData::fromFields($fields->object('kdf')),
            $fields->string('masterKeyWrappedUserKey'),
            KeyId::optional($fields, 'containedKeyId'),
        );
    }

    /**
     * validate_key_id_unchanged: a new password or KDF keeps the user key, so
     * its id must be the current one, when both are known.
     *
     * @throws ApiError
     */
    public function checkKeyIdUnchanged(User $user): void
    {
        if ($user->key_id !== null && $this->containedKeyId !== null && $user->key_id !== $this->containedKeyId) {
            throw ApiError::message('Invalid user key sent in master-password unlock data.');
        }
    }
}
