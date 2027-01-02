<?php

namespace App\Http\Data;

use App\Http\ApiError;
use App\Http\HttpStatus;
use App\Support\EmailAddress;

/**
 * MasterPasswordUnlockData in src/api/core/accounts.rs: the new password of
 * a key rotation, and the new user key wrapped with its master key.
 */
final readonly class MasterPasswordUnlockData
{
    private function __construct(
        public KdfData $kdf,
        public string $email,
        public string $masterKeyAuthenticationHash,
        public string $masterKeyEncryptedUserKey,
        public ?string $masterPasswordHint,
        public ?string $masterPasswordSalt,
        public ?string $containedKeyId,
    ) {}

    /**
     * @throws HttpStatus
     */
    public static function fromFields(Fields $fields): self
    {
        return new self(
            KdfData::fromFields($fields),
            $fields->string('email'),
            $fields->string('masterKeyAuthenticationHash'),
            $fields->string('masterKeyEncryptedUserKey'),
            $fields->optionalString('masterPasswordHint'),
            $fields->optionalString('masterPasswordSalt'),
            KeyId::optional($fields, 'containedKeyId'),
        );
    }

    /**
     * Bitwarden's model validation.
     *
     * @throws ApiError
     */
    public function validate(): void
    {
        $this->kdf->validateParameters();
        if (! EmailAddress::isValid($this->email)) {
            throw ApiError::message('The Email field is not a supported e-mail address format.');
        }
        ModelRules::maxLength($this->email, 256, 'Email');
        ModelRules::required($this->masterKeyAuthenticationHash, 'MasterKeyAuthenticationHash');
        ModelRules::maxLength($this->masterKeyAuthenticationHash, 300, 'MasterKeyAuthenticationHash');
        ModelRules::required($this->masterKeyEncryptedUserKey, 'MasterKeyEncryptedUserKey');
        ModelRules::maxLength((string) $this->masterPasswordHint, 50, 'MasterPasswordHint');
        if (ModelRules::utf16Length((string) $this->masterPasswordSalt) > 256) {
            throw ApiError::message("The field MasterPasswordSalt must be a string or array type with a maximum length of '256'.");
        }
    }
}
