<?php

namespace App\Http\Data;

use App\Http\HttpStatus;

/**
 * RegisterData in src/api/core/accounts.rs.
 */
final readonly class RegisterData
{
    /**
     * @param  array{publicKey: string, encryptedPrivateKey: string}|null  $keys
     * @param  ?AccountKeysData  $accountKeys  Supersedes `keys`, and the only way to register a V2 account
     */
    public function __construct(
        public string $email,
        public PasswordSetupData $password,
        public ?array $keys,
        public ?AccountKeysData $accountKeys,
        public ?string $masterPasswordHint,
        public ?string $organizationUserId,
        public ?string $emailVerificationToken,
        public ?string $acceptEmergencyAccessId,
        public ?string $acceptEmergencyAccessInviteToken,
        public ?string $orgInviteToken,
    ) {}

    /**
     * @throws HttpStatus
     */
    public static function fromFields(Fields $fields): self
    {
        $email = $fields->string('email');
        $password = PasswordSetupData::fromFields($fields);
        $accountKeys = $fields->optionalObject('accountKeys');

        return new self(
            email: $email,
            password: $password,
            keys: self::keys($fields->optionalObject('keys', 'userAsymmetricKeys')),
            accountKeys: $accountKeys === null ? null : AccountKeysData::fromFields($accountKeys),
            masterPasswordHint: $fields->optionalString('masterPasswordHint'),
            organizationUserId: $fields->optionalString('organizationUserId'),
            emailVerificationToken: $fields->optionalString('emailVerificationToken'),
            acceptEmergencyAccessId: $fields->optionalString('acceptEmergencyAccessId'),
            acceptEmergencyAccessInviteToken: $fields->optionalString('acceptEmergencyAccessInviteToken'),
            orgInviteToken: $fields->optionalString('orgInviteToken', 'token'),
        );
    }

    /**
     * KeysData
     *
     * @return ($fields is null ? null : array{publicKey: string, encryptedPrivateKey: string})
     *
     * @throws HttpStatus
     */
    public static function keys(?Fields $fields): ?array
    {
        return $fields === null ? null : [
            'encryptedPrivateKey' => $fields->string('encryptedPrivateKey'),
            'publicKey' => $fields->string('publicKey'),
        ];
    }

    public function unprocessable(): bool
    {
        return $this->password->unprocessable($this->email);
    }
}
