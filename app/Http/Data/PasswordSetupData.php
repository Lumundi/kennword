<?php

namespace App\Http\Data;

use App\Http\HttpStatus;

/**
 * RegisterDataCompat in src/api/core/accounts.rs, the first master password
 * of an account. It comes in two shapes, an untagged enum: the old flat one,
 * tried first, and the current one with masterPasswordAuthentication and
 * masterPasswordUnlock.
 */
final readonly class PasswordSetupData
{
    /**
     * @param  ?string  $keyId  The id of the user key, which only the current shape carries
     * @param  array{authenticationKdf: KdfData, authenticationSalt: string, unlockKdf: KdfData, unlockSalt: string}|null  $current
     */
    private function __construct(
        public KdfData $kdf,
        public string $hash,
        public string $key,
        public ?string $keyId,
        public ?array $current,
    ) {}

    /**
     * @throws HttpStatus
     */
    public static function fromFields(Fields $fields): self
    {
        try {
            // RegisterDataOld, flattened into the object.
            return new self(
                KdfData::fromFields($fields),
                $fields->string('master_password_hash', 'masterPasswordHash'),
                $fields->string('key', 'userSymmetricKey'),
                null,
                null,
            );
        } catch (HttpStatus) {
            try {
                return self::currentFromFields($fields);
            } catch (HttpStatus) {
                throw new HttpStatus(422, 'data did not match any variant of untagged enum RegisterDataCompat');
            }
        }
    }

    /**
     * RegisterDataCur
     *
     * @throws HttpStatus
     */
    public static function currentFromFields(Fields $fields): self
    {
        $authentication = $fields->object('masterPasswordAuthentication', 'MasterPasswordAuthentication');
        $unlock = $fields->object('masterPasswordUnlock', 'MasterPasswordUnlock');
        $kdf = KdfData::fromFields($authentication->object('kdf', 'Kdf'));

        return new self(
            $kdf,
            $authentication->string('hash', 'masterPasswordAuthenticationHash', 'MasterPasswordAuthenticationHash'),
            $unlock->string('key', 'masterKeyWrappedUserKey'),
            KeyId::optional($unlock, 'containedKeyId'),
            [
                'authenticationKdf' => $kdf,
                'authenticationSalt' => $authentication->string('salt', 'Salt'),
                'unlockKdf' => KdfData::fromFields($unlock->object('kdf')),
                'unlockSalt' => $unlock->string('salt'),
            ],
        );
    }

    /**
     * The current shape must agree with itself: the same KDF twice, and the
     * normalized email as both salts.
     */
    public function unprocessable(string $email): bool
    {
        if ($this->current === null) {
            return false;
        }
        $email = mb_strtolower(trim($email));

        return ! $this->current['authenticationKdf']->equals($this->current['unlockKdf'])
            || $this->current['authenticationSalt'] !== $email
            || $this->current['unlockSalt'] !== $email;
    }
}
