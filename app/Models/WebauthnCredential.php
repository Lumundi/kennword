<?php

namespace App\Models;

use App\Auth\Webauthn\Base64UrlSafe;
use App\Auth\Webauthn\Credential;
use App\Http\ApiError;
use App\Http\Json;
use App\Models\Casts\NaiveDateTime;
use App\Support\Dates;
use App\Support\Random;
use DateTimeImmutable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\QueryException;

/**
 * A passkey to log in with (src/db/models/webauthn_credential.rs). With the
 * PRF extension it unlocks the vault too: the authenticator derives a key
 * that wraps the private key of a key pair, whose public key wraps the user
 * key. The user key wraps the public key, for rotations.
 *
 * @property string $uuid
 * @property string $user_uuid
 * @property string $name
 * @property string $credential_id Base64url without padding
 * @property string $credential The webauthn-rs Passkey, as JSON
 * @property bool $supports_prf
 * @property ?string $encrypted_user_key
 * @property ?string $encrypted_public_key
 * @property ?string $encrypted_private_key
 * @property ?int $last_challenge_issued_at When the newest challenge it answered was issued, in milliseconds
 * @property DateTimeImmutable $created_at
 * @property DateTimeImmutable $updated_at
 */
final class WebauthnCredential extends Model
{
    public const int PRF_ENABLED = 0;

    public const int PRF_SUPPORTED = 1;

    public const int PRF_UNSUPPORTED = 2;

    protected $table = 'webauthn_credentials';

    protected $primaryKey = 'uuid';

    protected function casts(): array
    {
        return [
            'supports_prf' => 'boolean',
            'last_challenge_issued_at' => 'integer',
            'created_at' => NaiveDateTime::class,
            'updated_at' => NaiveDateTime::class,
        ];
    }

    public static function new(string $userUuid, string $name, Credential $passkey, bool $supportsPrf, ?string $encryptedUserKey, ?string $encryptedPublicKey, ?string $encryptedPrivateKey): self
    {
        $now = Dates::now();

        return new self([
            'uuid' => Random::uuid(),
            'user_uuid' => $userUuid,
            'name' => $name,
            'credential_id' => Base64UrlSafe::encode($passkey->credId),
            'credential' => $passkey->toPasskey(),
            'supports_prf' => $supportsPrf,
            'encrypted_user_key' => $encryptedUserKey,
            'encrypted_public_key' => $encryptedPublicKey,
            'encrypted_private_key' => $encryptedPrivateKey,
            'last_challenge_issued_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ]);
    }

    /**
     * @throws ApiError
     */
    public function passkey(): Credential
    {
        return Credential::fromPasskey($this->credential) ?? throw ApiError::message('Serde');
    }

    public function prfStatus(): int
    {
        return match (true) {
            ! $this->supports_prf => self::PRF_UNSUPPORTED,
            $this->encrypted_user_key !== null && $this->encrypted_private_key !== null && $this->encrypted_public_key !== null => self::PRF_ENABLED,
            default => self::PRF_SUPPORTED,
        };
    }

    /**
     * @return array<string, mixed>
     */
    public function toApi(): array
    {
        return Json::sorted([
            'id' => $this->uuid,
            'name' => $this->name,
            'prfStatus' => $this->prfStatus(),
            'encryptedUserKey' => $this->encrypted_user_key,
            'encryptedPublicKey' => $this->encrypted_public_key,
            'object' => 'webauthnCredential',
        ]);
    }

    /**
     * to_sync_prf_option: null unless it unlocks the vault. The transports are not stored.
     *
     * @return array<string, mixed>|null
     */
    public function toSyncPrfOption(): ?array
    {
        return $this->prfStatus() !== self::PRF_ENABLED ? null : [
            'credentialId' => $this->credential_id,
            'encryptedPrivateKey' => $this->encrypted_private_key,
            'encryptedUserKey' => $this->encrypted_user_key,
            'transports' => [],
        ];
    }

    /**
     * to_login_prf_option: the same for the login, in PascalCase.
     *
     * @return array<string, mixed>|null
     */
    public function toLoginPrfOption(): ?array
    {
        return $this->prfStatus() !== self::PRF_ENABLED ? null : [
            'CredentialId' => $this->credential_id,
            'EncryptedPrivateKey' => $this->encrypted_private_key,
            'EncryptedUserKey' => $this->encrypted_user_key,
            'Transports' => [],
        ];
    }

    /**
     * A plain insert: the same credential of the user again fails.
     *
     * @throws ApiError
     */
    public function insert(): void
    {
        self::attempt(fn (): bool => self::query()->insert($this->getAttributes()), 'Error saving passkey');
        $this->exists = true;
        $this->syncOriginal();
    }

    /**
     * @return Collection<int, self>
     */
    public static function findByUser(string $userUuid): Collection
    {
        return self::query()->where('user_uuid', $userUuid)->orderBy('created_at')->get();
    }

    /**
     * The id is compared byte for byte, which MySQL's and MariaDB's collations do not.
     */
    public static function findByUserAndCredentialId(string $userUuid, string $credentialId): ?self
    {
        return self::query()->where('user_uuid', $userUuid)->where('credential_id', $credentialId)->get()
            ->first(static fn (self $candidate): bool => $candidate->credential_id === $credentialId);
    }

    /**
     * Uses up the challenge and stores the passkey's new counter. False when
     * the credential is gone or already answered a challenge issued then or
     * later. One statement, so that an assertion sent twice at once cannot
     * pass twice.
     *
     * @throws ApiError
     */
    public function useChallenge(int $issuedAt, Credential $passkey): bool
    {
        $updated = self::attempt(fn (): int => self::query()->where('uuid', $this->uuid)
            ->where(static fn (Builder $query) => $query->whereNull('last_challenge_issued_at')->orWhere('last_challenge_issued_at', '<', $issuedAt))
            ->update(['credential' => $passkey->toPasskey(), 'last_challenge_issued_at' => $issuedAt, 'updated_at' => NaiveDateTime::format(Dates::now())]),
            'Error saving passkey');

        return $updated === 1;
    }

    /**
     * @throws ApiError
     */
    public function setPrfKeys(string $encryptedUserKey, string $encryptedPublicKey, string $encryptedPrivateKey): void
    {
        $this->updateColumns(['encrypted_user_key' => $encryptedUserKey, 'encrypted_public_key' => $encryptedPublicKey, 'encrypted_private_key' => $encryptedPrivateKey]);
    }

    /**
     * After a key rotation. The private key stays: the PRF key wraps it, not the user key.
     *
     * @throws ApiError
     */
    public function rotateKeys(string $encryptedUserKey, string $encryptedPublicKey): void
    {
        $this->updateColumns(['encrypted_user_key' => $encryptedUserKey, 'encrypted_public_key' => $encryptedPublicKey]);
    }

    /**
     * False when the user has no credential with that id.
     *
     * @throws ApiError
     */
    public static function deleteByUuidAndUser(string $uuid, string $userUuid): bool
    {
        return self::attempt(static fn (): mixed => self::query()->where('uuid', $uuid)->where('user_uuid', $userUuid)->delete(), 'Error deleting passkey') === 1;
    }

    /**
     * @throws ApiError
     */
    public static function deleteAllByUser(string $userUuid): void
    {
        self::attempt(static fn (): mixed => self::query()->where('user_uuid', $userUuid)->delete(), 'Error deleting passkeys');
    }

    /**
     * Only these columns: the challenge and the counter may have moved on since the row was read.
     *
     * @param  array<string, string>  $columns
     *
     * @throws ApiError
     */
    private function updateColumns(array $columns): void
    {
        self::attempt(fn (): int => self::query()->where('uuid', $this->uuid)->update([...$columns, 'updated_at' => NaiveDateTime::format(Dates::now())]), 'Error saving passkey');
    }

    /**
     * @template T
     *
     * @param  callable(): T  $query
     * @return T
     *
     * @throws ApiError
     */
    private static function attempt(callable $query, string $errorMessage): mixed
    {
        try {
            return $query();
        } catch (QueryException) {
            throw ApiError::message($errorMessage);
        }
    }
}
