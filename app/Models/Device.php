<?php

namespace App\Models;

use App\Auth\Jwt;
use App\Auth\JwtIssuer;
use App\Config\Config;
use App\Http\ApiError;
use App\Http\Json;
use App\Models\Casts\NaiveDateTime;
use App\Support\Dates;
use App\Support\Random;
use DateTimeImmutable;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\QueryException;

/**
 * src/db/models/device.rs; the key is (uuid, user_uuid).
 *
 * @property string $uuid
 * @property DateTimeImmutable $created_at
 * @property DateTimeImmutable $updated_at
 * @property string $user_uuid
 * @property string $name
 * @property int $atype
 * @property ?string $push_token
 * @property string $refresh_token
 * @property ?string $twofactor_remember
 * @property ?string $push_uuid
 * @property ?string $encrypted_private_key Of a trusted device: its private key, wrapped by the device key
 * @property ?string $encrypted_public_key Its public key, wrapped by the user key
 * @property ?string $encrypted_user_key The user key, wrapped by its public key
 */
final class Device extends Model
{
    protected $table = 'devices';

    protected $primaryKey = 'uuid';

    protected function casts(): array
    {
        return [
            'created_at' => NaiveDateTime::class,
            'updated_at' => NaiveDateTime::class,
            'atype' => 'integer',
        ];
    }

    public static function new(string $uuid, string $userUuid, string $name, int $atype): self
    {
        $now = Dates::now();

        return new self([
            'uuid' => $uuid,
            'created_at' => $now,
            'updated_at' => $now,
            'user_uuid' => $userUuid,
            'name' => $name,
            'atype' => $atype,
            'push_token' => null,
            'refresh_token' => self::generateRefreshToken(),
            'twofactor_remember' => null,
            'push_uuid' => Random::uuid(),
            'encrypted_private_key' => null,
            'encrypted_public_key' => null,
            'encrypted_user_key' => null,
        ]);
    }

    /**
     * 64 random bytes in URL-safe base64 with padding.
     */
    public static function generateRefreshToken(): string
    {
        return Random::base64Url(64);
    }

    /**
     * Device::to_json, the device as the API shows it.
     *
     * @return array<string, mixed>
     */
    public function toApi(): array
    {
        return Json::sorted([
            'id' => $this->uuid,
            'name' => $this->name,
            'type' => $this->atype,
            'identifier' => $this->uuid,
            'creationDate' => Dates::format($this->created_at),
            'lastActivityDate' => $this->lastActivityDate(),
            'isTrusted' => $this->isTrusted(),
            'encryptedUserKey' => self::encString($this->encrypted_user_key),
            'encryptedPublicKey' => self::encString($this->encrypted_public_key),
            'object' => 'device',
        ]);
    }

    /**
     * DeviceWithAuthRequest::to_json: with the login request waiting on the device.
     *
     * @return array<string, mixed>
     */
    public function toApiWithAuthRequest(?AuthRequest $pending): array
    {
        return Json::sorted([...$this->toApi(), 'devicePendingAuthRequest' => $pending?->toApiForPendingDevice()]);
    }

    /**
     * updated_at is set at every login and token refresh.
     */
    public function lastActivityDate(): string
    {
        return Dates::format($this->updated_at);
    }

    /**
     * Whether the device can unlock the vault with its own key.
     */
    public function isTrusted(): bool
    {
        return $this->encrypted_user_key !== null && $this->encrypted_public_key !== null && $this->encrypted_private_key !== null;
    }

    /**
     * Forget the keys; whether the device was trusted, and so has to be saved.
     */
    public function loseTrust(): bool
    {
        $trusted = $this->isTrusted();
        $this->encrypted_private_key = null;
        $this->encrypted_public_key = null;
        $this->encrypted_user_key = null;

        return $trusted;
    }

    /**
     * The keys of a trusted device in a rotation (get_key_rotation_data).
     *
     * @return array<string, mixed>
     */
    public function toRotationKeyData(): array
    {
        return Json::sorted([
            'id' => $this->uuid,
            'encryptedPublicKey' => $this->encrypted_public_key,
            'encryptedUserKey' => $this->encrypted_user_key,
            'object' => 'trustedDeviceKeyData',
        ]);
    }

    /**
     * After a key rotation. The private key stays: the device key wraps it.
     *
     * @throws ApiError
     */
    public function rotateTrustedKeys(string $encryptedUserKey, string $encryptedPublicKey): void
    {
        $this->encrypted_user_key = $encryptedUserKey;
        $this->encrypted_public_key = $encryptedPublicKey;
        $this->save();
    }

    private static function encString(?string $value): ?string
    {
        return $value === '' ? null : $value;
    }

    /**
     * A new "remember this device" token for two-factor login, valid for
     * TWO_FACTOR_REMEMBER_DAYS.
     */
    public function refreshTwofactorRemember(): string
    {
        $jwt = app(Jwt::class);
        $now = Dates::now()->getTimestamp();

        // TwoFactorRememberClaims
        $token = $jwt->encode([
            'nbf' => $now,
            'exp' => $now + app(Config::class)->int('two_factor_remember_days') * 86_400,
            'iss' => $jwt->issuer(JwtIssuer::TwoFactorRemember),
            'sub' => $this->uuid,
            'user_uuid' => $this->user_uuid,
        ]);
        $this->twofactor_remember = $token;

        return $token;
    }

    public function deleteTwofactorRemember(): void
    {
        $this->twofactor_remember = null;
    }

    /**
     * Devices are only saved after a successful login, so equal timestamps mean a first login.
     */
    public function isNew(): bool
    {
        return $this->created_at == $this->updated_at;
    }

    public function type(): DeviceType
    {
        return DeviceType::fromInt($this->atype);
    }

    public function isPushDevice(): bool
    {
        return in_array($this->type(), [DeviceType::Android, DeviceType::Ios], true);
    }

    public function isCli(): bool
    {
        return in_array($this->type(), [DeviceType::WindowsCLI, DeviceType::MacOsCLI, DeviceType::LinuxCLI], true);
    }

    public function isMobile(): bool
    {
        return in_array($this->type(), [DeviceType::Android, DeviceType::Ios, DeviceType::AndroidAmazon], true);
    }

    /**
     * Browsers, extensions, desktop and mobile apps can approve the login of
     * a device that is not trusted yet; the CLI, the SDK and servers cannot.
     */
    public function canApproveTrustedLogin(): bool
    {
        return ! $this->isCli() && ! in_array($this->type(), [DeviceType::Sdk, DeviceType::Server], true);
    }

    /**
     * Insert or update the device, with up to ten attempts.
     *
     * @param  array{update_time?: bool}  $options  update_time (default true) touches updated_at
     *
     * @throws ApiError
     */
    public function save(array $options = []): bool
    {
        if ($options['update_time'] ?? true) {
            $this->updated_at = Dates::now();
        }

        $this->upsertRow(['uuid', 'user_uuid'], 'Error saving device', tries: 10);

        return true;
    }

    /**
     * @throws ApiError
     */
    public static function deleteAllByUser(string $userUuid): void
    {
        self::run(static fn () => self::query()->where('user_uuid', $userUuid)->delete(), 'Error removing devices for user');
    }

    public static function findByUuidAndUser(string $uuid, string $userUuid): ?self
    {
        return self::query()->where('uuid', $uuid)->where('user_uuid', $userUuid)->first();
    }

    /**
     * @return Collection<int, self>
     */
    public static function findByUser(string $userUuid): Collection
    {
        return self::query()->where('user_uuid', $userUuid)->get();
    }

    /**
     * The devices whose keys a rotation has to include.
     *
     * @return Collection<int, self>
     */
    public static function findTrustedByUser(string $userUuid): Collection
    {
        return self::findByUser($userUuid)->filter(static fn (self $device): bool => $device->isTrusted())->values();
    }

    public static function findByUuid(string $uuid): ?self
    {
        return self::query()->where('uuid', $uuid)->first();
    }

    /**
     * @throws ApiError
     */
    public static function clearPushTokenByUuid(string $uuid): void
    {
        self::run(static fn () => self::query()->where('uuid', $uuid)->update(['push_token' => null]), 'Error removing push token');
    }

    public static function findByRefreshToken(string $refreshToken): ?self
    {
        return self::query()->where('refresh_token', $refreshToken)->first();
    }

    public static function findLatestActiveByUser(string $userUuid): ?self
    {
        return self::query()->where('user_uuid', $userUuid)->orderByDesc('updated_at')->first();
    }

    /**
     * @return array<string, DateTimeImmutable> By user, for every user with a device
     */
    public static function findLastActiveByAllUsers(): array
    {
        $dates = [];
        foreach (self::query()->groupBy('user_uuid')->selectRaw('user_uuid, MAX(updated_at) AS updated_at')->get() as $device) {
            $dates[$device->user_uuid] = $device->updated_at;
        }

        return $dates;
    }

    /**
     * @return Collection<int, self>
     */
    public static function findPushDevicesByUser(string $userUuid): Collection
    {
        return self::query()->where('user_uuid', $userUuid)->whereNotNull('push_token')->get();
    }

    public static function checkUserHasPushDevice(string $userUuid): bool
    {
        return self::query()->where('user_uuid', $userUuid)->whereNotNull('push_token')->exists();
    }

    /**
     * Each device needs its own token, so they are saved one by one, without touching updated_at.
     *
     * @throws ApiError
     */
    public static function rotateRefreshTokensByUser(string $userUuid): void
    {
        foreach (self::findByUser($userUuid) as $device) {
            $device->refresh_token = self::generateRefreshToken();
            $device->twofactor_remember = null;
            $device->save(['update_time' => false]);
        }
    }

    /**
     * @throws ApiError
     */
    public static function clearTwofactorRememberByUser(string $userUuid): void
    {
        self::run(
            static fn () => self::query()->where('user_uuid', $userUuid)->update(['twofactor_remember' => null]),
            'Error removing two factor remember tokens',
        );
    }

    /**
     * @throws ApiError
     */
    private static function run(callable $query, string $errorMessage): void
    {
        try {
            $query();
        } catch (QueryException) {
            throw ApiError::message($errorMessage);
        }
    }
}
