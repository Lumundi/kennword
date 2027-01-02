<?php

namespace App\Models;

use App\Auth\LoginClaims;
use App\Auth\StampException;
use App\Config\Config;
use App\Database\Transaction;
use App\Http\ApiError;
use App\Http\Json;
use App\Models\Casts\Binary;
use App\Models\Casts\NaiveDateTime;
use App\Support\Dates;
use App\Support\EmailAddress;
use App\Support\EscapeDebug;
use App\Support\Random;
use DateTimeImmutable;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;

/**
 * src/db/models/user.rs
 *
 * @property string $uuid
 * @property bool $enabled
 * @property DateTimeImmutable $created_at
 * @property DateTimeImmutable $updated_at
 * @property ?DateTimeImmutable $verified_at
 * @property ?DateTimeImmutable $last_verifying_at
 * @property int $login_verify_count
 * @property string $email
 * @property ?string $email_new
 * @property ?string $email_new_token
 * @property string $name
 * @property string $password_hash
 * @property string $salt
 * @property int $password_iterations
 * @property ?string $password_hint
 * @property string $akey
 * @property ?string $private_key
 * @property ?string $public_key
 * @property ?string $totp_secret
 * @property ?string $totp_recover
 * @property string $security_stamp
 * @property ?string $stamp_exception
 * @property string $equivalent_domains
 * @property string $excluded_globals
 * @property int $client_kdf_type
 * @property int $client_kdf_iter
 * @property ?int $client_kdf_memory
 * @property ?int $client_kdf_parallelism
 * @property ?string $api_key
 * @property ?string $avatar_color
 * @property ?string $external_id
 * @property ?string $key_id
 * @property ?string $signed_public_key
 * @property ?string $security_state
 * @property ?int $security_version
 * @property ?string $v2_upgrade_token
 */
final class User extends Model
{
    public const int CLIENT_KDF_TYPE_DEFAULT = 0;

    /**
     * Status in to_json: no password means the user was invited.
     */
    private const int STATUS_ENABLED = 0;

    private const int STATUS_INVITED = 1;

    protected $table = 'users';

    protected $primaryKey = 'uuid';

    protected function casts(): array
    {
        return [
            'enabled' => 'boolean',
            'security_version' => 'integer',
            'created_at' => NaiveDateTime::class,
            'updated_at' => NaiveDateTime::class,
            'verified_at' => NaiveDateTime::class,
            'last_verifying_at' => NaiveDateTime::class,
            'login_verify_count' => 'integer',
            'password_hash' => Binary::class,
            'salt' => Binary::class,
            'password_iterations' => 'integer',
            'client_kdf_type' => 'integer',
            'client_kdf_iter' => 'integer',
            'client_kdf_memory' => 'integer',
            'client_kdf_parallelism' => 'integer',
        ];
    }

    /**
     * User::new: the email is stored in lower case and is the default name.
     */
    public static function new(string $email, ?string $name = null): self
    {
        $now = Dates::now();
        $email = mb_strtolower($email);

        return new self([
            'uuid' => Random::uuid(),
            'created_at' => $now,
            'updated_at' => $now,
            'email' => $email,
            'name' => $name ?? $email,
            'password_hash' => '',
            'salt' => random_bytes(64),
            'password_iterations' => app(Config::class)->int('password_iterations'),
            'password_hint' => null,
            'akey' => '',
            'private_key' => null,
            'public_key' => null,
            'totp_secret' => null,
            'totp_recover' => null,
            'security_stamp' => Random::uuid(),
            'equivalent_domains' => '[]',
            'excluded_globals' => '[]',
            'client_kdf_type' => self::CLIENT_KDF_TYPE_DEFAULT,
            'client_kdf_iter' => app(Config::class)->int('client_kdf_iter'),
            'verified_at' => null,
            'last_verifying_at' => null,
            'login_verify_count' => 0,
            'email_new' => null,
            'email_new_token' => null,
            'enabled' => true,
            'stamp_exception' => null,
            'api_key' => null,
            'avatar_color' => null,
            'client_kdf_memory' => null,
            'client_kdf_parallelism' => null,
            'external_id' => null,
            'key_id' => null,
            'signed_public_key' => null,
            'security_state' => null,
            'security_version' => null,
            'v2_upgrade_token' => null,
        ]);
    }

    /**
     * User::is_v2: whether the account has V2 encryption.
     */
    public function isV2(): bool
    {
        return $this->signed_public_key !== null && $this->security_state !== null && $this->security_version !== null;
    }

    /**
     * The client sends a hash of the master password; the server stores a PBKDF2 hash of that hash.
     */
    public function checkValidPassword(string $password): bool
    {
        return hash_equals($this->password_hash, self::hashPassword($password, $this->salt, $this->password_iterations));
    }

    public function masterPasswordSalt(): string
    {
        return mb_strtolower(trim($this->email));
    }

    public function checkValidRecoveryCode(string $recoveryCode): bool
    {
        return $this->totp_recover !== null && hash_equals(mb_strtolower($this->totp_recover), $recoveryCode);
    }

    public function checkValidApiKey(string $key): bool
    {
        return $this->api_key !== null && hash_equals($this->api_key, $key);
    }

    /**
     * Set the password hash and optionally a new user key, with as many
     * iterations as PASSWORD_ITERATIONS asks for now. The security stamp
     * can be reset, and routes named in $allowNextRoute may keep using the
     * previous stamp for two minutes.
     *
     * @param  list<string>|null  $allowNextRoute
     */
    public function setPassword(string $password, ?string $newKey, bool $resetSecurityStamp, ?array $allowNextRoute): void
    {
        $this->password_iterations = max($this->password_iterations, app(Config::class)->int('password_iterations'));
        $this->password_hash = self::hashPassword($password, $this->salt, $this->password_iterations);

        if ($allowNextRoute !== null) {
            $this->setStampException($allowNextRoute);
        }
        if ($newKey !== null) {
            $this->akey = $newKey;
        }
        if ($resetSecurityStamp) {
            $this->resetSecurityStamp();
        }
    }

    /**
     * User::check_persist_kdf_upgrade: raises the iterations of the stored
     * hash to PASSWORD_ITERATIONS once the password is known to be right.
     * Only while the stored hash is still the one that was checked, so that
     * it cannot undo a password change made meanwhile.
     *
     * @throws ApiError
     */
    public function checkPersistKdfUpgrade(string $passwordHash): void
    {
        $oldIterations = $this->password_iterations;
        $oldHash = $this->password_hash;
        if ($oldIterations >= app(Config::class)->int('password_iterations')) {
            return;
        }
        $this->setPassword($passwordHash, null, resetSecurityStamp: false, allowNextRoute: null);

        try {
            self::query()->where('uuid', $this->uuid)->where('password_iterations', $oldIterations)
                ->where('password_hash', self::binaryStream($oldHash))
                ->update([
                    'updated_at' => NaiveDateTime::format(Dates::now()),
                    'password_iterations' => $this->password_iterations,
                    'password_hash' => self::binaryStream($this->password_hash),
                ]);
        } catch (QueryException) {
            throw ApiError::message('Error updating user KDF iterations');
        }
    }

    /**
     * A new stamp signs out every session; the devices get new refresh
     * tokens. Route exceptions stay until they expire, as they are set for
     * the stamp being replaced; the grace of a key rotation ends.
     */
    public function resetSecurityStamp(): void
    {
        $this->security_stamp = Random::uuid();
        $this->setStampExceptions(array_filter($this->stampExceptions(), static fn (StampException $e): bool => $e->routes !== null && ! $e->isExpired()));
        Device::rotateRefreshTokensByUser($this->uuid);
    }

    /**
     * A new stamp after a key rotation: the access tokens already issued may
     * run out, as Bitwarden only checks the stamp on a refresh.
     */
    public function resetSecurityStampAfterKeyRotation(): void
    {
        $previousStamp = $this->security_stamp;
        $grace = array_filter($this->stampExceptions(), static fn (StampException $e): bool => $e->routes === null && ! $e->isExpired());

        $this->resetSecurityStamp();

        $grace[] = new StampException(null, $previousStamp, Dates::now()->getTimestamp() + LoginClaims::DEFAULT_VALIDITY);
        $this->setStampExceptions([...$this->stampExceptions(), ...$grace]);
    }

    /**
     * The routes may be called with the current stamp for two more minutes.
     *
     * @param  list<string>  $routes  Names of the Rust handlers
     */
    public function setStampException(array $routes): void
    {
        $this->setStampExceptions([new StampException($routes, $this->security_stamp, Dates::now()->getTimestamp() + 120)]);
    }

    /**
     * The previous stamps that are still accepted, expired ones included.
     *
     * @return list<StampException>
     */
    public function stampExceptions(): array
    {
        return StampException::listFromJson($this->stamp_exception);
    }

    /**
     * @param  array<StampException>  $exceptions
     */
    private function setStampExceptions(array $exceptions): void
    {
        $this->stamp_exception = $exceptions === [] ? null
            : Json::encode(array_map(static fn (StampException $exception): array => $exception->toArray(), array_values($exceptions)));
    }

    /**
     * The name, or the email when the name is empty.
     */
    public function displayName(): string
    {
        return $this->name === '' ? $this->email : $this->name;
    }

    /**
     * Without mail, users count as verified.
     */
    public function verified(): bool
    {
        return ! app(Config::class)->mailEnabled() || $this->verified_at !== null;
    }

    /**
     * User::v2_signature_key_pair
     */
    private function signatureKeyPair(): ?UserSignatureKeyPair
    {
        return $this->isV2() ? UserSignatureKeyPair::findByUser($this->uuid) : null;
    }

    /**
     * The `accountKeys` object (upstream's PrivateKeysResponseModel), null without a key pair.
     *
     * @return array<string, mixed>|null
     */
    public function accountKeysJson(): ?array
    {
        if ($this->private_key === null) {
            return null;
        }

        $signatureKeyPair = $this->signatureKeyPair();

        return Json::sorted([
            'publicKeyEncryptionKeyPair' => [
                'wrappedPrivateKey' => $this->private_key,
                'publicKey' => $this->public_key,
                'signedPublicKey' => $signatureKeyPair === null ? null : $this->signed_public_key,
                'object' => 'publicKeyEncryptionKeyPair',
            ],
            'securityState' => $signatureKeyPair === null ? null : [
                'securityState' => $this->security_state,
                'securityVersion' => $this->security_version,
            ],
            'signatureKeyPair' => $signatureKeyPair?->toApi(),
            'object' => 'privateKeys',
        ]);
    }

    /**
     * User::public_keys_json: what others need to encrypt for the user.
     *
     * @return array<string, mixed>
     */
    public function publicKeysJson(): array
    {
        $signatureKeyPair = $this->signatureKeyPair();

        return Json::sorted([
            'publicKey' => $this->public_key,
            'signedPublicKey' => $signatureKeyPair === null ? null : $this->signed_public_key,
            'verifyingKey' => $signatureKeyPair?->verifying_key,
            'object' => 'publicKeys',
        ]);
    }

    /**
     * User::to_json: the profile as the API shows it.
     *
     * @return array<string, mixed>
     */
    public function toApi(): array
    {
        $organizations = Membership::findConfirmedByUser($this->uuid)->map(static fn (Membership $member): array => $member->toApiProfile())->all();
        $organizationsNew = Membership::findAcceptedAndConfirmedByUser($this->uuid)->map(static fn (Membership $member): array => $member->toApiProfile())->all();

        return Json::sorted([
            '_status' => $this->status(),
            'accountKeys' => $this->accountKeysJson(),
            'id' => $this->uuid,
            'name' => $this->name,
            'email' => $this->email,
            'emailVerified' => $this->verified(),
            'premium' => true,
            'premiumFromOrganization' => false,
            'culture' => 'en-US',
            'twoFactorEnabled' => TwoFactor::findByUser($this->uuid)->isNotEmpty(),
            'key' => $this->akey,
            'privateKey' => $this->private_key,
            'securityStamp' => $this->security_stamp,
            'organizations' => array_values($organizations),
            'organizationsNew' => array_values($organizationsNew),
            'providers' => [],
            'providerOrganizations' => [],
            'forcePasswordReset' => false,
            'avatarColor' => $this->avatar_color,
            'usesKeyConnector' => false,
            'creationDate' => Dates::format($this->created_at),
            'object' => 'profile',
        ]);
    }

    public function status(): int
    {
        return $this->password_hash === '' ? self::STATUS_INVITED : self::STATUS_ENABLED;
    }

    /**
     * Insert or update the user; the email must be valid.
     *
     * @param  array<string, mixed>  $options
     *
     * @throws ApiError
     */
    public function save(array $options = []): bool
    {
        if (! EmailAddress::isValid($this->email)) {
            throw ApiError::message('User email '.EscapeDebug::of($this->email).' is not a valid email address');
        }

        $this->updated_at = Dates::now();
        $this->upsertRow(['uuid'], 'Error saving user');

        return true;
    }

    /**
     * Touch the revision date, which tells clients to sync.
     *
     * @throws ApiError
     */
    public function updateRevision(): void
    {
        $this->updated_at = Dates::now();
        self::updateRevisionOf($this->uuid, $this->updated_at);
    }

    /**
     * User::delete: with everything of the user. The last owner of an
     * organization cannot go.
     *
     * @throws ApiError
     */
    public function deleteUser(): void
    {
        foreach (Membership::findConfirmedByUser($this->uuid) as $member) {
            if ($member->atype === Membership::TYPE_OWNER && Membership::countConfirmedByOrgAndType($member->org_uuid, Membership::TYPE_OWNER) <= 1) {
                throw ApiError::message("Can't delete last owner");
            }
        }

        Send::deleteAllByUser($this->uuid);
        EmergencyAccess::deleteAllByUser($this->uuid);
        EmergencyAccess::deleteAllByGranteeEmail($this->email);
        Membership::deleteAllByUser($this->uuid);
        OrgCollection::releaseAllByUser($this->uuid, $this->email);
        Cipher::deleteAllByUser($this->uuid);
        Favorite::deleteAllByUser($this->uuid);
        Folder::deleteAllByUser($this->uuid);
        self::deleteRowsOf('auth_requests', $this->uuid, 'Error deleting auth requests for user');
        Device::deleteAllByUser($this->uuid);
        TwoFactor::deleteAllByUser($this->uuid);
        self::deleteRowsOf('twofactor_incomplete', $this->uuid, 'Error in twofactor_incomplete::delete_all_by_user()');
        WebauthnCredential::deleteAllByUser($this->uuid);
        UserSignatureKeyPair::deleteAllByUser($this->uuid);
        Invitation::take($this->email);

        try {
            self::query()->where('uuid', $this->uuid)->delete();
        } catch (QueryException) {
            throw ApiError::message('Error deleting user');
        }
    }

    /**
     * @throws ApiError
     */
    private static function deleteRowsOf(string $table, string $userUuid, string $error): void
    {
        try {
            DB::table($table)->where('user_uuid', $userUuid)->delete();
        } catch (QueryException) {
            throw ApiError::message($error);
        }
    }

    /**
     * update_uuid_revision: failures are only logged.
     */
    public static function updateUuidRevision(string $uuid): void
    {
        try {
            self::updateRevisionOf($uuid, Dates::now());
        } catch (ApiError $error) {
            logger()->warning("Failed to update revision for {$uuid}: {$error->getMessage()}");
        }
    }

    /**
     * try_update_uuid_revisions: several users at once.
     *
     * @param  list<string>  $uuids
     */
    public static function updateUuidRevisions(array $uuids): void
    {
        if ($uuids === [] || Transaction::deferRevisions($uuids)) {
            return;
        }
        $now = NaiveDateTime::format(Dates::now());
        try {
            // Databases limit the values of a statement.
            foreach (array_chunk($uuids, 500) as $chunk) {
                self::retry(static fn () => self::query()->whereIn('uuid', $chunk)->update(['updated_at' => $now]), 'Error updating user revisions');
            }
        } catch (ApiError $error) {
            logger()->warning("Failed to update user revisions: {$error->getMessage()}");
        }
    }

    /**
     * @throws ApiError
     */
    public static function updateAllRevisions(): void
    {
        self::retry(
            static fn () => self::query()->update(['updated_at' => NaiveDateTime::format(Dates::now())]),
            'Error updating revision date for all users',
        );
    }

    /**
     * User::get_all: every user, with the identifier of its SSO link.
     *
     * @return list<array{self, ?string}>
     */
    public static function getAll(): array
    {
        $identifiers = SsoUser::identifiers();

        return array_values(self::query()->get()->map(static fn (self $user): array => [$user, $identifiers[$user->uuid] ?? null])->all());
    }

    /**
     * User::has_v2_encryption: a private key wrapped as CoseEncrypt0B64 (type 7) and security version 2.
     */
    public function hasV2Encryption(): bool
    {
        return $this->security_version === 2 && preg_match('/^\+?0*7\./', (string) $this->private_key) === 1;
    }

    /**
     * User::find_by_mail. An address with a NUL byte matches no account, on
     * every database: PostgreSQL refuses it (Vaultwarden finds no user then),
     * and MySQL's and MariaDB's collations would skip the byte.
     */
    public static function findByMail(string $mail): ?self
    {
        if (str_contains($mail, "\0")) {
            return null;
        }

        return self::query()->where('email', mb_strtolower($mail))->first();
    }

    public static function findByUuid(string $uuid): ?self
    {
        return self::query()->where('uuid', $uuid)->first();
    }

    public function lastActive(): ?DateTimeImmutable
    {
        return Device::findLatestActiveByUser($this->uuid)?->updated_at;
    }

    /**
     * crypto::hash_password: PBKDF2-HMAC-SHA256 with 32 bytes of output.
     * OpenSSL's implementation gives the same bytes as hash_pbkdf2() in a
     * fraction of the time, which matters at 600,000 iterations per login.
     */
    public static function hashPassword(string $password, string $salt, int $iterations): string
    {
        $hash = openssl_pbkdf2($password, $salt, 32, max(1, $iterations), 'sha256');

        return $hash === false ? hash_pbkdf2('sha256', $password, $salt, max(1, $iterations), 32, true) : $hash;
    }

    /**
     * @throws ApiError
     */
    private static function updateRevisionOf(string $uuid, DateTimeImmutable $date): void
    {
        if (Transaction::deferRevisions([$uuid])) {
            return;
        }
        self::retry(
            static fn () => self::query()->where('uuid', $uuid)->update(['updated_at' => NaiveDateTime::format($date)]),
            'Error updating user revision',
        );
    }

    protected function binaryColumns(): array
    {
        return ['password_hash', 'salt'];
    }
}
