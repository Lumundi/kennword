<?php

namespace App\Models;

use App\Http\ApiError;
use Illuminate\Database\QueryException;

/**
 * The link of a user to an SSO identity (SsoUser in src/db/models/user.rs):
 * the provider's issuer and subject.
 *
 * @property string $user_uuid
 * @property string $identifier
 */
final class SsoUser extends Model
{
    protected $table = 'sso_users';

    protected $primaryKey = 'user_uuid';

    public static function new(string $userUuid, string $identifier): self
    {
        $ssoUser = new self;
        $ssoUser->user_uuid = $userUuid;
        $ssoUser->identifier = $identifier;

        return $ssoUser;
    }

    /**
     * A plain insert, like Vaultwarden's: a second link of the user fails.
     *
     * @throws ApiError
     */
    public function save(array $options = []): bool
    {
        if (str_contains($this->identifier, "\0")) {
            throw ApiError::message('Error saving SSO user');
        }
        try {
            self::query()->insert(['user_uuid' => $this->user_uuid, 'identifier' => $this->identifier]);
        } catch (QueryException) {
            throw ApiError::message('Error saving SSO user');
        }
        $this->exists = true;

        return true;
    }

    /**
     * SsoUser::find_by_identifier: the user linked to the identity. The
     * identifier is compared byte for byte: MySQL and MariaDB compare with
     * the column's collation, which ignores case and accents, and the
     * provider's subject is case-sensitive. An identifier with a NUL byte
     * matches none, as with User::findByMail().
     *
     * @return array{User, self}|null
     */
    public static function findByIdentifier(string $identifier): ?array
    {
        if (str_contains($identifier, "\0")) {
            return null;
        }
        $ssoUser = self::query()->where('identifier', $identifier)->get()
            ->first(static fn (self $candidate): bool => $candidate->identifier === $identifier);
        $user = $ssoUser === null ? null : User::findByUuid($ssoUser->user_uuid);

        return $ssoUser === null || $user === null ? null : [$user, $ssoUser];
    }

    /**
     * SsoUser::find_by_mail: the user with the address, and the identity it
     * is linked to, if any. The address is compared exactly apart from case,
     * so that an address that differs in accents only does not match under
     * MySQL's or MariaDB's collation, while one stored with capitals is
     * still found there, as with Vaultwarden.
     *
     * @return array{User, ?self}|null
     */
    public static function findByMail(string $email): ?array
    {
        if (str_contains($email, "\0")) {
            return null;
        }
        $email = mb_strtolower($email);
        $user = User::query()->where('email', $email)->get()
            ->first(static fn (User $candidate): bool => mb_strtolower($candidate->email) === $email);

        return $user === null ? null : [$user, self::query()->where('user_uuid', $user->uuid)->first()];
    }

    public static function findByUser(string $userUuid): ?self
    {
        return self::query()->where('user_uuid', $userUuid)->first();
    }

    /**
     * Whether the database holds a linked identity or a user's address that
     * it takes for these although the exact lookups above found none, as
     * MySQL's and MariaDB's collations do. Linking or signing up such an
     * identity would collide with the other user's unique keys; MySQL would
     * even turn the insert of the new user into an update of the other one.
     */
    public static function similarExists(string $identifier, ?string $email): bool
    {
        return self::query()->where('identifier', $identifier)->exists()
            || ($email !== null && User::query()->where('email', mb_strtolower($email))->exists());
    }

    /**
     * The identifier of each linked user.
     *
     * @return array<string, string> By user UUID
     */
    public static function identifiers(): array
    {
        /** @var array<string, string> */
        return self::query()->pluck('identifier', 'user_uuid')->all();
    }

    /**
     * SsoUser::delete
     *
     * @throws ApiError
     */
    public static function deleteByUser(string $userUuid): void
    {
        try {
            self::query()->where('user_uuid', $userUuid)->delete();
        } catch (QueryException) {
            throw ApiError::message('Error deleting sso user');
        }
    }
}
