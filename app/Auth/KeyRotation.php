<?php

namespace App\Auth;

use App\Http\ApiError;
use App\Http\Controllers\CiphersController;
use App\Http\Data\CipherData;
use App\Http\Data\KeyRotationData;
use App\Http\Data\SendData;
use App\Http\Json;
use App\Models\Casts\NaiveDateTime;
use App\Models\Cipher;
use App\Models\Device;
use App\Models\EmergencyAccess;
use App\Models\Folder;
use App\Models\Membership;
use App\Models\Organization;
use App\Models\Send;
use App\Models\User;
use App\Models\UserSignatureKeyPair;
use App\Notifications\Notify;
use App\Support\Dates;
use App\Support\EncString;
use App\Support\LogOutReason;
use App\Support\UpdateType;
use Illuminate\Database\QueryException;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use stdClass;

/**
 * The rotation of the user key (rotate_account in src/api/core/accounts.rs):
 * the client sends everything that is encrypted with it, encrypted with a
 * new one. An upgrade to V2 encryption is a rotation too.
 */
final readonly class KeyRotation
{
    public function __construct(
        private CiphersController $ciphers,
        private Notify $nt,
    ) {}

    /**
     * Every check first, then the re-encrypted data and the new keys.
     *
     * @param  string  $wrappedUserKey  The new user key, wrapped by the master key
     * @param  array{hash: string, hint: ?string}|null  $newPassword  Only when the password changes with the key
     *
     * @throws ApiError
     */
    public function rotate(Headers $headers, AccountKeys $keys, KeyRotationData $data, string $wrappedUserKey, ?array $newPassword): void
    {
        $user = $headers->user;
        $ciphers = Cipher::findOwnedByUser($user->uuid)->keyBy('uuid');
        $folders = Folder::findByUser($user->uuid)->keyBy('uuid');
        // Only those with a key take part, of emergency access, account recovery and trusted devices.
        $emergencyAccess = EmergencyAccess::findAllConfirmedByGrantorUuid($user->uuid)
            ->filter(static fn (EmergencyAccess $access): bool => $access->key_encrypted !== null)->keyBy('uuid');
        $memberships = Membership::findByUser($user->uuid)->filter(static fn (Membership $m): bool => $m->reset_password_key !== null)->keyBy('org_uuid');
        $devices = self::trustedDevices($user->uuid);
        $sends = Send::findByUser($user->uuid)->keyBy('uuid');

        // validate_rotation_data: whatever is left out would be unreadable afterwards.
        $personal = array_values(array_filter($data->ciphers, static fn (CipherData $cipher): bool => $cipher->organizationId === null));
        self::checkComplete($ciphers, array_map(static fn (CipherData $cipher): ?string => $cipher->id, $personal), 'ciphers');
        self::checkComplete($folders, array_column($data->folders, 'id'), 'folders');
        self::checkComplete($emergencyAccess, array_column($data->emergencyAccess, 'id'), 'emergency access keys');
        self::checkComplete($memberships, array_column($data->accountRecovery, 'organizationId'), 'reset password keys');
        self::checkComplete($devices, array_column($data->devices, 'deviceId'), 'trusted device keys');
        self::checkComplete($sends, array_map(static fn (SendData $send): ?string => $send->id, $data->sends), 'sends');

        // A client that rotates a user key that was already replaced has to sync first.
        if ($user->key_id !== null && $data->oldUserKeyId !== null && $user->key_id !== $data->oldUserKeyId) {
            throw ApiError::message('The user key being rotated is not the current user key. Sync and try again.', 409);
        }
        self::checkAccountKeys($user, $keys);

        // An upgrade keeps the sessions; for an account that has V2 already the token means nothing.
        $isUpgrade = $data->v2UpgradeToken !== null && ! $user->isV2();
        $upgradeToken = $isUpgrade ? Json::encode($data->v2UpgradeToken) : null;

        // Of repeated entries the first counts.
        $recoveryKeys = [];
        foreach ($data->accountRecovery as ['organizationId' => $orgId, 'resetPasswordKey' => $key]) {
            $recoveryKeys[$orgId] ??= (string) $key;
        }
        foreach ($memberships->keys() as $orgId) {
            $hasKey = trim($recoveryKeys[$orgId] ?? '') !== '';
            // An upgrade cannot re-wrap these without asking whether the organization is to be trusted, so they stay and get the token.
            if ($isUpgrade && $hasKey) {
                throw ApiError::message('Account recovery keys cannot be rotated during a V1 to V2 upgrade rotation.');
            }
            if (! $isUpgrade && ! $hasKey) {
                throw ApiError::message('Account recovery keys cannot be null or empty during rotation.');
            }
        }

        $emergencyKeys = [];
        foreach ($data->emergencyAccess as ['id' => $id, 'keyEncrypted' => $key]) {
            if (! array_key_exists($id, $emergencyKeys)) {
                $emergencyKeys[$id] = $key;
            }
        }
        foreach ($emergencyAccess->keys() as $id) {
            if (($emergencyKeys[$id] ?? null) === null) {
                throw ApiError::message('Emergency access keys cannot be set to null during rotation.');
            }
        }

        $passkeys = self::validatePasskeys($user->uuid, $data->passkeys);

        // Saving's own checks, so that they cannot fail halfway.
        foreach ($personal as $cipherData) {
            $cipher = $cipherData->id === null ? null : $ciphers->get($cipherData->id);
            if ($cipher !== null) {
                $this->ciphers->validateCipherUpdate($cipher, $cipherData, $headers, UpdateType::None);
            }
        }

        // Unlike upstream in one transaction: a rotation that stops halfway leaves items under a key that is stored nowhere.
        DB::transaction(function () use ($headers, $user, $keys, $data, $wrappedUserKey, $newPassword, $ciphers, $personal, $folders,
            $emergencyAccess, $emergencyKeys, $memberships, $recoveryKeys, $devices, $sends, $passkeys, $isUpgrade, $upgradeToken): void {
            // Ids that are not the user's are ignored, like upstream.
            foreach ($data->folders as ['id' => $id, 'name' => $name]) {
                $folder = $id === null ? null : $folders->get($id);
                if ($folder !== null) {
                    $folder->name = $name;
                    $folder->save();
                }
            }
            foreach ($emergencyAccess as $id => $access) {
                $access->key_encrypted = $emergencyKeys[$id] ?? null;
                $access->save();
            }
            foreach ($memberships as $orgId => $membership) {
                if (! $isUpgrade) {
                    $membership->reset_password_key = $recoveryKeys[$orgId] ?? null;
                }
                $membership->v2_upgrade_token = $upgradeToken;
                $membership->save();
            }
            self::rotatePasskeys($user->uuid, $passkeys);
            self::rotateTrustedDevices($devices, $data->devices);
            foreach ($data->sends as $sendData) {
                $send = $sendData->id === null ? null : $sends->get($sendData->id);
                if ($send !== null) {
                    // Only the key changes.
                    $send->akey = $sendData->key;
                    $send->save();
                }
            }
            foreach ($personal as $cipherData) {
                $cipher = $cipherData->id === null ? null : $ciphers->get($cipherData->id);
                if ($cipher !== null) {
                    $this->ciphers->rotateCipherData($cipher, $cipherData, $headers);
                }
            }

            $user->v2_upgrade_token = $upgradeToken;
            $keys->apply($user);
            // The old id names a key that no longer exists, so it is replaced even when the new key has none.
            $user->key_id = $data->newUserKeyId;
            $user->akey = $wrappedUserKey;
            if ($newPassword !== null) {
                // A new password ends every session.
                $user->password_hint = $newPassword['hint'];
                $user->setPassword($newPassword['hash'], null, true, null);
            } elseif (! $isUpgrade) {
                $user->resetSecurityStampAfterKeyRotation();
            }
            $keys->saveSignatureKeyPair($user->uuid);
            $user->save();
        });

        // Prevent logging out the client where the user requested this endpoint from.
        // On an upgrade, the reason lets the others sync instead.
        $this->nt->sendLogout($user, $headers->device, $isUpgrade ? LogOutReason::KeyRotation : null);
    }

    /**
     * get_key_rotation_data: the keys the new user key is shared with.
     *
     * @return array<string, mixed>
     */
    public static function rotationData(string $userUuid): array
    {
        $organizations = [];
        foreach (Membership::findByUser($userUuid) as $membership) {
            $org = $membership->reset_password_key === null ? null : Organization::findByUuid($membership->org_uuid);
            if ($org?->public_key !== null) {
                $organizations[] = [
                    'organizationId' => $org->uuid,
                    'organizationName' => $org->name,
                    'organizationPublicKey' => $org->public_key,
                    'object' => 'organizationPasswordResetKeyData',
                ];
            }
        }

        $emergencyAccess = [];
        foreach (EmergencyAccess::findAllConfirmedByGrantorUuid($userUuid) as $access) {
            $grantee = $access->key_encrypted === null || $access->grantee_uuid === null ? null : User::findByUuid($access->grantee_uuid);
            if ($grantee?->public_key !== null) {
                $emergencyAccess[] = [
                    'id' => $access->uuid,
                    'granteeId' => $grantee->uuid,
                    'granteeName' => $grantee->name,
                    'granteeEmail' => $grantee->email,
                    'publicKey' => $grantee->public_key,
                    'object' => 'emergencyAccessKeyData',
                ];
            }
        }

        return Json::sorted([
            'organizationPasswordResetKeyData' => $organizations,
            'emergencyAccessKeyData' => $emergencyAccess,
            'trustedDeviceKeyData' => self::trustedDevices($userUuid)->values()->map(static fn (Device $device): array => [
                'id' => $device->uuid,
                'encryptedPublicKey' => $device->getAttribute('encrypted_public_key'),
                'encryptedUserKey' => $device->getAttribute('encrypted_user_key'),
                'object' => 'trustedDeviceKeyData',
            ])->all(),
            'passkeyKeyData' => self::passkeyRotationData($userUuid),
            'object' => 'keyRotationData',
        ]);
    }

    /**
     * A stored V2UpgradeTokenData, which lets sessions that still hold the V1
     * user key unwrap the V2 one; null when it cannot be read.
     *
     * @return array{wrappedUserKey1: string, wrappedUserKey2: string}|null
     */
    public static function readUpgradeToken(?string $json): ?array
    {
        $token = $json === null ? null : json_decode($json, true);
        $key1 = is_array($token) ? ($token['wrappedUserKey1'] ?? null) : null;
        $key2 = is_array($token) ? ($token['wrappedUserKey2'] ?? null) : null;

        return is_string($key1) && is_string($key2) ? ['wrappedUserKey1' => $key1, 'wrappedUserKey2' => $key2] : null;
    }

    /**
     * validate_rotation_account_keys: the public key never changes, nor the
     * verifying key of a V2 account.
     *
     * @throws ApiError
     */
    private static function checkAccountKeys(User $user, AccountKeys $keys): void
    {
        if ($user->public_key !== $keys->publicKey) {
            throw ApiError::message('Changing the asymmetric keypair is not possible during key rotation');
        }

        if ($keys->v2 === null) {
            if ($user->isV2()) {
                throw ApiError::message('Cannot downgrade an account from v2 to v1 encryption during key rotation');
            }
            if (EncString::type($keys->privateKey) !== EncString::TYPE_AES_CBC_256_HMAC_SHA256) {
                throw ApiError::message('The provided account private key was not wrapped with AES-256-CBC-HMAC');
            }

            return;
        }

        // Both a V2 rotation and the upgrade end up with a COSE user key that wraps the private keys.
        if (EncString::type($keys->v2['signingKey']) !== EncString::TYPE_COSE_ENCRYPT0) {
            throw ApiError::message('The provided signing key data is not wrapped with XChaCha20-Poly1305.');
        }
        if (EncString::type($keys->privateKey) !== EncString::TYPE_COSE_ENCRYPT0) {
            throw ApiError::message('The provided private key encryption key is not wrapped with XChaCha20-Poly1305.');
        }

        // The upgrade is where the signature key pair comes from.
        if ($user->isV2()) {
            $keyPair = UserSignatureKeyPair::findByUser($user->uuid) ?? throw ApiError::message('The account is missing its signature key pair');
            if ($keyPair->verifying_key !== $keys->v2['verifyingKey']) {
                throw ApiError::message('Changing the verifying key is not possible during key rotation');
            }
        }
    }

    /**
     * @param  Collection<array-key, covariant mixed>  $existing  By id
     * @param  list<?string>  $provided
     *
     * @throws ApiError
     */
    private static function checkComplete(Collection $existing, array $provided, string $what): void
    {
        $ids = array_map(static fn (int|string $id): string => (string) $id, $existing->keys()->all());
        if (array_diff($ids, array_filter($provided, is_string(...))) !== []) {
            throw ApiError::message("All existing {$what} must be included in the rotation");
        }
    }

    /**
     * The devices that hold the user key for trusted device encryption
     * (Device::is_trusted).
     *
     * @return Collection<array-key, Device>
     */
    private static function trustedDevices(string $userUuid): Collection
    {
        return Device::findByUser($userUuid)->toBase()->filter(static fn (Device $device): bool => $device->getAttribute('encrypted_user_key') !== null
            && $device->getAttribute('encrypted_public_key') !== null
            && $device->getAttribute('encrypted_private_key') !== null)->keyBy('uuid');
    }

    /**
     * @param  Collection<array-key, Device>  $devices
     * @param  list<array{deviceId: string, encryptedUserKey: string, encryptedPublicKey: string}>  $unlockData
     *
     * @throws ApiError
     */
    private static function rotateTrustedDevices(Collection $devices, array $unlockData): void
    {
        // Of repeated entries the last counts.
        foreach (array_column($unlockData, null, 'deviceId') as $deviceId => $keys) {
            $device = $devices->get($deviceId);
            if ($device !== null) {
                $device->setAttribute('encrypted_public_key', $keys['encryptedPublicKey']);
                $device->setAttribute('encrypted_user_key', $keys['encryptedUserKey']);
                $device->save();
            }
        }
    }

    /**
     * The passkeys that unlock the vault, those with an enabled PRF
     * (WebauthnCredential::prf_status).
     *
     * @return Collection<array-key, stdClass>
     */
    private static function passkeys(string $userUuid): Collection
    {
        return DB::table('webauthn_credentials')->where('user_uuid', $userUuid)->where('supports_prf', true)
            ->whereNotNull('encrypted_user_key')->whereNotNull('encrypted_public_key')->whereNotNull('encrypted_private_key')
            ->get(['uuid', 'encrypted_user_key', 'encrypted_public_key']);
    }

    /**
     * webauthn_login::rotation_key_data
     *
     * @return list<array<string, mixed>>
     */
    private static function passkeyRotationData(string $userUuid): array
    {
        return array_values(self::passkeys($userUuid)->map(static fn (stdClass $passkey): array => [
            'id' => $passkey->uuid,
            'encryptedPublicKey' => $passkey->encrypted_public_key,
            'encryptedUserKey' => $passkey->encrypted_user_key,
            'object' => 'passkeyKeyData',
        ])->all());
    }

    /**
     * webauthn_login::validate_rotation: every passkey that unlocks the vault
     * needs both keys; returned by its id.
     *
     * @param  list<array{id: string, encryptedUserKey: ?string, encryptedPublicKey: ?string}>  $unlockData
     * @return array<string, array{userKey: string, publicKey: string}>
     *
     * @throws ApiError
     */
    private static function validatePasskeys(string $userUuid, array $unlockData): array
    {
        $rotated = [];
        foreach (self::passkeys($userUuid)->pluck('uuid') as $id) {
            $keys = array_find($unlockData, static fn (array $keys): bool => $keys['id'] === $id)
                ?? throw ApiError::message('All existing webauthn prf keys must be included in the rotation.');
            $userKey = $keys['encryptedUserKey'] ?? throw ApiError::message('WebAuthn prf keys must have user-key during rotation.');
            $publicKey = $keys['encryptedPublicKey'] ?? throw ApiError::message('WebAuthn prf keys must have public-key during rotation.');
            if (! EncString::isValidRsa($userKey) || strlen($userKey) > 2000) {
                throw ApiError::message('The field EncryptedUserKey is not a valid encrypted string.');
            }
            if (! EncString::isValidSymmetric($publicKey) || strlen($publicKey) > 2000) {
                throw ApiError::message('The field EncryptedPublicKey is not a valid encrypted string.');
            }
            $rotated[$keys['id']] = ['userKey' => $userKey, 'publicKey' => $publicKey];
        }

        return $rotated;
    }

    /**
     * WebauthnCredential::rotate_keys: only the keys, as a login may move the
     * passkey's challenge time meanwhile.
     *
     * @param  array<string, array{userKey: string, publicKey: string}>  $passkeys
     *
     * @throws ApiError
     */
    private static function rotatePasskeys(string $userUuid, array $passkeys): void
    {
        foreach ($passkeys as $id => $keys) {
            try {
                DB::table('webauthn_credentials')->where('uuid', $id)->where('user_uuid', $userUuid)->update([
                    'encrypted_user_key' => $keys['userKey'],
                    'encrypted_public_key' => $keys['publicKey'],
                    'updated_at' => NaiveDateTime::format(Dates::now()),
                ]);
            } catch (QueryException) {
                throw ApiError::message('Error saving passkey');
            }
        }
    }
}
