<?php

namespace App\Auth;

use App\Config\Config;
use App\Http\Json;
use App\Models\Device;
use App\Models\Membership;
use App\Models\SsoUser;
use App\Models\User;
use App\Models\WebauthnCredential;
use App\Support\JsonValue;

/**
 * src/api/user_decryption.rs: the ways a client can unlock the vault, as
 * `UserDecryptionOptions` of a login and `userDecryption` of a sync.
 */
final class UserDecryption
{
    /**
     * build_sync_user_decryption
     *
     * @return array<string, mixed>
     */
    public static function forSync(User $user, Device $device, Config $config): array
    {
        $withTrusted = $config->bool('sso_enabled') && ($config->bool('sso_only') || SsoUser::findByUser($user->uuid) !== null);

        return self::forToken($user, $device, $withTrusted, $config);
    }

    /**
     * build_token_user_decryption_options. The option for trusted devices
     * needs an SSO login and a master password: without one, the clients
     * could not set it up.
     *
     * @return array<string, mixed>
     */
    public static function forToken(User $user, Device $device, bool $withTrusted, Config $config): array
    {
        $hasMasterPassword = $user->password_hash !== '';
        $options = [
            'hasMasterPassword' => $hasMasterPassword,
            'masterPasswordUnlock' => $hasMasterPassword ? [
                'kdf' => [
                    'kdfType' => $user->client_kdf_type,
                    'iterations' => $user->client_kdf_iter,
                    'memory' => $user->client_kdf_memory,
                    'parallelism' => $user->client_kdf_parallelism,
                ],
                // Named inconsistently; the apps move to the "wrapped" variant.
                'masterKeyEncryptedUserKey' => $user->akey,
                'masterKeyWrappedUserKey' => $user->akey,
                'salt' => $user->masterPasswordSalt(),
                'containedKeyId' => $user->key_id,
            ] : null,
            'object' => 'userDecryptionOptions',
        ];

        // Left out rather than null.
        if ($user->key_id !== null) {
            $options['userKeyId'] = $user->key_id;
        }
        [$valid, $upgradeToken] = JsonValue::decode((string) $user->v2_upgrade_token);
        if ($valid) {
            $options['v2UpgradeToken'] = $upgradeToken;
        }
        $prfOptions = WebauthnCredential::findByUser($user->uuid)->map(static fn (WebauthnCredential $credential): ?array => $credential->toSyncPrfOption())->filter()->values()->all();
        if ($prfOptions !== []) {
            $options['webAuthnPrfOptions'] = $prfOptions;
        }
        if ($withTrusted && $config->bool('sso_trusted_device_encryption') && $hasMasterPassword) {
            // The clients read either spelling.
            $options['trustedDeviceOption'] = $options['TrustedDeviceOption'] = self::trustedDevice($user, $device);
        }

        return Json::sorted($options);
    }

    /**
     * @return array<string, mixed>
     */
    private static function trustedDevice(User $user, Device $device): array
    {
        $trusted = [
            'hasAdminApproval' => false,
            'hasLoginApprovingDevice' => Device::findByUser($user->uuid)
                ->contains(static fn (Device $other): bool => $other->uuid !== $device->uuid && $other->canApproveTrustedLogin()),
            'hasManageResetPasswordPermission' => Membership::findConfirmedByUser($user->uuid)
                ->contains(static fn (Membership $member): bool => in_array($member->atype, [Membership::TYPE_OWNER, Membership::TYPE_ADMIN], true)),
            'isTdeOffboarding' => false,
        ];
        if ($device->encrypted_user_key !== null) {
            $trusted['encryptedUserKey'] = $trusted['EncryptedUserKey'] = $device->encrypted_user_key;
        }
        if ($device->encrypted_private_key !== null) {
            $trusted['encryptedPrivateKey'] = $trusted['EncryptedPrivateKey'] = $device->encrypted_private_key;
        }

        return $trusted;
    }
}
