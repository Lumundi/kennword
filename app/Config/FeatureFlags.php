<?php

namespace App\Config;

/**
 * Client feature flags that EXPERIMENTAL_CLIENT_FEATURE_FLAGS may enable
 * (SUPPORTED_FEATURE_FLAGS in src/config.rs).
 */
final class FeatureFlags
{
    public const array SUPPORTED = [
        // Auth Team
        'pm-5594-safari-account-switching',
        'pm-32413-multi-client-password-management',
        // Autofill Team
        'undetermined-cipher-scenario-logic',
        'enable-basic-auth-response',
        'fill-assist-targeting-rules',
        'ssh-agent-v2',
        'ssh-ecdsa',
        'post-quantum-ssh-keys',
        'windows-desktop-autotype',
        'windows-desktop-autotype-ga',
        // Key Management Team
        'innovation-sprint-shared-unlock-part-2',
        'biometrics-sdk-ipc',
        'windows-native-credential-sync',
        'macos-native-credential-sync',
        'enable-account-encryption-v2-jit-password-registration',
        'pm-27278-v2-password-registration',
        'p384-passkeys',
        // Mobile Team
        'pm-34171-card-scanner',
        // Platform Team
        'pm-30529-webauthn-related-origins',
        'content-script-ipc-channel-framework',
        // Tools Team
        'pm-31885-send-controls',
        // Vault Team
        'pm-31948-org-user-notification-banner',
        'pm-32009-new-item-types',
        'pm-20558-migrate-myvault-to-myitems',
        'pm-35928-premium-user-health-reports',
    ];

    /**
     * parse_experimental_client_feature_flags
     *
     * @param  'all'|'valid'|'invalid'  $filter
     * @return array<string, true>
     */
    public static function parse(string $flags, string $filter = 'all'): array
    {
        $parsed = [];
        foreach (explode(',', $flags) as $flag) {
            $flag = trim($flag);
            $supported = in_array($flag, self::SUPPORTED, true);
            if ($flag !== '' && ($filter === 'all' || ($filter === 'valid') === $supported)) {
                $parsed[$flag] = true;
            }
        }

        return $parsed;
    }
}
