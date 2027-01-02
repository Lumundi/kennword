<?php

namespace Tests\Support;

/**
 * Keys of an account as the clients send them, by their form only.
 */
final class EncryptionFixtures
{
    public const string KEY_ID = '0123456789abcdef0123456789abcdef';

    public const string NEW_KEY_ID = 'fedcba9876543210fedcba9876543210';

    /**
     * `accountKeys` with V2 encryption.
     *
     * @return array{userKeyEncryptedAccountPrivateKey: string, accountPublicKey: string, publicKeyEncryptionKeyPair: array<string, string>, signatureKeyPair: array<string, string>, securityState: array<string, int|string>}
     */
    public static function v2Keys(string $privateKey = '7.cHJpdmF0ZQ==', string $signingKey = '7.c2lnbmluZw=='): array
    {
        return [
            'userKeyEncryptedAccountPrivateKey' => $privateKey,
            'accountPublicKey' => 'public-key',
            'publicKeyEncryptionKeyPair' => ['wrappedPrivateKey' => $privateKey, 'publicKey' => 'public-key', 'signedPublicKey' => 'signed-public-key'],
            'signatureKeyPair' => ['signatureAlgorithm' => 'ed25519', 'wrappedSigningKey' => $signingKey, 'verifyingKey' => 'verifying-key'],
            'securityState' => ['securityState' => 'security-state', 'securityVersion' => 2],
        ];
    }

    /**
     * How the API shows the keys of v2Keys().
     *
     * @return array<string, mixed>
     */
    public static function v2KeysResponse(string $privateKey = '7.cHJpdmF0ZQ==', string $signingKey = '7.c2lnbmluZw=='): array
    {
        return [
            'object' => 'privateKeys',
            'publicKeyEncryptionKeyPair' => ['object' => 'publicKeyEncryptionKeyPair', 'publicKey' => 'public-key', 'signedPublicKey' => 'signed-public-key', 'wrappedPrivateKey' => $privateKey],
            'securityState' => ['securityState' => 'security-state', 'securityVersion' => 2],
            'signatureKeyPair' => ['object' => 'signatureKeyPair', 'verifyingKey' => 'verifying-key', 'wrappedSigningKey' => $signingKey],
        ];
    }

    /**
     * A master password in the current format.
     *
     * @return array{masterPasswordAuthentication: array<string, mixed>, masterPasswordUnlock: array<string, mixed>}
     */
    public static function masterPassword(string $email, string $hash = 'client-hash', string $key = '7.a2V5', ?string $keyId = self::KEY_ID): array
    {
        $kdf = ['kdfType' => 0, 'iterations' => 600000, 'memory' => null, 'parallelism' => null];

        return [
            'masterPasswordAuthentication' => ['kdf' => $kdf, 'salt' => $email, 'masterPasswordAuthenticationHash' => $hash],
            'masterPasswordUnlock' => ['kdf' => $kdf, 'salt' => $email, 'masterKeyWrappedUserKey' => $key, 'containedKeyId' => $keyId],
        ];
    }
}
