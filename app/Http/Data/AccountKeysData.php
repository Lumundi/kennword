<?php

namespace App\Http\Data;

use App\Auth\AccountKeys;
use App\Http\ApiError;
use App\Http\HttpStatus;
use App\Models\UserSignatureKeyPair;
use App\Support\EscapeDebug;

/**
 * AccountKeysData in src/api/core/accounts.rs, the `accountKeys` of a
 * request: a V1 key pair, or V2 with a signature key pair and security state.
 */
final readonly class AccountKeysData
{
    /**
     * @param  array{wrappedPrivateKey: string, publicKey: string, signedPublicKey: ?string}|null  $keyPair
     * @param  array{signatureAlgorithm: string, wrappedSigningKey: string, verifyingKey: string}|null  $signatureKeyPair
     * @param  array{securityState: string, securityVersion: int}|null  $securityState
     */
    private function __construct(
        private ?string $privateKey,
        private ?string $publicKey,
        private ?array $keyPair,
        private ?array $signatureKeyPair,
        private ?array $securityState,
    ) {}

    /**
     * @throws HttpStatus
     */
    public static function fromFields(Fields $fields): self
    {
        $keyPair = $fields->optionalObject('publicKeyEncryptionKeyPair');
        $signatureKeyPair = $fields->optionalObject('signatureKeyPair');
        $securityState = $fields->optionalObject('securityState');

        return new self(
            $fields->optionalString('userKeyEncryptedAccountPrivateKey'),
            $fields->optionalString('accountPublicKey'),
            $keyPair === null ? null : self::keyPair($keyPair),
            $signatureKeyPair === null ? null : self::signatureKeyPair($signatureKeyPair),
            $securityState === null ? null : self::securityState($securityState),
        );
    }

    /**
     * WrappedAccountCryptographicState: V2 only, with all three parts. The
     * nested pair stands in for the top-level keys, so that a partial state
     * cannot pass as V1.
     *
     * @throws HttpStatus
     */
    public static function fromCryptographicState(Fields $fields): self
    {
        $keyPair = self::keyPair($fields->object('publicKeyEncryptionKeyPair'));

        return new self(
            $keyPair['wrappedPrivateKey'],
            $keyPair['publicKey'],
            $keyPair,
            self::signatureKeyPair($fields->object('signatureKeyPair')),
            self::securityState($fields->object('securityState')),
        );
    }

    /**
     * Bitwarden's model checks, and the V2 fields all or none: no client can
     * unlock a partial V2 state.
     *
     * @throws ApiError
     */
    public function validate(): AccountKeys
    {
        // Required like upstream, but only used without the nested pair.
        $privateKey = ModelRules::required($this->privateKey, 'UserKeyEncryptedAccountPrivateKey');
        $publicKey = ModelRules::required($this->publicKey, 'AccountPublicKey');
        $signedPublicKey = null;
        if ($this->keyPair !== null) {
            $privateKey = ModelRules::required($this->keyPair['wrappedPrivateKey'], 'WrappedPrivateKey');
            $publicKey = ModelRules::required($this->keyPair['publicKey'], 'PublicKey');
            $signedPublicKey = $this->keyPair['signedPublicKey'];
        }

        $signature = $this->signatureKeyPair;
        if ($signature !== null) {
            ModelRules::required($signature['signatureAlgorithm'], 'SignatureAlgorithm');
            ModelRules::required($signature['wrappedSigningKey'], 'WrappedSigningKey');
            ModelRules::required($signature['verifyingKey'], 'VerifyingKey');
        }
        $state = $this->securityState;
        if ($state !== null) {
            ModelRules::required($state['securityState'], 'SecurityState');
            ModelRules::maxLength($state['securityState'], 10_000, 'SecurityState');
        }

        if ($signedPublicKey === null && $signature === null && $state === null) {
            return new AccountKeys($privateKey, $publicKey);
        }
        if ($signedPublicKey === null || $signature === null || $state === null) {
            throw ApiError::message('Invalid account keys: the signed public key, signature key pair and security state must either all be present or all be absent');
        }

        return new AccountKeys($privateKey, $publicKey, [
            'signedPublicKey' => ModelRules::required($signedPublicKey, 'SignedPublicKey'),
            'signingKey' => $signature['wrappedSigningKey'],
            'verifyingKey' => $signature['verifyingKey'],
            'signatureAlgorithm' => UserSignatureKeyPair::ALGORITHMS[$signature['signatureAlgorithm']]
                ?? throw ApiError::message('Unsupported signature algorithm: '.EscapeDebug::of($signature['signatureAlgorithm'])),
            'securityState' => $state['securityState'],
            'securityVersion' => $state['securityVersion'],
        ]);
    }

    /**
     * @return array{wrappedPrivateKey: string, publicKey: string, signedPublicKey: ?string}
     *
     * @throws HttpStatus
     */
    private static function keyPair(Fields $fields): array
    {
        return [
            'wrappedPrivateKey' => $fields->string('wrappedPrivateKey'),
            'publicKey' => $fields->string('publicKey'),
            'signedPublicKey' => $fields->optionalString('signedPublicKey'),
        ];
    }

    /**
     * @return array{signatureAlgorithm: string, wrappedSigningKey: string, verifyingKey: string}
     *
     * @throws HttpStatus
     */
    private static function signatureKeyPair(Fields $fields): array
    {
        return [
            'signatureAlgorithm' => $fields->string('signatureAlgorithm'),
            'wrappedSigningKey' => $fields->string('wrappedSigningKey'),
            'verifyingKey' => $fields->string('verifyingKey'),
        ];
    }

    /**
     * @return array{securityState: string, securityVersion: int}
     *
     * @throws HttpStatus
     */
    private static function securityState(Fields $fields): array
    {
        return ['securityState' => $fields->string('securityState'), 'securityVersion' => $fields->int('securityVersion')];
    }
}
