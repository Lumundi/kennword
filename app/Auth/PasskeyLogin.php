<?php

namespace App\Auth;

use App\Auth\Webauthn\Base64UrlSafe;
use App\Auth\Webauthn\CeremonyState;
use App\Auth\Webauthn\ClientResponses;
use App\Auth\Webauthn\Credential;
use App\Auth\Webauthn\Webauthn;
use App\Auth\Webauthn\WebauthnError;
use App\Config\Config;
use App\Http\ApiError;
use App\Http\Data\Fields;
use App\Http\Json;
use App\Models\User;
use App\Models\WebauthnCredential;
use App\Support\Dates;
use App\Support\EncString;
use App\Support\JsonValue;

/**
 * Logging in with a passkey (src/api/core/webauthn_login.rs). The server
 * keeps no state between the steps of a ceremony: the client gets it in a
 * signed token and sends it back. WebauthnCredential::useChallenge() makes
 * each assertion single use.
 */
final readonly class PasskeyLogin
{
    private const string SCOPE_AUTHENTICATION = 'Authentication';

    private const string SCOPE_UPDATE_KEY_SET = 'UpdateKeySet';

    private const string SCOPE_REGISTRATION = 'Registration';

    /**
     * TokenScope::lifetime, in minutes.
     */
    private const array LIFETIME = [self::SCOPE_REGISTRATION => 7, self::SCOPE_AUTHENTICATION => 17, self::SCOPE_UPDATE_KEY_SET => 17];

    public function __construct(
        private Config $config,
        private Jwt $jwt,
    ) {}

    /**
     * The options and token to create a passkey with. Logging in without a
     * user name needs a discoverable one, which webauthn-rs does not ask for.
     *
     * @return array<string, mixed>
     *
     * @throws ApiError
     */
    public function creationOptions(User $user): array
    {
        $exclude = [];
        foreach (WebauthnCredential::findByUser($user->uuid) as $credential) {
            $id = Base64UrlSafe::decodeRequest($credential->credential_id);
            if ($id !== null) {
                $exclude[] = $id;
            }
        }
        try {
            [$options, $state] = Webauthn::forPasskeyLogin($this->config)->startPasskeyRegistration($user->uuid, $user->email, $user->displayName(), $exclude);
        } catch (WebauthnError $error) {
            throw $error->toApiError();
        }
        $options['authenticatorSelection'] = ['residentKey' => 'required', 'requireResidentKey' => true, 'userVerification' => 'required'];
        // The clients add the PRF extension themselves.
        $options['extensions'] = null;

        return Json::sorted([
            'options' => $options,
            'token' => $this->encodeState(self::SCOPE_REGISTRATION, $user->uuid, $state),
            'object' => 'webauthnCredentialCreateOptions',
        ]);
    }

    /**
     * The state of a registration the user started.
     *
     * @throws ApiError
     */
    public function registrationState(string $token, string $userUuid): CeremonyState
    {
        return $this->decodeState($token, self::SCOPE_REGISTRATION, $userUuid)[1];
    }

    /**
     * The credential the client created, null when its response is not sound.
     *
     * @param  array{attestationObject: string, clientDataJson: string}  $response
     */
    public function finishRegistration(array $response, CeremonyState $state): ?Credential
    {
        try {
            return Webauthn::forPasskeyLogin($this->config)->finishPasskeyRegistration($response, $state);
        } catch (WebauthnError) {
            return null;
        }
    }

    /**
     * login_assertion_options
     *
     * @return array<string, mixed>
     */
    public function loginAssertionOptions(): array
    {
        return $this->assertionOptions(self::SCOPE_AUTHENTICATION, null);
    }

    /**
     * The first step of turning on vault unlock.
     *
     * @return array<string, mixed>
     */
    public function updateAssertionOptions(string $userUuid): array
    {
        return $this->assertionOptions(self::SCOPE_UPDATE_KEY_SET, $userUuid);
    }

    /**
     * assert_login: the user and the passkey that answered a login challenge.
     *
     * @return array{User, WebauthnCredential}
     *
     * @throws ApiError
     */
    public function assertLogin(string $token, string $deviceResponse, string $ip): array
    {
        [$issuedAt, $state] = $this->decodeState($token, self::SCOPE_AUTHENTICATION, null);
        $response = ClientResponses::assertion(JsonValue::decode($deviceResponse)[1]) ?? throw self::invalidCredential($ip);

        return $this->assertCredential($issuedAt, $state, $response, $ip);
    }

    /**
     * The user and the passkey that answered a challenge for turning on vault unlock.
     *
     * @param  array{rawId: string, authenticatorData: string, clientDataJson: string, signature: string, userHandle: ?string, appid: ?bool}  $response
     * @return array{User, WebauthnCredential}
     *
     * @throws ApiError
     */
    public function assertUpdate(string $token, string $userUuid, array $response, string $ip): array
    {
        [$issuedAt, $state] = $this->decodeState($token, self::SCOPE_UPDATE_KEY_SET, $userUuid);

        return $this->assertCredential($issuedAt, $state, $response, $ip);
    }

    /**
     * validate_prf_key: an RSA key wraps the user key, a symmetric one the others.
     *
     * @throws ApiError
     */
    public static function validatePrfKey(string $value, string $field, bool $userKey): void
    {
        $valid = $userKey ? EncString::isValidRsa($value) : EncString::isValidSymmetric($value);
        if (! $valid || strlen($value) > 2000) {
            throw ApiError::message("The field {$field} is not a valid encrypted string.");
        }
    }

    /**
     * rotation_key_data: the passkeys whose keys a rotation has to include.
     *
     * @return list<array<string, mixed>>
     */
    public static function rotationKeyData(string $userUuid): array
    {
        $data = [];
        foreach (WebauthnCredential::findByUser($userUuid) as $credential) {
            if ($credential->prfStatus() === WebauthnCredential::PRF_ENABLED) {
                $data[] = Json::sorted([
                    'id' => $credential->uuid,
                    'encryptedPublicKey' => $credential->encrypted_public_key,
                    'encryptedUserKey' => $credential->encrypted_user_key,
                    'object' => 'passkeyKeyData',
                ]);
            }
        }

        return $data;
    }

    /**
     * Vec<PasskeyUnlockData>: the entries of a rotation's `passkeyUnlockData`.
     *
     * @param  list<Fields>  $entries
     * @return list<array{id: string, encryptedUserKey: ?string, encryptedPublicKey: ?string}>
     */
    public static function unlockData(array $entries): array
    {
        return array_map(static fn (Fields $entry): array => ['id' => $entry->string('id'), 'encryptedUserKey' => $entry->optionalString('encryptedUserKey'),
            'encryptedPublicKey' => $entry->optionalString('encryptedPublicKey')], $entries);
    }

    /**
     * validate_rotation: the new user key and public key of every passkey
     * that unlocks the vault, for WebauthnCredential::rotateKeys().
     *
     * @param  iterable<WebauthnCredential>  $existing  The user's
     * @param  list<array{id: string, encryptedUserKey: ?string, encryptedPublicKey: ?string}>  $unlockData
     * @return list<array{WebauthnCredential, string, string}>
     *
     * @throws ApiError
     */
    public static function validateRotation(iterable $existing, array $unlockData): array
    {
        $rotated = [];
        foreach ($existing as $credential) {
            if ($credential->prfStatus() !== WebauthnCredential::PRF_ENABLED) {
                continue;
            }
            $data = array_find($unlockData, static fn (array $entry): bool => $entry['id'] === $credential->uuid)
                ?? throw ApiError::message('All existing webauthn prf keys must be included in the rotation.');
            $userKey = $data['encryptedUserKey'] ?? throw ApiError::message('WebAuthn prf keys must have user-key during rotation.');
            $publicKey = $data['encryptedPublicKey'] ?? throw ApiError::message('WebAuthn prf keys must have public-key during rotation.');
            self::validatePrfKey($userKey, 'EncryptedUserKey', userKey: true);
            self::validatePrfKey($publicKey, 'EncryptedPublicKey', userKey: false);
            $rotated[] = [$credential, $userKey, $publicKey];
        }

        return $rotated;
    }

    /**
     * @param  self::SCOPE_*  $scope
     * @return array<string, mixed>
     */
    private function assertionOptions(string $scope, ?string $userUuid): array
    {
        [$options, $state] = Webauthn::forPasskeyLogin($this->config)->startDiscoverableAuthentication();
        // The clients add the PRF extension themselves.
        $options['extensions'] = null;

        return Json::sorted([
            'options' => $options,
            'token' => $this->encodeState($scope, $userUuid, $state),
            'object' => 'webAuthnLoginAssertionOptions',
        ]);
    }

    /**
     * assert_credential: on success the challenge is used up and the
     * passkey's new counter stored. Every failure reads the same, so that it
     * does not tell which users and passkeys exist.
     *
     * @param  array{rawId: string, authenticatorData: string, clientDataJson: string, signature: string, userHandle: ?string, appid: ?bool}  $response
     * @return array{User, WebauthnCredential}
     *
     * @throws ApiError
     */
    private function assertCredential(int $issuedAt, CeremonyState $state, array $response, string $ip): array
    {
        $userUuid = Webauthn::identifyUser($response) ?? throw self::invalidCredential($ip);
        $user = User::findByUuid($userUuid) ?? throw self::invalidCredential($ip);
        $credential = WebauthnCredential::findByUserAndCredentialId($user->uuid, Base64UrlSafe::encode($response['rawId'])) ?? throw self::invalidCredential($ip);

        $passkey = $credential->passkey();
        try {
            $result = Webauthn::forPasskeyLogin($this->config)->finishDiscoverableAuthentication($response, $state, $passkey);
        } catch (WebauthnError) {
            throw self::invalidCredential($ip);
        }
        Webauthn::updateCredential($passkey, $result);

        if (! $credential->useChallenge($issuedAt, $passkey)) {
            throw self::invalidCredential($ip);
        }

        return [$user, $credential];
    }

    private static function invalidCredential(string $ip): ApiError
    {
        return ApiError::message('Invalid credential', logMessage: "IP: {$ip}.");
    }

    /**
     * @param  self::SCOPE_*  $scope
     * @param  ?string  $userUuid  The only user who may use the token, none for logging in
     */
    private function encodeState(string $scope, ?string $userUuid, CeremonyState $state): string
    {
        $now = Dates::now();

        // StateClaims
        return $this->jwt->encode([
            'nbf' => $now->getTimestamp(),
            'exp' => $now->getTimestamp() + self::LIFETIME[$scope] * 60,
            'iss' => $this->jwt->issuer(JwtIssuer::Webauthn),
            'scope' => $scope,
            'sub' => $userUuid,
            'issued_at' => (int) $now->format('Uv'),
            'state' => $state->toJson(),
        ]);
    }

    /**
     * The token must be for this scope and this user, or for no user.
     *
     * @param  self::SCOPE_*  $scope
     * @return array{int, CeremonyState} When the challenge was issued, and the state
     *
     * @throws ApiError
     */
    private function decodeState(string $token, string $scope, ?string $userUuid): array
    {
        try {
            $claims = $this->jwt->decode($token, JwtIssuer::Webauthn, fields: ['nbf' => 'int', 'exp' => 'int', 'iss' => 'string', 'scope' => 'string', 'sub' => '?string', 'issued_at' => 'int']);
        } catch (ApiError) {
            $claims = [];
        }
        $issuedAt = $claims['issued_at'] ?? null;
        if (! is_int($issuedAt) || ($claims['scope'] ?? null) !== $scope || ($claims['sub'] ?? null) !== $userUuid || ! array_key_exists('state', $claims)) {
            throw ApiError::message('The token associated with your request is invalid or has expired. A valid token is required to continue.');
        }
        $state = CeremonyState::fromJson($scope === self::SCOPE_REGISTRATION ? 'registration' : 'authentication', JsonValue::decode(Json::encode($claims['state']))[1]);

        return [$issuedAt, $state ?? throw ApiError::message('Serde')];
    }
}
