<?php

namespace App\Http\Controllers;

use App\Auth\Headers;
use App\Auth\PasskeyLogin;
use App\Auth\Webauthn\ClientResponses;
use App\Config\Config;
use App\Http\ApiError;
use App\Http\Data\Body;
use App\Http\Data\PasswordOrOtpData;
use App\Http\EmptyResponse;
use App\Http\HttpStatus;
use App\Http\Json;
use App\Models\WebauthnCredential;
use App\Support\Uuid;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

/**
 * The routes of src/api/core/webauthn_login.rs: the passkeys a user logs in
 * with. The login itself is the `webauthn` grant of IdentityController.
 */
final readonly class WebauthnLoginController
{
    private const int MAX_CREDENTIALS_PER_USER = 5;

    public function __construct(
        private Config $config,
        private PasskeyLogin $passkeys,
    ) {}

    /**
     * GET /api/webauthn
     */
    public function getApiWebauthn(Headers $headers): Response
    {
        $credentials = WebauthnCredential::findByUser($headers->user->uuid)->map(static fn (WebauthnCredential $credential): array => $credential->toApi())->all();

        return Json::response(Json::sorted(['object' => 'list', 'data' => array_values($credentials), 'continuationToken' => null]));
    }

    /**
     * POST /api/webauthn/attestation-options
     *
     * @throws ApiError
     */
    public function postAttestationOptions(Headers $headers, Request $request): Response
    {
        $data = PasswordOrOtpData::fromFields(Body::json($request));
        $this->checkCreationAllowed();
        $data->validate($headers->user, true, $this->config);

        return Json::response($this->passkeys->creationOptions($headers->user));
    }

    /**
     * POST /api/webauthn/assertion-options: the first step of putCredential().
     *
     * @throws ApiError
     */
    public function postAssertionOptions(Headers $headers, Request $request): Response
    {
        $data = PasswordOrOtpData::fromFields(Body::json($request));
        $this->checkSupported();
        $data->validate($headers->user, true, $this->config);

        return Json::response($this->passkeys->updateAssertionOptions($headers->user->uuid));
    }

    /**
     * POST /api/webauthn: a new passkey.
     *
     * @throws ApiError
     */
    public function postCredential(Headers $headers, Request $request): Response
    {
        $body = Body::json($request);
        $response = ClientResponses::attestation($body->object('deviceResponse'));
        $name = $body->string('name');
        $token = $body->string('token');
        $supportsPrf = $body->bool('supportsPrf');
        $userKey = $body->optionalString('encryptedUserKey');
        $publicKey = $body->optionalString('encryptedPublicKey');
        $privateKey = $body->optionalString('encryptedPrivateKey');
        $user = $headers->user;

        $this->checkCreationAllowed();
        $state = $this->passkeys->registrationState($token, $user->uuid);
        // StringLength counts UTF-16 code units.
        if (preg_match('/^\p{White_Space}*$/Du', $name) === 1 || strlen(mb_convert_encoding($name, 'UTF-16LE', 'UTF-8')) > 100) {
            throw ApiError::message('The field Name must be a string with a maximum length of 50.');
        }
        foreach ([[$userKey, 'EncryptedUserKey', true], [$publicKey, 'EncryptedPublicKey', false], [$privateKey, 'EncryptedPrivateKey', false]] as [$value, $field, $isUserKey]) {
            if ($value !== null) {
                PasskeyLogin::validatePrfKey($value, $field, $isUserKey);
            }
        }

        $failed = ApiError::message('Unable to complete WebAuthn registration.');
        $existing = WebauthnCredential::findByUser($user->uuid);
        if ($existing->count() >= self::MAX_CREDENTIALS_PER_USER) {
            throw $failed;
        }
        $passkey = $this->passkeys->finishRegistration($response, $state) ?? throw $failed;
        $credential = WebauthnCredential::new($user->uuid, $name, $passkey, $supportsPrf, $userKey, $publicKey, $privateKey);
        if (strlen($credential->credential_id) > 256 || $existing->contains(static fn (WebauthnCredential $other): bool => $other->credential_id === $credential->credential_id)) {
            throw $failed;
        }
        $credential->insert();

        return Json::response($credential->toApi());
    }

    /**
     * PUT /api/webauthn: an existing passkey that supports PRF unlocks the vault from now on.
     *
     * @throws ApiError
     */
    public function putCredential(Headers $headers, Request $request): EmptyResponse
    {
        $body = Body::json($request);
        $response = ClientResponses::assertion($body->value('deviceResponse')) ?? throw new HttpStatus(422, 'Field `deviceResponse` must be an assertion.');
        $token = $body->string('token');
        $userKey = $body->string('encryptedUserKey');
        $publicKey = $body->string('encryptedPublicKey');
        $privateKey = $body->string('encryptedPrivateKey');

        $this->checkSupported();
        PasskeyLogin::validatePrfKey($userKey, 'EncryptedUserKey', userKey: true);
        PasskeyLogin::validatePrfKey($publicKey, 'EncryptedPublicKey', userKey: false);
        PasskeyLogin::validatePrfKey($privateKey, 'EncryptedPrivateKey', userKey: false);

        [$user, $credential] = $this->passkeys->assertUpdate($token, $headers->user->uuid, $response, $headers->ip);
        // The assertion names its own user, who must be the one who asks.
        if ($user->uuid !== $headers->user->uuid || ! $credential->supports_prf) {
            throw ApiError::message('Unable to update credential.');
        }
        $credential->setPrfKeys($userKey, $publicKey, $privateKey);

        return new EmptyResponse;
    }

    /**
     * POST /api/webauthn/{id}/delete; also where passkeys are not available any more.
     *
     * @throws ApiError
     */
    public function deleteCredential(Headers $headers, Request $request, string $id): EmptyResponse
    {
        $id = Uuid::parameter($request, $id);
        PasswordOrOtpData::fromFields(Body::json($request))->validate($headers->user, true, $this->config);

        if (! WebauthnCredential::deleteByUuidAndUser($id, $headers->user->uuid)) {
            throw ApiError::message('Credential not found.', 404);
        }

        return new EmptyResponse;
    }

    /**
     * @throws ApiError
     */
    private function checkSupported(): void
    {
        if (! $this->config->isWebauthn2faSupported()) {
            throw ApiError::message('Configured `DOMAIN` is not compatible with Webauthn');
        }
    }

    /**
     * Passkeys would bypass SSO_ONLY.
     *
     * @throws ApiError
     */
    private function checkCreationAllowed(): void
    {
        $this->checkSupported();
        if (! $this->config->isPasskeyLoginAvailable()) {
            throw ApiError::message('Passkeys cannot be created for your account. SSO login is required.');
        }
    }
}
