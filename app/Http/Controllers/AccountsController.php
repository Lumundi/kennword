<?php

namespace App\Http\Controllers;

use App\Auth\AccountBackoff;
use App\Auth\AccountKeys;
use App\Auth\ClientIp;
use App\Auth\Headers;
use App\Auth\Jwt;
use App\Auth\JwtIssuer;
use App\Auth\KeyRotation;
use App\Auth\MasterPasswordPolicy;
use App\Auth\RsaKeys;
use App\Config\Config;
use App\Http\ApiError;
use App\Http\Controllers\TwoFactor\EmailController;
use App\Http\Data\AccountKeysData;
use App\Http\Data\AuthenticationData;
use App\Http\Data\Body;
use App\Http\Data\KdfData;
use App\Http\Data\KeyId;
use App\Http\Data\KeyRotationData;
use App\Http\Data\MasterPasswordUnlockData;
use App\Http\Data\ModelRules;
use App\Http\Data\NumberOrString;
use App\Http\Data\PasswordOrOtpData;
use App\Http\Data\Query;
use App\Http\Data\RegisterData;
use App\Http\Data\SetPasswordData;
use App\Http\Data\UnlockData;
use App\Http\EmptyResponse;
use App\Http\HttpStatus;
use App\Http\Json;
use App\Mail\Mail;
use App\Models\AuthRequest;
use App\Models\Device;
use App\Models\EmergencyAccess;
use App\Models\Event;
use App\Models\Invitation;
use App\Models\Membership;
use App\Models\Organization;
use App\Models\OrgPolicy;
use App\Models\SsoUser;
use App\Models\User;
use App\Notifications\Notify;
use App\Support\CheckedInt;
use App\Support\Dates;
use App\Support\EscapeDebug;
use App\Support\LogOutReason;
use App\Support\Push;
use App\Support\Random;
use App\Support\RateLimiter;
use App\Support\UpdateType;
use App\Support\Uuid;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Throwable;

/**
 * src/api/core/accounts.rs
 */
final readonly class AccountsController
{
    /**
     * sso::FAKE_SSO_IDENTIFIER and admin::FAKE_ADMIN_UUID, which name no organization.
     */
    private const string FAKE_SSO_IDENTIFIER = '00000000-01DC-01DC-01DC-000000000000';

    private const string FAKE_ADMIN_UUID = '00000000-0000-0000-0000-000000000000';

    private const int KDF_PBKDF2 = 0;

    private const int KDF_ARGON2ID = 1;

    /**
     * UnlockMethod of a key rotation.
     */
    private const int UNLOCK_TDE = 0;

    private const int UNLOCK_MASTER_PASSWORD = 1;

    private const int UNLOCK_KEY_CONNECTOR = 2;

    /**
     * Settings for unknown emails, the default twice for more weight (like upstream).
     */
    private const array UNKNOWN_EMAIL_KDF = [
        [User::CLIENT_KDF_TYPE_DEFAULT, null, null, null],
        [User::CLIENT_KDF_TYPE_DEFAULT, null, null, null],
        [self::KDF_PBKDF2, 100_000, null, null],
        [self::KDF_PBKDF2, 5_000, null, null],
        [self::KDF_ARGON2ID, 3, 64, 4],
        [self::KDF_ARGON2ID, 6, 32, 4],
    ];

    public function __construct(
        private Config $config,
        private Jwt $jwt,
        private RsaKeys $keys,
        private RateLimiter $limiter,
        private Notify $nt,
        private AccountBackoff $backoff,
    ) {}

    /**
     * accounts::prelogin: the KDF settings of an email. An unknown email gets
     * settings derived from it, the same on every request.
     */
    public function prelogin(string $email, string $ip): Response
    {
        $this->limiter->check('unauthenticated', $ip);

        $email = mb_strtolower(trim($email));
        $user = User::findByMail($email);
        [$type, $iterations, $memory, $parallelism] = $user !== null
            ? [$user->client_kdf_type, $user->client_kdf_iter, $user->client_kdf_memory, $user->client_kdf_parallelism]
            : self::UNKNOWN_EMAIL_KDF[$this->keys->preloginKdfIndex($email, count(self::UNKNOWN_EMAIL_KDF))];
        $iterations ??= $this->config->int('client_kdf_iter');

        return Json::response(Json::sorted([
            'kdf' => $type,
            'kdfIterations' => $iterations,
            'kdfMemory' => $memory,
            'kdfParallelism' => $parallelism,
            'kdfSettings' => [
                'iterations' => $iterations,
                'kdfType' => $type,
                'memory' => $memory,
                'parallelism' => $parallelism,
            ],
            'salt' => null,
        ]));
    }

    /**
     * accounts::register: create the user, or complete an invited one.
     *
     * @throws ApiError
     */
    public function register(RegisterData $data): Response
    {
        $email = mb_strtolower($data->email);
        $name = null;
        $pendingEmergencyAccess = false;

        if ($data->unprocessable()) {
            throw ApiError::message('Unexpected RegisterData format', 422);
        }

        // The verification tokens decide which kind of registration this is.
        $tokens = [
            $data->emailVerificationToken !== null,
            $data->acceptEmergencyAccessId !== null,
            $data->acceptEmergencyAccessInviteToken !== null,
            $data->organizationUserId !== null,
            $data->orgInviteToken !== null,
        ];
        if ($tokens === [true, false, false, false, false]) {
            // Normal registration
            $claims = $this->jwt->decode((string) $data->emailVerificationToken, JwtIssuer::RegisterVerify);
            if (($claims['sub'] ?? null) !== $data->email) {
                throw ApiError::message('Email verification token does not match email');
            }
            $name = is_string($claims['name'] ?? null) ? $claims['name'] : null;
            $emailVerified = ($claims['verified'] ?? false) === true;
        } elseif ($tokens === [false, true, true, false, false]) {
            // Emergency access registration
            if (! $this->config->bool('emergency_access_allowed')) {
                throw ApiError::message('Emergency access is not enabled.');
            }
            $claims = $this->jwt->decode((string) $data->acceptEmergencyAccessInviteToken, JwtIssuer::EmergencyAccessInvite, fields: Jwt::EMERGENCY_ACCESS_INVITE_CLAIMS);
            if (($claims['email'] ?? null) !== $data->email) {
                throw ApiError::message('Claim email does not match email');
            }
            if (($claims['emer_id'] ?? null) !== $data->acceptEmergencyAccessId) {
                throw ApiError::message('Claim emer_id does not match accept_emergency_access_id');
            }
            $pendingEmergencyAccess = true;
            $emailVerified = true;
        } elseif ($tokens === [false, false, false, true, true]) {
            // Organization invitation
            $claims = $this->jwt->decode((string) $data->orgInviteToken, JwtIssuer::Invite, fields: Jwt::INVITE_CLAIMS);
            if (($claims['email'] ?? null) !== $data->email) {
                throw ApiError::message('Claim email does not match email');
            }
            if (($claims['member_id'] ?? null) !== $data->organizationUserId) {
                throw ApiError::message('Claim org_user_id does not match organization_user_id');
            }
            $emailVerified = true;
        } else {
            throw ApiError::message('Registration is missing required parameters');
        }

        // Like upstream Bitwarden; long names also make the tokens too large.
        if ($name !== null && strlen($name) > 50) {
            throw ApiError::message('The field Name must be a string with a maximum length of 50.');
        }

        // Checked before the invitation is used, so that a failure can be retried.
        $passwordHint = self::cleanPasswordHint($data->masterPasswordHint);
        $this->enforcePasswordHintSetting($passwordHint);
        $accountKeys = AccountKeys::forRegistration($data->accountKeys, $data->keys);

        [$user, $ssoUser] = SsoUser::findByMail($email) ?? [null, null];
        $isNewUser = $user === null;
        if ($user !== null) {
            // An account that an identity provider is linked to gets its master password after logging in with SSO.
            if ($user->password_hash !== '' || $ssoUser !== null) {
                throw ApiError::message('Registration not allowed or user already exists');
            }

            if ($data->orgInviteToken !== null) {
                $claims = $this->jwt->decode($data->orgInviteToken, JwtIssuer::Invite, fields: Jwt::INVITE_CLAIMS);
                if (($claims['email'] ?? null) !== $email) {
                    throw ApiError::message('Registration email does not match invite email');
                }
                // A valid invitation verifies the email.
                $emailVerified = true;
            } elseif (Invitation::take($email)) {
                Membership::acceptUserInvitations($user->uuid);
            } elseif (! $this->config->isSignupAllowed($email)
                && ! ($this->config->bool('emergency_access_allowed') && EmergencyAccess::findInvitedByGranteeEmail($email) !== null)) {
                throw ApiError::message('Registration not allowed or user already exists');
            }
        } elseif (Invitation::take($email) || $this->config->isSignupAllowed($email) || $pendingEmergencyAccess) {
            // The invitation comes first: the admin can invite anyone, whatever the signup rules.
            $user = User::new($email);
        } else {
            throw ApiError::message('Registration not allowed or user already exists');
        }

        // No invitation may linger.
        Invitation::take($email);

        $this->setKdfData($user, $data->password->kdf);
        $user->setPassword($data->password->hash, $data->password->key, resetSecurityStamp: true, allowNextRoute: null);
        $user->password_hint = $passwordHint;

        if ($name !== null) {
            $user->name = $name;
        }
        $accountKeys->apply($user);
        // A V1 account reports its key id through POST .../user-key-id.
        if ($accountKeys->isV2()) {
            $user->key_id = $data->password->keyId;
        }
        if ($emailVerified) {
            $user->verified_at = Dates::now();
        }

        if ($this->config->mailEnabled()) {
            try {
                if ($this->config->bool('signups_verify') && ! $emailVerified) {
                    $user->last_verifying_at = $user->created_at;
                    Mail::sendWelcomeMustVerify($user->email, $user->uuid);
                } else {
                    Mail::sendWelcome($user->email);
                }
            } catch (Throwable $error) {
                logger()->error("Error sending welcome email: {$error->getMessage()}");
            }

            // Before the user is saved: a new user's row does not exist yet, and the error is ignored.
            if ($emailVerified && $this->isEmail2faRequired($data->organizationUserId)) {
                try {
                    EmailController::activateEmail2fa($user);
                } catch (ApiError) {
                    // Ignored like upstream.
                }
            }
        }

        // The signature key pair first, as in a rotation, but its foreign key needs the user: a new one is saved
        // like an invited user before, so that a failure in between leaves a registration that can be retried.
        if ($isNewUser && $accountKeys->isV2()) {
            $unregistered = User::new($user->email);
            $unregistered->uuid = $user->uuid;
            $unregistered->save();
        }
        $accountKeys->saveSignatureKeyPair($user->uuid);
        $user->save();

        // Open emergency access invitations are accepted right away.
        if (! $this->config->mailEnabled() && $this->config->bool('emergency_access_allowed')) {
            foreach (EmergencyAccess::findAllInvitedByGranteeEmail($user->email) as $invite) {
                try {
                    $invite->acceptInvite($user->uuid, $user->email);
                } catch (ApiError) {
                    // Like `.ok()`: ignored.
                }
            }
        }

        return Json::response(['object' => 'registerFinish']);
    }

    /**
     * GET /api/accounts/profile
     */
    public function profile(Headers $headers): Response
    {
        return Json::response($headers->user->toApi());
    }

    /**
     * PUT /api/accounts/profile
     */
    public function putProfile(Headers $headers, Request $request): Response
    {
        return $this->postProfile($headers, $request);
    }

    /**
     * POST /api/accounts/profile: only the name can change; the culture is always en-US.
     */
    public function postProfile(Headers $headers, Request $request): Response
    {
        $name = Body::json($request)->string('name');

        // Like upstream Bitwarden; long names also make the tokens too large.
        if (strlen($name) > 50) {
            throw ApiError::message('The field Name must be a string with a maximum length of 50.');
        }

        $user = $headers->user;
        $user->name = $name;
        $user->save();

        return Json::response($user->toApi());
    }

    /**
     * PUT /api/accounts/avatar: a color like #a1b2c3, or none.
     */
    public function putAvatar(Headers $headers, Request $request): Response
    {
        $color = Body::json($request)->optionalString('avatarColor');
        if ($color !== null && strlen($color) !== 7) {
            throw ApiError::message('The field AvatarColor must be a HTML/Hex color code with a length of 7 characters');
        }

        $user = $headers->user;
        $user->avatar_color = $color;
        $user->save();

        return Json::response($user->toApi());
    }

    /**
     * GET /api/users/{user_id}/public-key
     */
    public function getPublicKeys(Headers $headers, Request $request, string $userId): Response
    {
        $user = User::findByUuid(Uuid::parameter($request, $userId));
        if ($user === null) {
            throw ApiError::message("User doesn't exist", 404);
        }
        if ($user->public_key === null) {
            throw ApiError::message('User has no public_key', 404);
        }

        return Json::response(Json::sorted([
            'userId' => $user->uuid,
            'publicKey' => $user->public_key,
            'object' => 'userKey',
        ]));
    }

    /**
     * GET /api/users/{user_id}/keys: the public keys, with V2 encryption also
     * the signed one and the verifying key.
     */
    public function getAccountPublicKeys(Headers $headers, Request $request, string $userId): Response
    {
        $user = User::findByUuid(Uuid::parameter($request, $userId)) ?? throw ApiError::message("User doesn't exist", 404);
        if ($user->public_key === null) {
            throw ApiError::message('User has no public_key', 404);
        }

        return Json::response($user->publicKeysJson());
    }

    /**
     * GET /api/accounts/keys: the SDK reads a 404 as "no key pair yet".
     */
    public function getKeys(Headers $headers): Response
    {
        $user = $headers->user;
        if ($user->private_key === null || $user->public_key === null) {
            throw ApiError::message('User has no key pair', 404);
        }

        return Json::response(Json::sorted([
            'key' => $user->akey === '' ? null : $user->akey,
            'publicKey' => $user->public_key,
            'privateKey' => $user->private_key,
            'accountKeys' => $user->accountKeysJson(),
            'object' => 'keys',
        ]));
    }

    /**
     * POST /api/accounts/keys: the key pair can only be set once; replacing it
     * is what a key rotation does.
     */
    public function postKeys(Headers $headers, Request $request): Response
    {
        $body = Body::json($request);
        $publicKey = $body->optionalString('publicKey', 'PublicKey');
        $encryptedPrivateKey = $body->optionalString('encryptedPrivateKey', 'EncryptedPrivateKey');
        $accountKeysFields = $body->optionalObject('accountKeys');
        $accountKeysData = $accountKeysFields === null ? null : AccountKeysData::fromFields($accountKeysFields);
        $userKeyId = KeyId::optional($body, 'userKeyId');

        $user = $headers->user;
        if ($user->private_key !== null || $user->public_key !== null) {
            throw ApiError::message('User has existing keypair');
        }

        // Required like upstream, even next to `accountKeys`, which supersede them.
        $publicKey = ModelRules::required($publicKey, 'PublicKey');
        $encryptedPrivateKey = ModelRules::required($encryptedPrivateKey, 'EncryptedPrivateKey');
        if ($accountKeysData !== null) {
            $accountKeys = AccountKeys::requireV2($accountKeysData);
            // A client that predates key ids reports it later through POST .../user-key-id.
            $user->key_id = $userKeyId ?? $user->key_id;
        } else {
            $accountKeys = new AccountKeys($encryptedPrivateKey, $publicKey);
        }

        $accountKeys->apply($user);
        // The signature key pair first: if saving the user then fails, the account stays without keys.
        $accountKeys->saveSignatureKeyPair($user->uuid);
        $user->save();

        return Json::response(Json::sorted([
            'key' => $user->akey === '' ? null : $user->akey,
            'privateKey' => $user->private_key,
            'publicKey' => $user->public_key,
            'accountKeys' => $user->accountKeysJson(),
            'object' => 'keys',
        ]));
    }

    /**
     * GET /api/accounts/revision-date: milliseconds since the epoch.
     */
    public function revisionDate(Headers $headers): Response
    {
        return Json::response((int) $headers->user->updated_at->format('Uv'));
    }

    /**
     * Validate and apply the client's KDF settings.
     *
     * @throws ApiError
     */
    private function setKdfData(User $user, KdfData $data): void
    {
        $minimum = $this->config->int('client_kdf_iter');
        if ($data->kdf === self::KDF_PBKDF2 && $data->kdfIterations < $minimum) {
            throw ApiError::message("PBKDF2 KDF iterations must be at least {$minimum}.");
        }

        if ($data->kdf === self::KDF_ARGON2ID) {
            if ($data->kdfIterations < 1) {
                throw ApiError::message('Argon2 KDF iterations must be at least 1.');
            }
            if ($data->kdfMemory === null) {
                throw ApiError::message('Argon2 memory parameter is required.');
            }
            if ($data->kdfMemory < 15 || $data->kdfMemory > 1024) {
                throw ApiError::message('Argon2 memory must be between 15 MB and 1024 MB.');
            }
            $user->client_kdf_memory = $data->kdfMemory;
            if ($data->kdfParallelism === null) {
                throw ApiError::message('Argon2 parallelism parameter is required.');
            }
            if ($data->kdfParallelism < 1 || $data->kdfParallelism > 16) {
                throw ApiError::message('Argon2 parallelism must be between 1 and 16.');
            }
            $user->client_kdf_parallelism = $data->kdfParallelism;
        } else {
            $user->client_kdf_memory = null;
            $user->client_kdf_parallelism = null;
        }

        $user->client_kdf_iter = $data->kdfIterations;
        $user->client_kdf_type = $data->kdf;
    }

    /**
     * Blank hints count as none.
     */
    public static function cleanPasswordHint(?string $hint): ?string
    {
        $hint = $hint === null ? null : trim($hint);

        return $hint === '' ? null : $hint;
    }

    /**
     * @throws ApiError
     */
    public function enforcePasswordHintSetting(?string $hint): void
    {
        if ($hint !== null && ! $this->config->bool('password_hints_allowed')) {
            throw ApiError::message('Password hints have been disabled by the administrator. Remove the hint and try again.');
        }
    }

    /**
     * is_email_2fa_required: for everyone, or for the members of an
     * organization with the 2FA policy.
     */
    private function isEmail2faRequired(?string $memberId): bool
    {
        if (! $this->config->bool('_enable_email_2fa')) {
            return false;
        }
        if ($this->config->bool('email_2fa_enforce_on_verified_invite')) {
            return true;
        }
        $member = $memberId === null ? null : Membership::findByUuid($memberId);

        return $member !== null && (OrgPolicy::findByOrgAndType($member->org_uuid, OrgPolicy::TYPE_TWO_FACTOR_AUTHENTICATION)->enabled ?? false);
    }

    /**
     * POST /api/accounts/set-password: the first password of an account made
     * by an invitation or SSO, which may accept the organization's invitation.
     */
    public function postSetPassword(Headers $headers, Request $request): Response
    {
        $this->setInitialPassword($headers, SetPasswordData::fromFields(Body::json($request)));

        return Json::response(['object' => 'set-password']);
    }

    /**
     * POST /api/sso-jit-provision-finish/password: the same for an account
     * that the first SSO login made, in the current format only.
     */
    public function postSsoJitProvisionFinishPassword(Headers $headers, Request $request): EmptyResponse
    {
        $this->setInitialPassword($headers, SetPasswordData::fromSsoJitFields(Body::json($request)));

        return new EmptyResponse;
    }

    /**
     * accounts::set_initial_password
     *
     * @throws ApiError
     */
    private function setInitialPassword(Headers $headers, SetPasswordData $data): void
    {
        ModelRules::maxLength((string) $data->masterPasswordHint, 50, 'MasterPasswordHint');
        $user = $headers->user;
        if ($user->private_key !== null || $user->password_hash !== '') {
            throw ApiError::message('Account already initialized, cannot set password');
        }
        if ($data->password->unprocessable($user->email)) {
            throw ApiError::message('Unexpected SetPasswordData format', 422);
        }

        // Checked first, so that a failure can be retried without losing the invitation.
        $hint = self::cleanPasswordHint($data->masterPasswordHint);
        $this->enforcePasswordHintSetting($hint);
        $accountKeys = AccountKeys::forSetPassword($data->password, $data->accountKeys, $data->keys);
        $this->setKdfData($user, $data->password->kdf);
        // The revision date may still be asked with the old stamp.
        $user->setPassword($data->password->hash, $data->password->key, false, ['revision_date']);
        $user->password_hint = $hint;
        $accountKeys?->apply($user);
        // As in register(), only for a V2 account.
        if ($accountKeys?->isV2() === true) {
            $user->key_id = $data->password->keyId;
        }

        // Without the invitation token, so only the ids that the invitation links carry with SSO_ONLY.
        $orgId = $data->orgIdentifier;
        if ($data->acceptInvitation && $orgId !== null && $this->config->bool('sso_enabled') && $this->config->bool('sso_only')
            && $orgId !== self::FAKE_SSO_IDENTIFIER && $orgId !== self::FAKE_ADMIN_UUID) {
            $org = Organization::findByUuid($orgId) ?? throw ApiError::message('Failed to retrieve the associated organization');
            $membership = Membership::findByUserAndOrg($user->uuid, $org->uuid) ?? throw ApiError::message('Failed to retrieve the invitation');
            OrganizationsController::acceptOrgInvite($user, $membership, null);
        }

        if ($this->config->mailEnabled()) {
            Mail::sendWelcome(strtolower($user->email));
        } elseif ($data->acceptInvitation) {
            Membership::acceptUserInvitations($user->uuid);
        }
        Event::logUser(Event::USER_CHANGED_PASSWORD, $user->uuid, $headers->device->atype, $headers->ip);

        // The signature key pair first: if saving the user then fails, the password is not set either.
        $accountKeys?->saveSignatureKeyPair($user->uuid);
        $user->save();
    }

    /**
     * POST /api/accounts/password: a new master password, as authentication
     * and unlock data or in the older flat form. Other sessions end.
     */
    public function postPassword(Headers $headers, Request $request): EmptyResponse
    {
        $body = Body::json($request);
        $passwordHash = $body->string('masterPasswordHash');
        $hint = $body->optionalString('masterPasswordHint');
        $authenticationFields = $body->optionalObject('authenticationData');
        $authentication = $authenticationFields === null ? null : AuthenticationData::fromFields($authenticationFields);
        $unlockFields = $body->optionalObject('unlockData');
        $unlock = $unlockFields === null ? null : UnlockData::fromFields($unlockFields);
        $newHash = $body->optionalString('newMasterPasswordHash');
        $key = $body->optionalString('key');
        $user = $headers->user;

        if (! $this->backoff->checkPassword($user, $passwordHash)) {
            throw ApiError::message('Invalid password');
        }
        Event::logUser(Event::USER_CHANGED_PASSWORD, $user->uuid, $headers->device->atype, $headers->ip);

        if ($unlock !== null && $authentication !== null) {
            if (! $authentication->kdf->equals($unlock->kdf)) {
                throw ApiError::message('KDF settings must be equal for authentication and unlock');
            }
            $salt = $user->masterPasswordSalt();
            if ($salt !== $authentication->salt || $salt !== $unlock->salt) {
                throw ApiError::message('Invalid master password salt');
            }
            $unlock->checkKeyIdUnchanged($user);
            [$newHash, $key] = [$authentication->masterPasswordAuthenticationHash, $unlock->masterKeyWrappedUserKey];
        } elseif ($newHash === null || $key === null) {
            throw ApiError::message('Invalid request!');
        }

        $user->password_hint = self::cleanPasswordHint($hint);
        $this->enforcePasswordHintSetting($user->password_hint);
        // The client that asked may finish what it does with the old stamp.
        $user->setPassword($newHash, $key, true, ['post_rotatekey', 'get_contacts', 'get_public_keys', 'get_api_webauthn']);
        try {
            $user->save();
        } finally {
            // Prevent logging out the client where the user requested this endpoint from.
            $this->nt->sendLogout($user, $headers->device);
        }

        return new EmptyResponse;
    }

    /**
     * POST /api/accounts/kdf: new KDF settings, and the password hash and key
     * made with them. The sessions stay; they get the new settings by a sync.
     */
    public function postKdf(Headers $headers, Request $request): EmptyResponse
    {
        $body = Body::json($request);
        $authentication = AuthenticationData::fromFields($body->object('authenticationData'));
        $unlock = UnlockData::fromFields($body->object('unlockData'));
        $passwordHash = $body->string('masterPasswordHash');
        $user = $headers->user;

        if (! $this->backoff->checkPassword($user, $passwordHash)) {
            throw ApiError::message('Invalid password');
        }
        $authentication->check($user, $unlock);
        $unlock->checkKeyIdUnchanged($user);
        $this->setKdfData($user, $unlock->kdf);
        $user->setPassword($authentication->masterPasswordAuthenticationHash, $unlock->masterKeyWrappedUserKey, false, null);
        $user->save();

        $this->nt->sendLogout($user, null, LogOutReason::KdfChange);
        $this->nt->sendUserUpdate(UpdateType::SyncSettings, $user, null);

        return new EmptyResponse;
    }

    /**
     * GET /api/accounts/key-management/key-rotation-data
     */
    public function getKeyRotationData(Headers $headers): Response
    {
        return Json::response(KeyRotation::rotationData($headers->user->uuid));
    }

    /**
     * POST /api/accounts/key-management/rotate-user-account-keys: everything
     * encrypted with the user key, encrypted with a new one, along with a new
     * master password, which ends every session.
     */
    public function postRotatekey(Headers $headers, Request $request, KeyRotation $rotation, CiphersController $ciphers): EmptyResponse
    {
        $body = Body::json($request);
        $unlockFields = $body->object('accountUnlockData');
        $unlock = MasterPasswordUnlockData::fromFields($unlockFields->object('masterPasswordUnlockData'));
        $data = KeyRotationData::fromFields($body, $unlockFields);
        $accountKeys = AccountKeysData::fromFields($body->object('accountKeys'));
        $oldHash = $body->string('oldMasterKeyAuthenticationHash');
        $user = $headers->user;

        ModelRules::maxLength($oldHash, 300, 'OldMasterKeyAuthenticationHash');
        $unlock->validate();
        $data->validate($ciphers->validateCipherData(...));

        if (! $this->backoff->checkPassword($user, $oldHash)) {
            throw ApiError::message('Invalid password');
        }
        if (! $unlock->kdf->matchesUser($user) || ($unlock->masterPasswordSalt ?? $unlock->email) !== $user->masterPasswordSalt()) {
            throw ApiError::message('The provided master password unlock data is not valid for this user.');
        }
        $data->checkContainedKeyId($unlock->containedKeyId);
        $hint = self::cleanPasswordHint($unlock->masterPasswordHint);
        $this->enforcePasswordHintSetting($hint);

        // The sessions end, so an upgrade token is of no use.
        $rotation->rotate($headers, $accountKeys->validate(), $data->withoutUpgradeToken(), $unlock->masterKeyEncryptedUserKey,
            ['hash' => $unlock->masterKeyAuthenticationHash, 'hint' => $hint]);

        return new EmptyResponse;
    }

    /**
     * POST /api/accounts/key-management/rotate-user-keys: a rotation that
     * leaves the master password alone, for V2 encryption only. Like
     * upstream, the session is the only proof.
     */
    public function postRotateUserKeys(Headers $headers, Request $request, KeyRotation $rotation, CiphersController $ciphers): EmptyResponse
    {
        $body = Body::json($request);
        $accountKeys = AccountKeysData::fromCryptographicState($body->object('wrappedAccountCryptographicState'));
        $data = KeyRotationData::fromFields($body, $body->object('unlockData'));
        $method = $body->object('unlockMethodData');
        $unlockMethod = $method->int('unlockMethod');
        $unlockFields = $method->optionalObject('masterPasswordUnlockData');
        $unlock = $unlockFields === null ? null : UnlockData::fromFields($unlockFields);
        $keyConnectorKey = $method->optionalString('keyConnectorKeyWrappedUserKey');
        $user = $headers->user;

        $data->validate($ciphers->validateCipherData(...));
        if ($unlockMethod !== self::UNLOCK_MASTER_PASSWORD) {
            throw ApiError::message(match ($unlockMethod) {
                self::UNLOCK_TDE => 'Trusted device encryption is not supported',
                self::UNLOCK_KEY_CONNECTOR => 'Key connector is not supported',
                default => 'Unrecognized unlock method',
            });
        }
        if ($unlock === null || $keyConnectorKey !== null) {
            throw ApiError::message('Invalid MasterPassword unlock method request, MasterPasswordUnlockData must be provided and KeyConnectorKeyWrappedUserKey must be null');
        }
        ModelRules::required($unlock->masterKeyWrappedUserKey, 'MasterKeyWrappedUserKey');
        ModelRules::required($unlock->salt, 'Salt');
        ModelRules::maxLength($unlock->salt, 256, 'Salt');

        if ($user->password_hash === '' || $user->akey === '') {
            throw ApiError::message('User is in an invalid state for master password key rotation.');
        }
        if ($unlock->salt !== $user->masterPasswordSalt()) {
            throw ApiError::message('Invalid master password salt.');
        }
        if (! $unlock->kdf->matchesUser($user)) {
            throw ApiError::message('Invalid KDF settings.');
        }
        $data->checkContainedKeyId($unlock->containedKeyId);

        $rotation->rotate($headers, $accountKeys->validate(), $data, $unlock->masterKeyWrappedUserKey, null);

        return new EmptyResponse;
    }

    /**
     * POST /api/accounts/key-management/user-key-id: for accounts that have
     * none; afterwards it changes with the key, in a rotation.
     */
    public function postUserKey(Headers $headers, Request $request): EmptyResponse
    {
        $keyId = KeyId::required(Body::json($request), 'userKeyId');
        $user = $headers->user;
        if ($user->key_id !== null) {
            throw ApiError::message('User key id is already set.');
        }
        $user->key_id = $keyId;
        $user->save();

        return new EmptyResponse;
    }

    /**
     * POST /api/accounts/security-stamp: every session and device is signed out.
     */
    public function postSstamp(Headers $headers, Request $request): EmptyResponse
    {
        $data = PasswordOrOtpData::fromFields(Body::json($request));
        $user = $headers->user;
        $data->validate($user, $this->config);

        $user->resetSecurityStamp();
        try {
            $user->save();
        } finally {
            $this->nt->sendLogout($user, null);
            Device::deleteAllByUser($user->uuid);
        }

        return new EmptyResponse;
    }

    /**
     * POST /api/accounts/email-token: a code to the new address, which must be free.
     */
    public function postEmailToken(Headers $headers, Request $request): EmptyResponse
    {
        if (! $this->config->bool('email_change_allowed')) {
            throw ApiError::message('Email change is not allowed.');
        }
        $body = Body::json($request);
        $passwordHash = $body->string('masterPasswordHash');
        $newEmail = $body->string('newEmail');
        $user = $headers->user;

        if (! $this->backoff->checkPassword($user, $passwordHash)) {
            throw ApiError::message('Invalid password');
        }

        $existing = User::findByMail($newEmail);
        if ($existing !== null) {
            if ($this->config->mailEnabled()) {
                // An invited user may want to delete the temporary account; a registered one hears of the attempt.
                $kind = $existing->password_hash === '' ? 'invited' : 'existing';
                try {
                    $kind === 'invited' ? Mail::sendChangeEmailInvited($newEmail, $user->email) : Mail::sendChangeEmailExisting($newEmail, $user->email);
                } catch (ApiError $error) {
                    logger()->error("Error sending change-email-{$kind} email: {$error->debugText()}");
                }
            }
            throw ApiError::message('Email already in use');
        }
        if (! $this->config->isEmailDomainAllowed($newEmail)) {
            throw ApiError::message('Email domain not allowed');
        }

        $token = Random::numeric(6);
        if ($this->config->mailEnabled()) {
            try {
                Mail::sendChangeEmail($newEmail, $token);
            } catch (ApiError $error) {
                logger()->error("Error sending change-email email: {$error->debugText()}");
            }
        }

        $user->email_new = $newEmail;
        $user->email_new_token = $token;
        $user->save();

        return new EmptyResponse;
    }

    /**
     * POST /api/accounts/email: the pending address, with the mailed code;
     * the password hash and key are made for the new address.
     */
    public function postEmail(Headers $headers, Request $request): EmptyResponse
    {
        if (! $this->config->bool('email_change_allowed')) {
            throw ApiError::message('Email change is not allowed.');
        }
        $body = Body::json($request);
        $passwordHash = $body->string('masterPasswordHash');
        $newEmail = $body->string('newEmail');
        $key = $body->string('key');
        $newHash = $body->string('newMasterPasswordHash');
        $token = NumberOrString::optional($body, 'token') ?? throw new HttpStatus(422, 'Missing field `token`.');
        $user = $headers->user;

        if (! $this->backoff->checkPassword($user, $passwordHash)) {
            throw ApiError::message('Invalid password');
        }
        if (User::findByMail($newEmail) !== null) {
            throw ApiError::message('Email already in use');
        }
        if ($user->email_new === null) {
            throw ApiError::message('No email change pending');
        }
        if ($user->email_new !== $newEmail) {
            throw ApiError::message('Email change mismatch');
        }

        // The code is only checked when it was mailed.
        if ($this->config->mailEnabled()) {
            if ($user->email_new_token === null) {
                throw ApiError::message('No email change pending');
            }
            if ($user->email_new_token !== (string) $token) {
                throw ApiError::message('Token mismatch');
            }
            $user->verified_at = Dates::now();
        } else {
            $user->verified_at = null;
        }

        $user->email = $newEmail;
        $user->email_new = null;
        $user->email_new_token = null;
        $user->setPassword($newHash, $key, true, null);
        try {
            $user->save();
        } finally {
            $this->nt->sendLogout($user, null);
        }

        return new EmptyResponse;
    }

    /**
     * POST /api/accounts/verify-email: a new verification link.
     */
    public function postVerifyEmail(Headers $headers): EmptyResponse
    {
        if (! $this->config->mailEnabled()) {
            throw ApiError::message('Cannot verify email address');
        }
        try {
            Mail::sendVerifyEmail($headers->user->email, $headers->user->uuid);
        } catch (ApiError $error) {
            logger()->error("Error sending verify_email email: {$error->debugText()}");
        }

        return new EmptyResponse;
    }

    /**
     * POST /api/accounts/verify-email-token: the link of the verification mail.
     */
    public function postVerifyEmailToken(Request $request): EmptyResponse
    {
        $body = Body::json($request);
        $userId = $body->string('userId');
        $token = $body->string('token');

        $user = User::findByUuid($userId) ?? throw ApiError::message("User doesn't exist");
        if (! $this->claimsSubject($token, JwtIssuer::VerifyEmail, $user->uuid)) {
            throw ApiError::message('Invalid claim');
        }
        $user->verified_at = Dates::now();
        $user->last_verifying_at = null;
        $user->login_verify_count = 0;
        try {
            $user->save();
        } catch (ApiError $error) {
            logger()->error("Error saving email verification: {$error->debugText()}");
        }

        return new EmptyResponse;
    }

    /**
     * POST /api/accounts/delete-recover: a link to delete an account whose
     * password is lost. Without mail only the administrator can.
     */
    public function postDeleteRecover(Request $request): EmptyResponse
    {
        $this->limiter->check('unauthenticated', ClientIp::resolve($request, $this->config));
        $email = Body::json($request)->string('email');

        if (! $this->config->mailEnabled()) {
            throw ApiError::message('Please contact the administrator to delete your account');
        }
        $user = User::findByMail($email);
        if ($user !== null) {
            try {
                Mail::sendDeleteAccount($user->email, $user->uuid);
            } catch (ApiError $error) {
                logger()->error("Error sending delete account email: {$error->debugText()}");
            }
        }

        return new EmptyResponse;
    }

    /**
     * POST /api/accounts/delete-recover-token: the link of that mail.
     */
    public function postDeleteRecoverToken(Request $request): EmptyResponse
    {
        $body = Body::json($request);
        $userId = $body->string('userId');
        $token = $body->string('token');

        try {
            $claims = $this->jwt->decode($token, JwtIssuer::Delete);
        } catch (ApiError) {
            throw ApiError::message('Invalid claim');
        }
        $user = User::findByUuid($userId) ?? throw ApiError::message("User doesn't exist");
        if (($claims['sub'] ?? null) !== $user->uuid) {
            throw ApiError::message('Invalid claim');
        }
        $this->deleteAndLogOut($user);

        return new EmptyResponse;
    }

    /**
     * POST /api/accounts/delete and DELETE /api/accounts
     */
    public function deleteAccount(Headers $headers, Request $request): EmptyResponse
    {
        $data = PasswordOrOtpData::fromFields(Body::json($request));
        $data->validate($headers->user, $this->config);
        $this->deleteAndLogOut($headers->user);

        return new EmptyResponse;
    }

    /**
     * The devices are deleted together with the user, so the push devices are
     * looked for beforehand.
     *
     * @throws ApiError
     */
    private function deleteAndLogOut(User $user): void
    {
        $hasPushDevice = $this->config->bool('push_enabled') && Device::checkUserHasPushDevice($user->uuid);
        $user->deleteUser();

        $this->nt->sendLogout($user, null);
        if ($hasPushDevice) {
            Push::logoutToRelay($user, null);
        }
    }

    /**
     * POST /api/accounts/password-hint: by mail to the account's address, or
     * shown when mail is off and SHOW_PASSWORD_HINT allows it. Unknown
     * addresses look the same.
     */
    public function passwordHint(Request $request): EmptyResponse
    {
        $noHint = 'Sorry, you have no password hint...';
        $this->limiter->check('unauthenticated', ClientIp::resolve($request, $this->config));

        if (! $this->config->bool('password_hints_allowed') || (! $this->config->mailEnabled() && ! $this->config->bool('show_password_hint'))) {
            throw ApiError::message('This server is not configured to provide password hints.');
        }
        $email = Body::json($request)->string('email');

        $user = User::findByMail($email);
        if ($user === null) {
            if (! $this->config->mailEnabled()) {
                throw ApiError::message($noHint);
            }
            // Sending a mail takes time; so does pretending to.
            usleep(random_int(900, 1100) * 1000);

            return new EmptyResponse;
        }
        if ($this->config->mailEnabled()) {
            // To the account's address: the database may take a different one for it (MySQL's collations ignore accents).
            Mail::sendPasswordHint($user->email, $user->password_hint);

            return new EmptyResponse;
        }

        // The hint is shown, but kept out of the log.
        throw $user->password_hint === null ? ApiError::message($noHint) : ApiError::silent("Your password hint is: {$user->password_hint}");
    }

    /**
     * POST /api/accounts/verify-password: the master password policy, after the password.
     */
    public function verifyPassword(Headers $headers, Request $request): Response
    {
        $passwordHash = Body::json($request)->string('masterPasswordHash');
        $user = $headers->user;
        if (! $this->backoff->checkPassword($user, $passwordHash)) {
            throw ApiError::message('Invalid password');
        }
        $user->checkPersistKdfUpgrade($passwordHash);

        return Json::response(MasterPasswordPolicy::forUser($user, $this->config));
    }

    /**
     * POST /api/accounts/api-key
     */
    public function postApiKey(Headers $headers, Request $request): Response
    {
        return $this->updateApiKey($headers, $request, false);
    }

    /**
     * POST /api/accounts/rotate-api-key
     */
    public function rotateApiKey(Headers $headers, Request $request): Response
    {
        return $this->updateApiKey($headers, $request, true);
    }

    /**
     * GET /api/devices/knowndevice: whether the device logged in to the
     * account before. The address comes base64url-encoded in X-Request-Email.
     */
    public function getKnownDevice(Request $request): Response
    {
        $encoded = $request->headers->get('X-Request-Email') ?? throw new HttpStatus(400, 'X-Request-Email value is required');
        // Newer clients pad the value.
        $encoded = rtrim($encoded, '=');
        $email = base64_decode(strtr($encoded, '-_', '+/'), true);
        if ($email === false || preg_match('/^[A-Za-z0-9_-]*$/D', $encoded) !== 1 || rtrim(strtr(base64_encode($email), '+/', '-_'), '=') !== $encoded) {
            throw new HttpStatus(400, 'X-Request-Email value failed to decode as base64url');
        }
        if (! mb_check_encoding($email, 'UTF-8')) {
            throw new HttpStatus(400, 'X-Request-Email value failed to decode as UTF-8');
        }
        $deviceId = $request->headers->get('X-Device-Identifier') ?? throw new HttpStatus(400, 'X-Device-Identifier value is required');

        $user = User::findByMail($email);

        return Json::response($user !== null && Device::findByUuidAndUser($deviceId, $user->uuid) !== null);
    }

    /**
     * GET /api/devices: with the login request waiting on each.
     */
    public function getAllDevices(Headers $headers): Response
    {
        $devices = [];
        foreach (Device::findByUser($headers->user->uuid) as $device) {
            $pending = AuthRequest::findByUserAndRequestedDevice($headers->user->uuid, $device->uuid);
            $devices[] = $device->toApiWithAuthRequest($pending);
        }

        return Json::response(Json::sorted(['data' => $devices, 'continuationToken' => null, 'object' => 'list']));
    }

    /**
     * GET /api/devices/identifier/{device_id}
     */
    public function getDevice(Headers $headers, string $deviceId): Response
    {
        $device = Device::findByUuidAndUser($deviceId, $headers->user->uuid) ?? throw ApiError::message('No device found');

        return Json::response($device->toApi());
    }

    /**
     * POST and PUT /api/devices/identifier/{device_id}/token: the push token
     * of the device that asks, whatever the path names.
     */
    public function putDeviceToken(Headers $headers, Request $request, string $deviceId): EmptyResponse
    {
        $token = Body::json($request)->string('pushToken');
        $device = Device::findByUuidAndUser($headers->device->uuid, $headers->user->uuid)
            ?? throw ApiError::message("Error: device {$deviceId} should be present before a token can be assigned");

        if ($device->push_token === $token) {
            return new EmptyResponse;
        }
        $device->push_token = $token;
        try {
            $device->save();
        } catch (ApiError $error) {
            throw ApiError::message("An error occurred while trying to save the device push token: {$error->displayText()}");
        }
        Push::registerDevice($device);

        return new EmptyResponse;
    }

    /**
     * PUT and POST /api/devices/identifier/{device_id}/clear-token: only with
     * push notifications on; clears the token of every device with the id.
     */
    public function putClearDeviceToken(Request $request, string $deviceId): EmptyResponse
    {
        $this->limiter->check('unauthenticated', ClientIp::resolve($request, $this->config));
        if (! $this->config->bool('push_enabled')) {
            return new EmptyResponse;
        }
        $device = Device::findByUuid($deviceId);
        if ($device !== null) {
            Device::clearPushTokenByUuid($deviceId);
            Push::unregisterDevice($device->push_uuid);
        }

        return new EmptyResponse;
    }

    /**
     * PUT /api/devices/{device_id}/keys: the device that asks becomes a
     * trusted one, which unlocks the vault with a key of its own.
     */
    public function putDeviceKeys(Headers $headers, Request $request, string $deviceId): Response
    {
        $body = Body::json($request);
        $userKey = $body->string('encryptedUserKey', 'EncryptedUserKey');
        $publicKey = $body->string('encryptedPublicKey', 'EncryptedPublicKey');
        $privateKey = $body->string('encryptedPrivateKey', 'EncryptedPrivateKey');

        $device = $headers->device;
        if ($device->uuid !== $deviceId) {
            throw ApiError::message('No device found');
        }
        foreach (['encryptedUserKey' => [$userKey, 52], 'encryptedPublicKey' => [$publicKey, 52], 'encryptedPrivateKey' => [$privateKey, 3]] as $name => [$value, $length]) {
            if (mb_strlen($value) < $length) {
                throw ApiError::message("Unprocessable request: the length of {$name} must be at least {$length}", 422);
            }
        }

        $device->encrypted_user_key = $userKey;
        $device->encrypted_public_key = $publicKey;
        $device->encrypted_private_key = $privateKey;
        $device->save();

        return Json::response($device->toApi());
    }

    /**
     * POST /api/devices/lost-trust: the device that asks still holds a device
     * key, but got no keys for it from us.
     */
    public function postDeviceLostTrust(Headers $headers): EmptyResponse
    {
        $device = $headers->device;
        logger()->warning("Device {$device->uuid} ({$device->type()->displayName()}) of user {$headers->user->uuid} still holds a device key, but has no trusted device keys on the server");
        // Make sure of it.
        if ($device->loseTrust()) {
            $device->save();
        }

        return new EmptyResponse;
    }

    /**
     * POST /api/devices/untrust: the user's devices that are no longer trusted.
     */
    public function postDevicesUntrust(Headers $headers, Request $request): EmptyResponse
    {
        foreach (Body::json($request)->stringList('devices') as $deviceId) {
            $device = Device::findByUuidAndUser($deviceId, $headers->user->uuid);
            if ($device === null) {
                logger()->warning('Cannot find device '.EscapeDebug::of($deviceId)." of user {$headers->user->email} to untrust");
            } elseif ($device->loseTrust()) {
                $device->save();
            }
        }

        return new EmptyResponse;
    }

    /**
     * GET /api/tasks: no security tasks, without a session too.
     */
    public function getTasks(): Response
    {
        return Json::response(Json::sorted(['data' => [], 'object' => 'list']));
    }

    /**
     * POST /api/auth-requests: a device that knows the account but not the
     * key asks one of the user's devices for it.
     */
    public function postAuthRequest(Request $request): Response
    {
        $body = Body::json($request);
        $accessCode = $body->string('accessCode');
        $deviceIdentifier = $body->string('deviceIdentifier');
        $email = $body->string('email');
        $publicKey = $body->string('publicKey');
        [$deviceType, $ip] = $this->clientHeaders($request);
        $this->limiter->check('unauthenticated', $ip);

        $user = User::findByMail($email) ?? throw ApiError::message("AuthRequest doesn't exist", logMessage: 'User not found');
        $device = Device::findByUuidAndUser($deviceIdentifier, $user->uuid);
        if ($device === null || $device->atype !== $deviceType) {
            throw ApiError::message("AuthRequest doesn't exist", logMessage: 'Device verification failed');
        }

        $authRequest = AuthRequest::new($user->uuid, $deviceIdentifier, $deviceType, $ip, $accessCode, $publicKey);
        $authRequest->save();

        $this->nt->sendAuthRequest($user->uuid, $authRequest->uuid, $device);

        Event::logUser(Event::USER_REQUESTED_DEVICE_APPROVAL, $user->uuid, $deviceType, $ip);

        // A new request reads as not approved, rather than undecided.
        return Json::response($authRequest->toApi());
    }

    /**
     * GET /api/auth-requests/{auth_request_id}
     */
    public function getAuthRequest(Headers $headers, string $authRequestId): Response
    {
        $authRequest = AuthRequest::findByUuidAndUser($authRequestId, $headers->user->uuid)
            ?? throw ApiError::message("AuthRequest doesn't exist", logMessage: 'Record not found or user uuid does not match');

        return Json::response($authRequest->toApi());
    }

    /**
     * PUT /api/auth-requests/{auth_request_id}: approved with the encrypted
     * key, or rejected and gone.
     */
    public function putAuthRequest(Headers $headers, Request $request, string $authRequestId): Response
    {
        $body = Body::json($request);
        $deviceIdentifier = $body->string('deviceIdentifier');
        $key = $body->string('key');
        $passwordHash = $body->optionalString('masterPasswordHash');
        $approved = $body->bool('requestApproved');

        $authRequest = AuthRequest::findByUuidAndUser($authRequestId, $headers->user->uuid)
            ?? throw ApiError::message("AuthRequest doesn't exist", logMessage: 'Record not found or user uuid does not match');
        if ($headers->device->uuid !== $deviceIdentifier) {
            throw ApiError::message("AuthRequest doesn't exist", logMessage: 'Device verification failed');
        }
        if ($authRequest->approved !== null) {
            throw ApiError::message('An authentication request with the same device already exists');
        }

        // Set now, so that the answer to a rejection has it too.
        $authRequest->response_date = Dates::now();
        if ($approved) {
            $authRequest->approved = true;
            $authRequest->enc_key = $key;
            $authRequest->master_password_hash = $passwordHash;
            $authRequest->response_device_id = $deviceIdentifier;
            $authRequest->save();

            $this->nt->sendAnonymousAuthResponse($authRequest->user_uuid, $authRequest->uuid);
            $this->nt->sendAuthResponse($authRequest->user_uuid, $authRequest->uuid, $headers->device);

            Event::logUser(Event::ORGANIZATION_USER_APPROVED_AUTH_REQUEST, $headers->user->uuid, $headers->device->atype, $headers->ip);
        } else {
            // A rejected request is of no further use.
            $authRequest->deleteRequest();
            Event::logUser(Event::ORGANIZATION_USER_REJECTED_AUTH_REQUEST, $headers->user->uuid, $headers->device->atype, $headers->ip);
        }

        return Json::response($authRequest->toApi());
    }

    /**
     * GET /api/auth-requests/{auth_request_id}/response: what the asking
     * device polls, with its access code, from the same IP and device type.
     */
    public function getAuthRequestResponse(Request $request, string $authRequestId): Response
    {
        // Without a code the route does not match.
        $code = Query::first($request, 'code') ?? throw new HttpStatus(404, 'No code.');
        [$deviceType, $ip] = $this->clientHeaders($request);
        $this->limiter->check('unauthenticated', $ip);

        $authRequest = AuthRequest::findByUuid($authRequestId) ?? throw ApiError::message("AuthRequest doesn't exist", logMessage: 'User not found');
        if ($authRequest->device_type !== $deviceType || $authRequest->request_ip !== $ip || ! $authRequest->checkAccessCode($code)) {
            throw ApiError::message("AuthRequest doesn't exist", logMessage: 'Invalid device, IP or code');
        }

        return Json::response($authRequest->toApi());
    }

    /**
     * GET /api/auth-requests and /api/auth-requests/pending: those still waiting.
     */
    public function getAuthRequestsPending(Headers $headers): Response
    {
        $pending = [];
        foreach (AuthRequest::findByUser($headers->user->uuid) as $authRequest) {
            if ($authRequest->approved === null) {
                $pending[] = $authRequest->toApi();
            }
        }

        return Json::response(Json::sorted(['data' => $pending, 'continuationToken' => null, 'object' => 'list']));
    }

    /**
     * update_api_key: made once, or new when rotated.
     */
    private function updateApiKey(Headers $headers, Request $request, bool $rotate): Response
    {
        $data = PasswordOrOtpData::fromFields(Body::json($request));
        $user = $headers->user;
        $data->validate($user, $this->config);

        if ($rotate || $user->api_key === null) {
            $user->api_key = Random::alphanumeric(30);
            $user->save();
        }

        return Json::response(Json::sorted(['apiKey' => $user->api_key, 'revisionDate' => Dates::format($user->updated_at), 'object' => 'apiKey']));
    }

    /**
     * ClientHeaders: the device type (an unknown browser when missing or no
     * number) and the client's IP.
     *
     * @return array{int, string}
     */
    private function clientHeaders(Request $request): array
    {
        return [CheckedInt::parseI32((string) $request->headers->get('Device-Type')) ?? 14, ClientIp::resolve($request, $this->config)];
    }

    /**
     * Whether the token is valid and for the subject.
     */
    private function claimsSubject(string $token, JwtIssuer $issuer, string $subject): bool
    {
        try {
            return ($this->jwt->decode($token, $issuer)['sub'] ?? null) === $subject;
        } catch (ApiError) {
            return false;
        }
    }
}
