<?php

namespace Tests\Feature\Api;

use App\Auth\AuthMethod;
use App\Auth\Jwt;
use App\Auth\LoginClaims;
use App\Models\Device;
use App\Models\Invitation;
use App\Models\Membership;
use App\Models\Organization;
use App\Models\User;
use App\Models\UserSignatureKeyPair;
use App\Notifications\Channel;
use App\Support\Random;
use App\Support\UpdateType;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Attributes\Parity;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\Fakes\NotificationsChannelFake;
use Tests\Support\EncryptionFixtures;
use Tests\TestCase;

/**
 * Accounts with V2 encryption, initial passwords and KDF changes
 * (src/api/core/accounts.rs).
 */
class AccountEncryptionTest extends TestCase
{
    use UsesVaultwardenDatabase;

    private const string SSO = '00000000-01DC-01DC-01DC-000000000000';

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000'];
    }

    #[DataProvider('drivers')]
    #[Parity('table:user_signature_key_pairs')]
    #[Parity('route:GET /api/users/{user_id}/keys')]
    #[Parity('route:POST /identity/accounts/register/finish')]
    public function test_registration_with_v2_encryption(string $driver): void
    {
        $this->useDatabase($driver);
        $token = $this->postJson('/identity/accounts/register/send-verification-email', ['email' => 'vera@example.com'])->json();
        $register = ['email' => 'vera@example.com', 'emailVerificationToken' => $token, ...EncryptionFixtures::masterPassword('vera@example.com'), 'accountKeys' => EncryptionFixtures::v2Keys()];
        $keys = EncryptionFixtures::v2Keys();

        foreach ([
            'Invalid account keys: the signed public key, signature key pair and security state must either all be present or all be absent' => [...$keys, 'securityState' => null],
            'The SignedPublicKey field is required.' => [...$keys, 'publicKeyEncryptionKeyPair' => [...$keys['publicKeyEncryptionKeyPair'], 'signedPublicKey' => ' ']],
            'The AccountPublicKey field is required.' => [...$keys, 'accountPublicKey' => null],
            'The VerifyingKey field is required.' => [...$keys, 'signatureKeyPair' => [...$keys['signatureKeyPair'], 'verifyingKey' => '']],
            'Unsupported signature algorithm: rsa' => [...$keys, 'signatureKeyPair' => [...$keys['signatureKeyPair'], 'signatureAlgorithm' => 'rsa']],
            'The field SecurityState must be a string with a maximum length of 10000.' => [...$keys, 'securityState' => ['securityState' => str_repeat('s', 10_001), 'securityVersion' => 2]],
            // V1 keys are only taken from `keys`.
            'PublicKey and WrappedPrivateKey not found in RequestModel' => ['userKeyEncryptedAccountPrivateKey' => '2.private', 'accountPublicKey' => 'public-key'],
        ] as $message => $accountKeys) {
            $this->postJson('/identity/accounts/register/finish', [...$register, 'accountKeys' => $accountKeys])->assertStatus(400)->assertJsonPath('message', $message);
        }
        $this->assertNull(User::findByMail('vera@example.com'));

        $this->postJson('/identity/accounts/register/finish', $register)->assertStatus(200);
        $user = User::query()->where('email', 'vera@example.com')->firstOrFail();
        $this->assertTrue($user->isV2());
        $this->assertTrue($user->hasV2Encryption());
        $this->assertSame(EncryptionFixtures::KEY_ID, $user->key_id);
        $this->assertSame(0, UserSignatureKeyPair::findByUser($user->uuid)?->signature_algorithm);

        $auth = $this->authOf($user);
        $this->get('/api/accounts/profile', $auth)->assertJsonPath('accountKeys', EncryptionFixtures::v2KeysResponse());
        $this->get('/api/accounts/keys', $auth)->assertJsonPath('accountKeys', EncryptionFixtures::v2KeysResponse());
        $this->get("/api/users/{$user->uuid}/keys", $auth)->assertStatus(200)->assertExactJson([
            'object' => 'publicKeys', 'publicKey' => 'public-key', 'signedPublicKey' => 'signed-public-key', 'verifyingKey' => 'verifying-key']);
        $this->get('/api/users/'.Random::uuid().'/keys', $auth)->assertStatus(404)->assertJsonPath('message', "User doesn't exist");

        $login = $this->call('POST', '/identity/connect/token', server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded', 'HTTP_BITWARDEN_CLIENT_VERSION' => '2026.11.0'],
            content: http_build_query(['grant_type' => 'password', 'username' => 'vera@example.com', 'password' => 'client-hash', 'scope' => 'api offline_access',
                'client_id' => 'web', 'device_identifier' => Random::uuid(), 'device_name' => 'firefox', 'device_type' => '10']))->assertStatus(200);
        $login->assertJsonPath('AccountKeys', EncryptionFixtures::v2KeysResponse())
            ->assertJsonPath('UserDecryptionOptions.userKeyId', EncryptionFixtures::KEY_ID)
            ->assertJsonPath('UserDecryptionOptions.masterPasswordUnlock.containedKeyId', EncryptionFixtures::KEY_ID);

        // A V2 account without its signature key pair cannot be shown as one.
        UserSignatureKeyPair::deleteAllByUser($user->uuid);
        $this->get("/api/users/{$user->uuid}/keys", $auth)->assertJsonPath('signedPublicKey', null)->assertJsonPath('verifyingKey', null);

        $user->deleteUser();
        $this->assertSame(0, DB::table('user_signature_key_pairs')->count());
    }

    public function test_the_first_keys_of_an_account(): void
    {
        $this->useDatabase('sqlite');
        $user = $this->user('keys@example.com', 'client-hash');
        $auth = $this->authOf($user);
        $flat = ['publicKey' => 'public-key', 'encryptedPrivateKey' => '2.private'];

        $this->postJson('/api/accounts/keys', ['accountKeys' => EncryptionFixtures::v2Keys()], $auth)->assertStatus(400)->assertJsonPath('message', 'The PublicKey field is required.');
        $this->postJson('/api/accounts/keys', [...$flat, 'accountKeys' => ['userKeyEncryptedAccountPrivateKey' => '2.x', 'accountPublicKey' => 'x']], $auth)
            ->assertStatus(400)->assertJsonPath('message', 'AccountKeys are only supported for V2 encryption.');
        $this->postJson('/api/accounts/keys', [...$flat, 'accountKeys' => EncryptionFixtures::v2Keys(), 'userKeyId' => 'x'], $auth)->assertStatus(422);
        $this->postJson('/api/accounts/keys', [...$flat, 'accountKeys' => EncryptionFixtures::v2Keys(), 'userKeyId' => EncryptionFixtures::KEY_ID], $auth)
            ->assertStatus(200)->assertJsonPath('accountKeys', EncryptionFixtures::v2KeysResponse())->assertJsonPath('key', '2.user-key');
        $this->assertSame(EncryptionFixtures::KEY_ID, User::findByUuid($user->uuid)?->key_id);
        $this->postJson('/api/accounts/keys', $flat, $auth)->assertStatus(400)->assertJsonPath('message', 'User has existing keypair');
    }

    #[Parity('route:POST /api/accounts/set-password')]
    public function test_the_shape_of_an_initial_password(): void
    {
        $this->useDatabase('sqlite');
        $user = $this->user('sso@example.com');
        $auth = $this->authOf($user);
        $current = EncryptionFixtures::masterPassword('sso@example.com');
        $old = ['kdf' => 0, 'kdfIterations' => 600000, 'key' => '2.key', 'masterPasswordHash' => 'client-hash'];
        $keys = ['encryptedPrivateKey' => '2.private', 'publicKey' => 'public-key'];
        $v2 = EncryptionFixtures::v2Keys();

        foreach ([
            [400, 'Cannot specify both AccountKeys and Keys. Provide exactly one keypair.', [...$current, 'accountKeys' => $v2, 'keys' => $keys]],
            [400, 'Must provide both MasterPasswordAuthentication and MasterPasswordUnlock together. Cannot provide one without the other.', [...$old, 'MasterPasswordUnlock' => $current['masterPasswordUnlock']]],
            [400, 'Cannot mix modern (MasterPasswordAuthentication/MasterPasswordUnlock) and legacy (MasterPasswordHash/Key/Kdf) fields. Provide one shape or the other.', [...$current, 'KEY' => '2.key']],
            [400, 'AccountKeys requires MasterPasswordAuthentication and MasterPasswordUnlock.', [...$old, 'accountKeys' => $v2]],
            [422, 'Unexpected SetPasswordData format', ['key' => '2.key']],
            [422, 'Unexpected SetPasswordData format', EncryptionFixtures::masterPassword('other@example.com')],
            [400, 'The field MasterPasswordHint must be a string with a maximum length of 50.', [...$current, 'masterPasswordHint' => str_repeat('h', 51)]],
            [400, 'AccountKeys are only supported for V2 encryption.', [...$current, 'accountKeys' => ['userKeyEncryptedAccountPrivateKey' => '2.x', 'accountPublicKey' => 'x']]],
            [400, 'PBKDF2 KDF iterations must be at least 600000.', [...$old, 'kdfIterations' => 100_000]],
        ] as [$status, $message, $body]) {
            $this->postJson('/api/accounts/set-password', $body, $auth)->assertStatus($status)->assertJsonPath('message', $message);
        }
        $this->assertSame('', User::findByUuid($user->uuid)?->password_hash);

        $this->postJson('/api/accounts/set-password', [...$current, 'accountKeys' => $v2], $auth)->assertStatus(200)->assertJsonPath('object', 'set-password');
        $stored = User::query()->where('uuid', $user->uuid)->firstOrFail();
        $this->assertTrue($stored->isV2());
        $this->assertTrue($stored->checkValidPassword('client-hash'));
        $this->assertSame(EncryptionFixtures::KEY_ID, $stored->key_id);
        $this->postJson('/api/accounts/set-password', [...$current, 'accountKeys' => $v2], $auth)
            ->assertStatus(400)->assertJsonPath('message', 'Account already initialized, cannot set password');
    }

    public function test_an_initial_password_in_the_old_format(): void
    {
        $this->useDatabase('sqlite');
        $user = $this->user('sso@example.com');
        $this->postJson('/api/accounts/set-password', ['kdf' => 0, 'kdfIterations' => 600000, 'key' => '2.key', 'masterPasswordHash' => 'client-hash',
            'keys' => ['encryptedPrivateKey' => '2.private', 'publicKey' => 'public-key'], 'orgIdentifier' => self::SSO], $this->authOf($user))->assertStatus(200);
        $stored = User::findByUuid($user->uuid);
        $this->assertSame(['2.key', '2.private', 'public-key', null, false], [$stored?->akey, $stored?->private_key, $stored?->public_key, $stored?->key_id, $stored?->isV2()]);
    }

    #[Parity('route:POST /api/sso-jit-provision-finish/password')]
    public function test_the_initial_password_after_the_first_sso_login(): void
    {
        $this->useDatabase('sqlite');
        $sso = ['SSO_ENABLED' => 'true', 'SSO_CLIENT_ID' => 'id', 'SSO_CLIENT_SECRET' => 'secret', 'SSO_AUTHORITY' => 'https://idp.example'];
        $this->changeVaultwardenEnvironment([...$sso, 'SSO_ONLY' => 'true']);
        $org = Organization::new('2.org', 'billing@example.com', null, null);
        $org->save();
        $path = '/api/sso-jit-provision-finish/password';

        $user = $this->user('jit@example.com');
        $body = [...EncryptionFixtures::masterPassword('jit@example.com'), 'accountKeys' => EncryptionFixtures::v2Keys(), 'orgIdentifier' => $org->uuid, 'acceptOrganizationInvite' => true];
        $auth = $this->authOf($user);
        $this->postJson($path, [...$body, 'accountKeys' => null], $auth)->assertStatus(400)->assertJsonPath('message', 'Must specify exactly one of AccountKeys or Keys.');
        $this->postJson($path, array_diff_key($body, ['acceptOrganizationInvite' => true]), $auth)->assertStatus(422);
        $this->postJson($path, ['kdf' => 0, 'kdfIterations' => 600000, 'key' => 'k', 'masterPasswordHash' => 'h', 'orgIdentifier' => $org->uuid, 'acceptOrganizationInvite' => true], $auth)->assertStatus(422);
        $this->postJson($path, $body, $auth)->assertStatus(400)->assertJsonPath('message', 'Failed to retrieve the invitation');
        $this->postJson($path, $body)->assertStatus(401);

        $member = Membership::new($user->uuid, $org->uuid, null);
        $member->status = Membership::STATUS_INVITED;
        $member->save();
        // Without the invitation, the password is set all the same.
        $second = $this->user('second@example.com');
        $pending = Membership::new($second->uuid, $org->uuid, null);
        $pending->status = Membership::STATUS_INVITED;
        $pending->save();
        $this->postJson($path, [...$body, ...EncryptionFixtures::masterPassword('second@example.com'), 'acceptOrganizationInvite' => false], $this->authOf($second))
            ->assertStatus(200)->assertContent('');
        $this->assertTrue(User::findByUuid($second->uuid)?->isV2());
        $this->assertSame(Membership::STATUS_INVITED, Membership::findByUuid($pending->uuid)?->status);

        $this->postJson($path, $body, $auth)->assertStatus(200);
        $this->assertSame(Membership::STATUS_ACCEPTED, Membership::findByUuid($member->uuid)?->status);
    }

    public function test_an_organization_is_only_joined_by_its_id_where_sso_is_the_only_login(): void
    {
        $this->useDatabase('sqlite');
        $user = $this->user('plain@example.com');
        $this->postJson('/api/accounts/set-password', [...EncryptionFixtures::masterPassword('plain@example.com'), 'orgIdentifier' => Random::uuid()], $this->authOf($user))->assertStatus(200);
        $this->assertSame(0, Invitation::query()->count());
    }

    #[Parity('route:POST /api/accounts/kdf')]
    #[Parity('config:CLIENT_KDF_ITER')]
    public function test_the_sessions_outlive_a_kdf_change(): void
    {
        $this->useDatabase('sqlite');
        $channel = new NotificationsChannelFake;
        $this->app->instance(Channel::class, $channel);
        $user = $this->user('kdf@example.com', 'client-hash');
        $user->key_id = EncryptionFixtures::KEY_ID;
        $user->save();
        $auth = $this->authOf($user);
        $refreshToken = Device::findByUser($user->uuid)->first()?->refresh_token;
        $body = static fn (int $iterations, ?string $keyId, string $salt = 'kdf@example.com'): array => [
            'masterPasswordHash' => 'client-hash',
            'authenticationData' => ['salt' => $salt, 'kdf' => ['kdfType' => 0, 'iterations' => $iterations], 'masterPasswordAuthenticationHash' => 'new-hash'],
            'unlockData' => ['salt' => $salt, 'kdf' => ['kdfType' => 0, 'iterations' => $iterations], 'masterKeyWrappedUserKey' => '2.new', 'containedKeyId' => $keyId],
        ];

        $this->postJson('/api/accounts/kdf', $body(700_000, EncryptionFixtures::NEW_KEY_ID), $auth)
            ->assertStatus(400)->assertJsonPath('message', 'Invalid user key sent in master-password unlock data.');
        $this->postJson('/api/accounts/kdf', $body(599_999, null), $auth)
            ->assertStatus(400)->assertJsonPath('message', 'PBKDF2 KDF iterations must be at least 600000.');
        $this->postJson('/api/accounts/kdf', $body(700_000, EncryptionFixtures::KEY_ID), $auth)->assertStatus(200);
        // Every client hears the reason, and to sync the settings.
        $this->assertSame([[UpdateType::LogOut->value, 0, null], [UpdateType::SyncSettings->value, null, null]], array_map(static fn (array $sent): array => [
            data_get($sent, 'update.Type'), data_get($sent, 'update.Payload.Reason'), data_get($sent, 'update.ContextId')], $channel->updates()));

        $stored = User::findByUuid($user->uuid);
        $this->assertSame([700_000, '2.new', $user->security_stamp], [$stored?->client_kdf_iter, $stored?->akey, $stored?->security_stamp]);
        $this->assertTrue($stored?->checkValidPassword('new-hash'));
        $this->assertSame($refreshToken, Device::findByUser($user->uuid)->first()?->refresh_token);
        $this->get('/api/accounts/profile', $auth)->assertStatus(200);

        // A new password must wrap the same user key too.
        $password = [...$body(700_000, EncryptionFixtures::NEW_KEY_ID), 'masterPasswordHash' => 'new-hash'];
        $this->postJson('/api/accounts/password', $password, $auth)->assertStatus(400)->assertJsonPath('message', 'Invalid user key sent in master-password unlock data.');
    }

    private function user(string $email, ?string $passwordHash = null): User
    {
        $user = User::new($email);
        if ($passwordHash !== null) {
            $user->setPassword($passwordHash, '2.user-key', resetSecurityStamp: false, allowNextRoute: null);
        }
        $user->save();

        return $user;
    }

    /**
     * @return array<string, string>
     */
    private function authOf(User $user): array
    {
        $device = Device::new(Random::uuid(), $user->uuid, 'cli', 25);
        $device->save();
        $jwt = $this->app->make(Jwt::class);

        return ['Authorization' => 'Bearer '.LoginClaims::default($device, $user, AuthMethod::Password, 'cli', $jwt)->token($jwt)];
    }
}
