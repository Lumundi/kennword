<?php

namespace Tests\Feature\Api;

use App\Auth\AuthMethod;
use App\Auth\Jwt;
use App\Auth\LoginClaims;
use App\Models\Attachment;
use App\Models\Cipher;
use App\Models\Device;
use App\Models\EmergencyAccess;
use App\Models\Folder;
use App\Models\Membership;
use App\Models\Organization;
use App\Models\OrgPolicy;
use App\Models\Send;
use App\Models\User;
use App\Models\UserSignatureKeyPair;
use App\Notifications\Channel;
use App\Support\Dates;
use App\Support\Random;
use App\Support\UpdateType;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Attributes\Parity;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\Fakes\NotificationsChannelFake;
use Tests\Support\EncryptionFixtures;
use Tests\TestCase;

/**
 * Rotations of the user key and the upgrade to V2 encryption
 * (src/api/core/accounts.rs).
 */
class KeyRotationTest extends TestCase
{
    use UsesVaultwardenDatabase;

    private const string ROTATE = '/api/accounts/key-management/rotate-user-keys';

    private const string ROTATE_WITH_PASSWORD = '/api/accounts/key-management/rotate-user-account-keys';

    private const string RSA_KEY = '4.bmV3LXVzZXIta2V5';

    private User $user;

    private Device $device;

    /**
     * @var array<string, string>
     */
    private array $auth;

    private Folder $folder;

    private Cipher $cipher;

    private Send $send;

    private EmergencyAccess $access;

    private Organization $org;

    private Membership $member;

    private Device $trusted;

    private string $passkey;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000'];
    }

    #[DataProvider('drivers')]
    #[Parity('route:GET /api/accounts/key-management/key-rotation-data')]
    public function test_the_keys_to_share_the_new_user_key_with(string $driver): void
    {
        $this->createAccount($driver);
        $this->get('/api/accounts/key-management/key-rotation-data', $this->auth)->assertStatus(200)->assertExactJson([
            'object' => 'keyRotationData',
            'organizationPasswordResetKeyData' => [['object' => 'organizationPasswordResetKeyData', 'organizationId' => $this->org->uuid, 'organizationName' => '2.org', 'organizationPublicKey' => 'org-public']],
            'emergencyAccessKeyData' => [['object' => 'emergencyAccessKeyData', 'id' => $this->access->uuid, 'granteeId' => $this->access->grantee_uuid,
                'granteeName' => 'grantee@example.com', 'granteeEmail' => 'grantee@example.com', 'publicKey' => 'grantee-public']],
            'trustedDeviceKeyData' => [['object' => 'trustedDeviceKeyData', 'id' => $this->trusted->uuid, 'encryptedPublicKey' => '2.device-public', 'encryptedUserKey' => '4.device-user']],
            'passkeyKeyData' => [['object' => 'passkeyKeyData', 'id' => $this->passkey, 'encryptedPublicKey' => '2.passkey-public', 'encryptedUserKey' => '4.passkey-user']],
        ]);
        $this->get('/api/accounts/key-management/key-rotation-data')->assertStatus(401);
    }

    #[DataProvider('drivers')]
    #[Parity('route:POST /api/accounts/key-management/rotate-user-keys')]
    public function test_the_upgrade_to_v2_encryption(string $driver): void
    {
        $this->createAccount($driver);
        $stamp = $this->user->security_stamp;
        $token = ['wrappedUserKey1' => '7.one', 'wrappedUserKey2' => '2.two'];
        $body = $this->rotation();
        $body['unlockData']['v2UpgradeToken'] = $token;

        $this->postJson(self::ROTATE, $body, $this->auth)->assertStatus(400)
            ->assertJsonPath('message', 'Account recovery keys cannot be rotated during a V1 to V2 upgrade rotation.');
        $body['unlockData']['organizationAccountRecoveryUnlockData'] = [['organizationId' => $this->org->uuid, 'resetPasswordKey' => null]];
        $channel = new NotificationsChannelFake;
        $this->app->instance(Channel::class, $channel);
        $this->postJson(self::ROTATE, $body, $this->auth)->assertStatus(200)->assertContent('');
        // The reason lets the other sessions sync instead of logging out.
        $this->assertSame([[UpdateType::LogOut->value, 1, $this->device->uuid]], array_map(static fn (array $sent): array => [
            data_get($sent, 'update.Type'), data_get($sent, 'update.Payload.Reason'), data_get($sent, 'update.ContextId')], $channel->updates()));

        $user = User::findByUuid($this->user->uuid);
        $this->assertNotNull($user);
        $this->assertTrue($user->isV2());
        $this->assertSame(['7.bmV3LWtleQ==', EncryptionFixtures::NEW_KEY_ID, '{"wrappedUserKey1":"7.one","wrappedUserKey2":"2.two"}', $stamp],
            [$user->akey, $user->key_id, $user->v2_upgrade_token, $user->security_stamp]);
        // The sessions go on, and learn the new key with the token.
        $this->get('/api/sync', $this->auth)->assertStatus(200)
            ->assertJsonPath('userDecryption.v2UpgradeToken', $token)
            ->assertJsonPath('userDecryption.userKeyId', EncryptionFixtures::NEW_KEY_ID)
            ->assertJsonPath('profile.accountKeys', EncryptionFixtures::v2KeysResponse());
        $this->assertDataRotated();
        // The organization keeps its key and gets the token.
        $member = Membership::findByUuid($this->member->uuid);
        $this->assertSame(['4.reset', $user->v2_upgrade_token], [$member?->reset_password_key, $member?->v2_upgrade_token]);

        // The next rotation replaces both, whatever token comes with it, and the access tokens run out.
        $next = $this->rotation(EncryptionFixtures::v2Keys('7.bmV4dA==', '7.bmV4dA=='));
        $next['unlockData']['v2UpgradeToken'] = $token;
        $next['oldUserKeyId'] = EncryptionFixtures::KEY_ID;
        $this->postJson(self::ROTATE, $next, $this->auth)->assertStatus(409)
            ->assertJsonPath('message', 'The user key being rotated is not the current user key. Sync and try again.');
        $next['oldUserKeyId'] = EncryptionFixtures::NEW_KEY_ID;
        $otherKeys = EncryptionFixtures::v2Keys();
        $otherKeys['signatureKeyPair']['verifyingKey'] = 'another';
        $other = [...$this->rotation($otherKeys), 'oldUserKeyId' => EncryptionFixtures::NEW_KEY_ID];
        $this->postJson(self::ROTATE, $other, $this->auth)->assertStatus(400)->assertJsonPath('message', 'Changing the verifying key is not possible during key rotation');
        $refreshToken = Device::findByUuid($this->device->uuid)?->refresh_token;
        $this->postJson(self::ROTATE, $next, $this->auth)->assertStatus(200);

        $user = User::findByUuid($this->user->uuid);
        $this->assertNull($user?->v2_upgrade_token);
        $this->assertNotSame($stamp, $user?->security_stamp);
        $this->assertSame('7.bmV4dA==', UserSignatureKeyPair::findByUser($this->user->uuid)?->signing_key);
        $this->assertSame(1, UserSignatureKeyPair::query()->count());
        $member = Membership::findByUuid($this->member->uuid);
        $this->assertSame(['4.new-reset', null], [$member?->reset_password_key, $member?->v2_upgrade_token]);
        $this->get('/api/accounts/profile', $this->auth)->assertStatus(200);
        $this->assertNotSame($refreshToken, Device::findByUuid($this->device->uuid)?->refresh_token);
    }

    public function test_what_a_rotation_without_a_new_password_takes(): void
    {
        $this->createAccount('sqlite');
        $unlock = $this->rotation()['unlockMethodData'];
        foreach ([
            'Trusted device encryption is not supported' => ['unlockMethod' => 0],
            'Key connector is not supported' => ['unlockMethod' => 2, 'keyConnectorKeyWrappedUserKey' => '7.x'],
            'Unrecognized unlock method' => ['unlockMethod' => 3],
            'Invalid MasterPassword unlock method request, MasterPasswordUnlockData must be provided and KeyConnectorKeyWrappedUserKey must be null' => [...$unlock, 'keyConnectorKeyWrappedUserKey' => '7.x'],
            'The MasterKeyWrappedUserKey field is required.' => ['unlockMethod' => 1, 'masterPasswordUnlockData' => [...$unlock['masterPasswordUnlockData'], 'masterKeyWrappedUserKey' => '']],
            'Invalid master password salt.' => ['unlockMethod' => 1, 'masterPasswordUnlockData' => [...$unlock['masterPasswordUnlockData'], 'salt' => 'other@example.com']],
            'Invalid KDF settings.' => ['unlockMethod' => 1, 'masterPasswordUnlockData' => [...$unlock['masterPasswordUnlockData'], 'kdf' => ['kdfType' => 0, 'iterations' => 700_000]]],
            'Invalid user key sent in master-password unlock data.' => ['unlockMethod' => 1, 'masterPasswordUnlockData' => [...$unlock['masterPasswordUnlockData'], 'containedKeyId' => EncryptionFixtures::KEY_ID]],
        ] as $message => $method) {
            $this->postJson(self::ROTATE, [...$this->rotation(), 'unlockMethodData' => $method], $this->auth)->assertStatus(400)->assertJsonPath('message', $message);
        }

        // All three parts of the V2 state are needed here.
        $keys = EncryptionFixtures::v2Keys();
        unset($keys['securityState']);
        $this->postJson(self::ROTATE, [...$this->rotation(), 'wrappedAccountCryptographicState' => $keys], $this->auth)->assertStatus(422);
        $this->postJson(self::ROTATE, $this->rotation(EncryptionFixtures::v2Keys('2.old')), $this->auth)->assertStatus(400)
            ->assertJsonPath('message', 'The provided private key encryption key is not wrapped with XChaCha20-Poly1305.');
        $this->postJson(self::ROTATE, $this->rotation(EncryptionFixtures::v2Keys(signingKey: '2.old')), $this->auth)->assertStatus(400)
            ->assertJsonPath('message', 'The provided signing key data is not wrapped with XChaCha20-Poly1305.');
        $this->assertNothingChanged();
    }

    public function test_everything_must_be_in_the_rotation(): void
    {
        $this->createAccount('sqlite');
        $incomplete = static fn (string $what): string => "All existing {$what} must be included in the rotation";
        foreach ([
            $incomplete('ciphers') => ['accountData', 'ciphers', []],
            $incomplete('folders') => ['accountData', 'folders', []],
            $incomplete('sends') => ['accountData', 'sends', []],
            $incomplete('emergency access keys') => ['unlockData', 'emergencyAccessUnlockData', []],
            $incomplete('reset password keys') => ['unlockData', 'organizationAccountRecoveryUnlockData', []],
            $incomplete('trusted device keys') => ['unlockData', 'deviceKeyUnlockData', []],
            'All existing webauthn prf keys must be included in the rotation.' => ['unlockData', 'passkeyUnlockData', []],
            'WebAuthn prf keys must have user-key during rotation.' => ['unlockData', 'passkeyUnlockData', [['id' => $this->passkey]]],
            'WebAuthn prf keys must have public-key during rotation.' => ['unlockData', 'passkeyUnlockData', [['id' => $this->passkey, 'encryptedUserKey' => self::RSA_KEY]]],
            'The field EncryptedUserKey is not a valid encrypted string.' => ['unlockData', 'passkeyUnlockData', [['id' => $this->passkey, 'encryptedUserKey' => '7.a2V5', 'encryptedPublicKey' => '7.a2V5']]],
            'The field EncryptedPublicKey is not a valid encrypted string.' => ['unlockData', 'passkeyUnlockData', [['id' => $this->passkey, 'encryptedUserKey' => self::RSA_KEY, 'encryptedPublicKey' => self::RSA_KEY]]],
            'Account recovery keys cannot be null or empty during rotation.' => ['unlockData', 'organizationAccountRecoveryUnlockData', [['organizationId' => $this->org->uuid, 'resetPasswordKey' => ' ']]],
            'Emergency access keys cannot be set to null during rotation.' => ['unlockData', 'emergencyAccessUnlockData', [['id' => $this->access->uuid, 'waitTimeDays' => 7]]],
            'The field WaitTimeDays must be between 1 and 32767.' => ['unlockData', 'emergencyAccessUnlockData', [['id' => $this->access->uuid, 'keyEncrypted' => '4.x']]],
            'The WrappedUserKey2 field is required.' => ['unlockData', 'v2UpgradeToken', ['wrappedUserKey1' => '7.x', 'wrappedUserKey2' => '']],
            'The Id field is required.' => ['accountData', 'ciphers', [[...$this->cipherData(), 'id' => null]]],
            'Invalid folder' => ['accountData', 'ciphers', [[...$this->cipherData(), 'folderId' => Random::uuid()]]],
        ] as $message => [$part, $name, $value]) {
            $body = $this->rotation();
            $body[$part][$name] = $value;
            $this->postJson(self::ROTATE, $body, $this->auth)->assertStatus(400)->assertJsonPath('message', $message);
        }
        $this->assertNothingChanged();
    }

    #[Parity('route:POST /api/accounts/key-management/rotate-user-account-keys')]
    public function test_a_rotation_with_a_new_password(): void
    {
        $this->createAccount('sqlite');
        // The policy of personal items does not stop it, unlike upstream's other ways to save one.
        OrgPolicy::new($this->org->uuid, OrgPolicy::TYPE_PERSONAL_OWNERSHIP, true, 'null')->save();
        $rotation = $this->rotation();
        $unlock = ['kdfType' => 0, 'kdfIterations' => 600000, 'email' => 'owner@example.com', 'masterPasswordSalt' => null, 'masterKeyAuthenticationHash' => 'new-hash',
            'masterKeyEncryptedUserKey' => '2.new-key', 'masterPasswordHint' => ' new hint ', 'containedKeyId' => EncryptionFixtures::NEW_KEY_ID];
        $body = [
            'oldMasterKeyAuthenticationHash' => 'client-hash',
            'accountUnlockData' => ['masterPasswordUnlockData' => $unlock, ...$rotation['unlockData'], 'v2UpgradeToken' => ['wrappedUserKey1' => '7.x', 'wrappedUserKey2' => '2.x']],
            'accountKeys' => ['userKeyEncryptedAccountPrivateKey' => '2.new-private', 'accountPublicKey' => 'public-key'],
            'accountData' => $rotation['accountData'],
            'newUserKeyId' => EncryptionFixtures::NEW_KEY_ID,
        ];

        $invalid = 'The provided master password unlock data is not valid for this user.';
        foreach ([
            'KdfMemory and KdfParallelism must be null for PBKDF2_SHA256' => ['kdfMemory' => 64],
            'Invalid KdfType' => ['kdfType' => 2],
            'The Email field is not a supported e-mail address format.' => ['email' => 'nobody'],
            'The MasterKeyAuthenticationHash field is required.' => ['masterKeyAuthenticationHash' => ''],
            'The field MasterPasswordHint must be a string with a maximum length of 50.' => ['masterPasswordHint' => str_repeat('h', 51)],
            $invalid => ['kdfIterations' => 700_000],
        ] as $message => $change) {
            $this->postJson(self::ROTATE_WITH_PASSWORD, [...$body, 'accountUnlockData' => [...$body['accountUnlockData'], 'masterPasswordUnlockData' => [...$unlock, ...$change]]], $this->auth)
                ->assertStatus(400)->assertJsonPath('message', $message);
        }
        $this->postJson(self::ROTATE_WITH_PASSWORD, [...$body, 'accountUnlockData' => [...$body['accountUnlockData'], 'masterPasswordUnlockData' => [...$unlock, 'masterPasswordSalt' => 'x']]], $this->auth)
            ->assertStatus(400)->assertJsonPath('message', $invalid);
        $this->postJson(self::ROTATE_WITH_PASSWORD, [...$body, 'oldMasterKeyAuthenticationHash' => 'wrong'], $this->auth)->assertStatus(400)->assertJsonPath('message', 'Invalid password');
        $this->postJson(self::ROTATE_WITH_PASSWORD, [...$body, 'accountKeys' => [...$body['accountKeys'], 'accountPublicKey' => 'other']], $this->auth)
            ->assertStatus(400)->assertJsonPath('message', 'Changing the asymmetric keypair is not possible during key rotation');
        $this->postJson(self::ROTATE_WITH_PASSWORD, [...$body, 'accountKeys' => [...$body['accountKeys'], 'userKeyEncryptedAccountPrivateKey' => '7.x']], $this->auth)
            ->assertStatus(400)->assertJsonPath('message', 'The provided account private key was not wrapped with AES-256-CBC-HMAC');
        foreach ([
            'deviceKeyUnlockData' => 'All existing trusted device keys must be included in the rotation',
            'passkeyUnlockData' => 'All existing webauthn prf keys must be included in the rotation.',
        ] as $name => $message) {
            $this->postJson(self::ROTATE_WITH_PASSWORD, [...$body, 'accountUnlockData' => [...$body['accountUnlockData'], $name => []]], $this->auth)
                ->assertStatus(400)->assertJsonPath('message', $message);
        }
        $this->assertNothingChanged();

        $channel = new NotificationsChannelFake;
        $this->app->instance(Channel::class, $channel);
        $this->postJson(self::ROTATE_WITH_PASSWORD, $body, $this->auth)->assertStatus(200);
        $this->assertSame([[UpdateType::LogOut->value, null, $this->device->uuid]], array_map(static fn (array $sent): array => [
            data_get($sent, 'update.Type'), data_get($sent, 'update.Payload.Reason'), data_get($sent, 'update.ContextId')], $channel->updates()));
        $user = User::findByUuid($this->user->uuid);
        $this->assertSame(['2.new-key', '2.new-private', EncryptionFixtures::NEW_KEY_ID, 'new hint', null],
            [$user?->akey, $user?->private_key, $user?->key_id, $user?->password_hint, $user?->v2_upgrade_token]);
        $this->assertTrue($user?->checkValidPassword('new-hash'));
        $this->assertDataRotated();
        // Every session ends, the upgrade token changes nothing about that.
        $this->get('/api/accounts/profile', $this->auth)->assertStatus(401);
    }

    public function test_an_account_cannot_go_back_to_v1(): void
    {
        $this->createAccount('sqlite');
        $this->postJson(self::ROTATE, $this->rotation(), $this->auth)->assertStatus(200);
        $rotation = $this->rotation();
        $this->postJson(self::ROTATE_WITH_PASSWORD, [
            'oldMasterKeyAuthenticationHash' => 'client-hash',
            'accountUnlockData' => ['masterPasswordUnlockData' => ['kdfType' => 0, 'kdfIterations' => 600000, 'email' => 'owner@example.com', 'masterKeyAuthenticationHash' => 'new-hash',
                'masterKeyEncryptedUserKey' => '2.new-key'], ...$rotation['unlockData']],
            'accountKeys' => ['userKeyEncryptedAccountPrivateKey' => '2.new-private', 'accountPublicKey' => 'public-key'],
            'accountData' => $rotation['accountData'],
        ], $this->auth)->assertStatus(400)->assertJsonPath('message', 'Cannot downgrade an account from v2 to v1 encryption during key rotation');
    }

    #[DataProvider('drivers')]
    public function test_a_rotation_that_fails_halfway_changes_nothing(string $driver): void
    {
        $this->createAccount($driver);
        // By then the folders, keys, devices and sends are written.
        $failed = false;
        DB::listen(static function ($query) use (&$failed): void {
            if (! $failed && str_contains($query->sql, 'insert into') && str_contains($query->sql, 'ciphers')) {
                $failed = true;

                throw new \RuntimeException('The connection is gone.');
            }
        });
        $this->postJson(self::ROTATE, $this->rotation(), $this->auth)->assertStatus(500);
        $this->assertTrue($failed);
        $this->assertNothingChanged();
    }

    private function assertNothingChanged(): void
    {
        $this->assertSame('2.folder', Folder::query()->where('uuid', $this->folder->uuid)->value('name'));
        $this->assertSame('2.cipher', Cipher::findByUuid($this->cipher->uuid)?->name);
        $this->assertSame('4.access', EmergencyAccess::query()->where('uuid', $this->access->uuid)->value('key_encrypted'));
        $this->assertSame('4.reset', Membership::findByUuid($this->member->uuid)?->reset_password_key);
        $this->assertSame('2.send-key', Send::findByUuid($this->send->uuid)?->akey);
        $this->assertSame([['4.device-user', '2.device-public']], $this->deviceKeys());
        $this->assertSame([['4.passkey-user', '2.passkey-public']], $this->passkeyKeys());
        $user = User::findByUuid($this->user->uuid);
        $this->assertSame(['2.user-key', '2.private', null], [$user?->akey, $user?->private_key, $user?->signed_public_key]);
    }

    /**
     * The keys of every device of the user that has any.
     *
     * @return list<array{mixed, mixed}>
     */
    private function deviceKeys(): array
    {
        return array_values(DB::table('devices')->where('user_uuid', $this->user->uuid)
            ->where(static fn (Builder $query) => $query->whereNotNull('encrypted_user_key')->orWhereNotNull('encrypted_public_key'))
            ->get()->map(static fn (object $row): array => [$row->encrypted_user_key ?? null, $row->encrypted_public_key ?? null])->all());
    }

    /**
     * The keys of every passkey of the user that has any.
     *
     * @return list<array{mixed, mixed}>
     */
    private function passkeyKeys(): array
    {
        return array_values(DB::table('webauthn_credentials')->where('user_uuid', $this->user->uuid)
            ->where(static fn (Builder $query) => $query->whereNotNull('encrypted_user_key')->orWhereNotNull('encrypted_public_key'))
            ->get()->map(static fn (object $row): array => [$row->encrypted_user_key ?? null, $row->encrypted_public_key ?? null])->all());
    }

    private function assertDataRotated(): void
    {
        // Nothing that unlocks the vault keeps a key of the old user key.
        $this->assertSame([['4.new-device', '2.new-device']], $this->deviceKeys());
        $this->assertSame([[self::RSA_KEY, '7.cGFzc2tleQ==']], $this->passkeyKeys());
        $this->assertSame('2.new-folder', Folder::query()->where('uuid', $this->folder->uuid)->value('name'));
        $cipher = Cipher::findByUuid($this->cipher->uuid);
        $this->assertSame(['2.new-cipher', $this->user->uuid], [$cipher?->name, $cipher?->user_uuid]);
        $this->assertSame($this->folder->uuid, $cipher?->folderUuid($this->user->uuid));
        $attachment = Attachment::findByCipher($this->cipher->uuid)->first();
        $this->assertSame(['2.new-file', '2.new-attachment'], [$attachment?->file_name, $attachment?->akey]);
        $this->assertSame('2.new-send', Send::findByUuid($this->send->uuid)?->akey);
        $this->assertSame('4.new-access', EmergencyAccess::query()->where('uuid', $this->access->uuid)->value('key_encrypted'));
        $trusted = Device::findByUuid($this->trusted->uuid);
        $this->assertSame(['4.new-device', '2.new-device', '2.device-private'],
            [$trusted?->getAttribute('encrypted_user_key'), $trusted?->getAttribute('encrypted_public_key'), $trusted?->getAttribute('encrypted_private_key')]);
        $passkey = DB::table('webauthn_credentials')->where('uuid', $this->passkey)->first();
        $this->assertSame([self::RSA_KEY, '7.cGFzc2tleQ==', '2.passkey-private'], [$passkey?->encrypted_user_key, $passkey?->encrypted_public_key, $passkey?->encrypted_private_key]);
    }

    /**
     * The body of a rotation without a new password, which has everything of the account.
     *
     * @param  array<string, mixed>|null  $keys
     * @return array{wrappedAccountCryptographicState: array<string, mixed>, unlockData: array<string, mixed>, accountData: array<string, mixed>, unlockMethodData: array{unlockMethod: int, masterPasswordUnlockData: array<string, mixed>}, newUserKeyId: string}
     */
    private function rotation(?array $keys = null): array
    {
        return [
            'wrappedAccountCryptographicState' => $keys ?? EncryptionFixtures::v2Keys(),
            'unlockData' => [
                'emergencyAccessUnlockData' => [['id' => $this->access->uuid, 'keyEncrypted' => '4.new-access', 'waitTimeDays' => 7]],
                'organizationAccountRecoveryUnlockData' => [['organizationId' => $this->org->uuid, 'resetPasswordKey' => '4.new-reset']],
                'passkeyUnlockData' => [['id' => $this->passkey, 'encryptedUserKey' => self::RSA_KEY, 'encryptedPublicKey' => '7.cGFzc2tleQ==']],
                'deviceKeyUnlockData' => [['deviceId' => $this->trusted->uuid, 'encryptedUserKey' => '4.new-device', 'encryptedPublicKey' => '2.new-device']],
                'v2UpgradeToken' => null,
            ],
            'accountData' => [
                'ciphers' => [$this->cipherData()],
                // What is not the user's is ignored.
                'folders' => [['id' => $this->folder->uuid, 'name' => '2.new-folder'], ['id' => null, 'name' => '2.x'], ['id' => Random::uuid(), 'name' => '2.x']],
                'sends' => [['id' => $this->send->uuid, 'type' => 0, 'authType' => 2, 'key' => '2.new-send', 'deletionDate' => '2030-01-01T00:00:00Z', 'disabled' => false, 'name' => '2.ignored', 'text' => []]],
            ],
            'unlockMethodData' => ['unlockMethod' => 1, 'masterPasswordUnlockData' => ['salt' => 'owner@example.com', 'kdf' => ['kdfType' => 0, 'iterations' => 600000],
                'masterKeyWrappedUserKey' => '7.bmV3LWtleQ==', 'containedKeyId' => EncryptionFixtures::NEW_KEY_ID]],
            'newUserKeyId' => EncryptionFixtures::NEW_KEY_ID,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function cipherData(): array
    {
        return ['id' => $this->cipher->uuid, 'type' => 2, 'name' => '2.new-cipher', 'secureNote' => ['type' => 0], 'folderId' => $this->folder->uuid,
            'attachments2' => [Attachment::findByCipher($this->cipher->uuid)->firstOrFail()->id => ['fileName' => '2.new-file', 'key' => '2.new-attachment']]];
    }

    /**
     * An account with one of everything that holds or is encrypted by the user key.
     */
    private function createAccount(string $driver): void
    {
        $this->useDatabase($driver);
        $this->user = User::new('owner@example.com');
        $this->user->setPassword('client-hash', '2.user-key', resetSecurityStamp: false, allowNextRoute: null);
        $this->user->private_key = '2.private';
        $this->user->public_key = 'public-key';
        $this->user->save();
        $grantee = User::new('grantee@example.com');
        $grantee->public_key = 'grantee-public';
        $grantee->save();

        $this->folder = Folder::new($this->user->uuid, '2.folder');
        $this->folder->save();
        $this->cipher = Cipher::new(2, '2.cipher');
        $this->cipher->user_uuid = $this->user->uuid;
        $this->cipher->data = '{"type":0}';
        $this->cipher->save();
        Attachment::new(Attachment::generateId(), $this->cipher->uuid, '2.file', 10, '2.attachment')->save();
        $this->send = Send::new($this->user->uuid, Send::TYPE_TEXT, '2.send', '{}', '2.send-key', Dates::now()->modify('+1 day'));
        $this->send->save();
        $this->access = EmergencyAccess::new($this->user->uuid, 'grantee@example.com', EmergencyAccess::STATUS_CONFIRMED, EmergencyAccess::TYPE_VIEW, 7);
        $this->access->grantee_uuid = $grantee->uuid;
        $this->access->key_encrypted = '4.access';
        $this->access->save();
        // Without a key there is nothing to share again.
        EmergencyAccess::new($this->user->uuid, 'other@example.com', EmergencyAccess::STATUS_ACCEPTED, EmergencyAccess::TYPE_VIEW, 7)->save();

        $this->org = Organization::new('2.org', 'billing@example.com', '2.org-private', 'org-public');
        $this->org->save();
        $this->member = Membership::new($this->user->uuid, $this->org->uuid, null);
        $this->member->status = Membership::STATUS_CONFIRMED;
        $this->member->reset_password_key = '4.reset';
        $this->member->save();

        $this->trusted = Device::new(Random::uuid(), $this->user->uuid, 'trusted', 9);
        $this->trusted->save();
        DB::table('devices')->where('uuid', $this->trusted->uuid)->update(['encrypted_user_key' => '4.device-user', 'encrypted_public_key' => '2.device-public', 'encrypted_private_key' => '2.device-private']);
        $this->passkey = Random::uuid();
        $now = '2026-12-01 00:00:00.000000';
        DB::table('webauthn_credentials')->insert([
            ['uuid' => $this->passkey, 'user_uuid' => $this->user->uuid, 'name' => '2.passkey', 'credential_id' => 'one', 'credential' => '{}', 'supports_prf' => true,
                'encrypted_user_key' => '4.passkey-user', 'encrypted_public_key' => '2.passkey-public', 'encrypted_private_key' => '2.passkey-private', 'created_at' => $now, 'updated_at' => $now],
            // One that only logs in.
            ['uuid' => Random::uuid(), 'user_uuid' => $this->user->uuid, 'name' => '2.other', 'credential_id' => 'two', 'credential' => '{}', 'supports_prf' => true,
                'encrypted_user_key' => null, 'encrypted_public_key' => null, 'encrypted_private_key' => null, 'created_at' => $now, 'updated_at' => $now],
        ]);

        $this->device = Device::new(Random::uuid(), $this->user->uuid, 'cli', 25);
        $this->device->save();
        $jwt = $this->app->make(Jwt::class);
        $this->auth = ['Authorization' => 'Bearer '.LoginClaims::default($this->device, $this->user, AuthMethod::Password, 'cli', $jwt)->token($jwt)];
    }
}
