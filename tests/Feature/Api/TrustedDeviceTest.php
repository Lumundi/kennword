<?php

namespace Tests\Feature\Api;

use App\Auth\AuthMethod;
use App\Auth\Jwt;
use App\Auth\LoginClaims;
use App\Auth\UserDecryption;
use App\Config\Config;
use App\Models\Device;
use App\Models\Membership;
use App\Models\Organization;
use App\Models\SsoUser;
use App\Models\User;
use App\Support\Dates;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Attributes\Parity;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\TestCase;

/**
 * Trusted devices (src/api/core/accounts.rs, src/api/user_decryption.rs) and
 * what the API tells about devices.
 */
#[Parity('route:PUT /api/devices/{device_id}/keys')]
#[Parity('route:POST /api/devices/untrust')]
#[Parity('route:POST /api/devices/lost-trust')]
#[Parity('route:GET /api/devices*')]
#[Parity('table:devices')]
class TrustedDeviceTest extends TestCase
{
    use UsesVaultwardenDatabase;

    private const string DEVICE = '0b7f4e5c-1d2a-4b3c-8d9e-0f1a2b3c4d5e';

    private const string OTHER = '0d8f2c1e-3b4a-4c5d-9e6f-7a8b9c0d1e2f';

    private User $user;

    /**
     * @var array<string, string>
     */
    private array $session;

    /**
     * @var array{encryptedUserKey: string, encryptedPublicKey: string, encryptedPrivateKey: string}
     */
    private array $keys;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000'];
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->keys = ['encryptedUserKey' => '4.'.str_repeat('u', 50), 'encryptedPublicKey' => '2.'.str_repeat('p', 50), 'encryptedPrivateKey' => '2.x'];
    }

    #[DataProvider('drivers')]
    public function test_trusting_and_untrusting(string $driver): void
    {
        $this->start($driver);
        $untrusted = ['encryptedPublicKey' => null, 'encryptedUserKey' => null, 'isTrusted' => false];
        $device = Device::findByUuidAndUser(self::DEVICE, $this->user->uuid);
        $this->assertNotNull($device);
        $this->get('/api/devices/identifier/'.self::DEVICE, $this->session)->assertStatus(200)->assertExactJson(['creationDate' => Dates::format($device->created_at),
            'id' => self::DEVICE, 'identifier' => self::DEVICE, 'lastActivityDate' => Dates::format($device->updated_at), 'name' => 'firefox', 'object' => 'device', 'type' => 10, ...$untrusted]);

        // Each device only for itself, and with keys that can be some.
        $this->putJson('/api/devices/'.self::OTHER.'/keys', $this->keys, $this->session)->assertStatus(400)->assertJsonPath('message', 'No device found');
        $this->putJson('/api/devices/'.self::DEVICE.'/keys', $this->keys)->assertStatus(401);
        foreach (['encryptedUserKey' => 51, 'encryptedPublicKey' => 51, 'encryptedPrivateKey' => 2] as $field => $length) {
            $this->putJson('/api/devices/'.self::DEVICE.'/keys', [...$this->keys, $field => str_repeat('x', $length)], $this->session)->assertStatus(422);
            $this->putJson('/api/devices/'.self::DEVICE.'/keys', array_diff_key($this->keys, [$field => true]), $this->session)->assertStatus(422);
        }
        $this->assertFalse($this->device()->isTrusted());

        $trusted = ['encryptedPublicKey' => $this->keys['encryptedPublicKey'], 'encryptedUserKey' => $this->keys['encryptedUserKey'], 'isTrusted' => true];
        $response = $this->putJson('/api/devices/'.self::DEVICE.'/keys', $this->keys, $this->session)->assertStatus(200)->assertJson($trusted);
        $response->assertJsonMissing(['encryptedPrivateKey' => $this->keys['encryptedPrivateKey']])->assertJsonPath('lastActivityDate', Dates::format($this->device()->updated_at));
        $this->assertSame($this->keys['encryptedPrivateKey'], $this->device()->encrypted_private_key);
        $data = $this->get('/api/devices', $this->session)->assertStatus(200)->json('data');
        $this->assertIsArray($data);
        $listed = array_column($data, null, 'id');
        $this->assertSame(['creationDate', 'devicePendingAuthRequest', 'encryptedPublicKey', 'encryptedUserKey', 'id', 'identifier', 'isTrusted', 'lastActivityDate', 'name', 'object', 'type'],
            array_keys((array) $listed[self::DEVICE]));
        $this->assertSame([true, false], [data_get($listed, self::DEVICE.'.isTrusted'), data_get($listed, self::OTHER.'.isTrusted')]);

        // What the key rotation uses.
        $rotating = Device::findTrustedByUser($this->user->uuid);
        $this->assertSame([self::DEVICE], $rotating->pluck('uuid')->all());
        $this->assertSame([['encryptedPublicKey' => $this->keys['encryptedPublicKey'], 'encryptedUserKey' => $this->keys['encryptedUserKey'], 'id' => self::DEVICE, 'object' => 'trustedDeviceKeyData']],
            $rotating->map(static fn (Device $device): array => $device->toRotationKeyData())->all());
        $rotating->first()?->rotateTrustedKeys('4.new', '2.new');
        $this->assertSame(['4.new', '2.new', $this->keys['encryptedPrivateKey']], [$this->device()->encrypted_user_key, $this->device()->encrypted_public_key, $this->device()->encrypted_private_key]);

        // Another user's device stays trusted.
        $mallory = User::new('mallory@example.com');
        $mallory->save();
        $theirs = Device::new('aaaaaaaa-1d2a-4b3c-8d9e-0f1a2b3c4d5e', $mallory->uuid, 'chrome', 9);
        [$theirs->encrypted_user_key, $theirs->encrypted_public_key, $theirs->encrypted_private_key] = ['4.a', '2.b', '2.c'];
        $theirs->save();
        $this->postJson('/api/devices/untrust', ['devices' => [$theirs->uuid, 'unknown']], $this->session)->assertStatus(200)->assertContent('');
        $this->assertTrue(Device::findByUuid($theirs->uuid)?->isTrusted());
        $this->assertTrue($this->device()->isTrusted());
        $this->postJson('/api/devices/untrust', ['devices' => []], $this->session)->assertStatus(200);
        $this->postJson('/api/devices/untrust', [], $this->session)->assertStatus(422);
        $this->postJson('/api/devices/untrust', ['devices' => [self::DEVICE, self::OTHER]], $this->session)->assertStatus(200);
        $this->assertSame([null, null, null], [$this->device()->encrypted_user_key, $this->device()->encrypted_public_key, $this->device()->encrypted_private_key]);

        $this->putJson('/api/devices/'.self::DEVICE.'/keys', $this->keys, $this->session)->assertStatus(200);
        $this->post('/api/devices/lost-trust')->assertStatus(401);
        $this->post('/api/devices/lost-trust', [], $this->session)->assertStatus(200)->assertContent('');
        $this->assertFalse($this->device()->isTrusted());
        $this->post('/api/devices/lost-trust', [], $this->session)->assertStatus(200);
    }

    /**
     * New tokens for the devices leave their keys alone.
     */
    public function test_a_new_security_stamp_keeps_the_trust(): void
    {
        $this->start('sqlite');
        $this->putJson('/api/devices/'.self::DEVICE.'/keys', $this->keys, $this->session)->assertStatus(200);
        $this->user->resetSecurityStamp();
        $this->assertTrue($this->device()->isTrusted());
    }

    #[Parity('config:SSO_TRUSTED_DEVICE_ENCRYPTION')]
    public function test_the_option_for_trusted_devices(): void
    {
        $this->start('sqlite');
        $path = 'userDecryption.trustedDeviceOption';
        $sso = ['SSO_ENABLED' => 'true', 'SSO_AUTHORITY' => 'https://sso.example', 'SSO_CLIENT_ID' => 'id', 'SSO_CLIENT_SECRET' => 'secret'];
        $this->changeVaultwardenEnvironment(['SSO_TRUSTED_DEVICE_ENCRYPTION' => 'true']);
        $this->get('/api/sync', $this->session)->assertStatus(200)->assertJsonMissingPath($path);
        $this->changeVaultwardenEnvironment($sso);
        // Not for a user who never used SSO, unless everyone has to.
        $this->get('/api/sync', $this->session)->assertJsonMissingPath($path);
        $this->changeVaultwardenEnvironment(['SSO_ONLY' => 'true']);
        $this->get('/api/sync', $this->session)->assertJsonPath($path.'.hasLoginApprovingDevice', false);
        $this->changeVaultwardenEnvironment(['SSO_ONLY' => 'false']);
        SsoUser::new($this->user->uuid, 'https://sso.example/judy')->save();

        $option = ['hasAdminApproval' => false, 'hasLoginApprovingDevice' => false, 'hasManageResetPasswordPermission' => false, 'isTdeOffboarding' => false];
        $this->get('/api/sync', $this->session)->assertJsonPath($path, $option)->assertJsonPath('userDecryption.TrustedDeviceOption', $option);

        $this->putJson('/api/devices/'.self::DEVICE.'/keys', $this->keys, $this->session)->assertStatus(200);
        Device::new('bbbbbbbb-1d2a-4b3c-8d9e-0f1a2b3c4d5e', $this->user->uuid, 'phone', 0)->save();
        $org = Organization::new('2.org', 'billing@example.com', null, null);
        $org->save();
        $member = Membership::new($this->user->uuid, $org->uuid, null);
        $member->atype = Membership::TYPE_ADMIN;
        $member->status = Membership::STATUS_CONFIRMED;
        $member->save();
        $keys = ['EncryptedPrivateKey' => '2.x', 'EncryptedUserKey' => $this->keys['encryptedUserKey'], 'encryptedPrivateKey' => '2.x', 'encryptedUserKey' => $this->keys['encryptedUserKey']];
        $this->get('/api/sync', $this->session)->assertJsonPath($path, [...$keys, ...$option, 'hasLoginApprovingDevice' => true, 'hasManageResetPasswordPermission' => true]);

        // A password login does not offer it, nor anything without a master password.
        $config = $this->app->make(Config::class);
        $this->assertArrayNotHasKey('trustedDeviceOption', UserDecryption::forToken($this->user, $this->device(), withTrusted: false, config: $config));
        $this->assertArrayHasKey('trustedDeviceOption', UserDecryption::forToken($this->user, $this->device(), withTrusted: true, config: $config));
        $this->user->password_hash = '';
        $this->assertSame(['hasMasterPassword' => false, 'masterPasswordUnlock' => null, 'object' => 'userDecryptionOptions'],
            UserDecryption::forToken($this->user, $this->device(), withTrusted: true, config: $config));
    }

    public function test_key_ids_and_upgrade_tokens(): void
    {
        $this->start('sqlite');
        $this->user->key_id = 'key-id';
        $this->user->v2_upgrade_token = '{"wrappedUserKey1":"2.a","wrappedUserKey2":"7.b"}';
        $options = UserDecryption::forToken($this->user, $this->device(), withTrusted: false, config: $this->app->make(Config::class));
        $this->assertSame(['key-id', 'key-id', ['wrappedUserKey1' => '2.a', 'wrappedUserKey2' => '7.b']],
            [$options['userKeyId'], data_get($options, 'masterPasswordUnlock.containedKeyId'), $options['v2UpgradeToken']]);
    }

    public function test_approving_devices(): void
    {
        $approving = [];
        for ($type = 0; $type <= 27; $type++) {
            if (Device::new('id', 'user', 'name', $type)->canApproveTrustedLogin()) {
                $approving[] = $type;
            }
        }
        // Not the SDK, servers and the CLI; unknown types count as a browser.
        $this->assertSame([...range(0, 20), 26, 27], $approving);
        $this->assertTrue(Device::new('id', 'user', 'name', 15)->isMobile());
    }

    private function start(string $driver): void
    {
        $this->useDatabase($driver);
        $this->user = User::new('judy@example.com', 'Judy');
        $this->user->setPassword('client-hash', 'user-key', resetSecurityStamp: false, allowNextRoute: null);
        $this->user->save();
        $device = Device::new(self::DEVICE, $this->user->uuid, 'firefox', 10);
        $device->save();
        Device::new(self::OTHER, $this->user->uuid, 'cli', 25)->save();
        $jwt = $this->app->make(Jwt::class);
        $this->session = ['Authorization' => 'Bearer '.LoginClaims::default($device, $this->user, AuthMethod::Password, 'web', $jwt)->token($jwt)];
    }

    private function device(): Device
    {
        $device = Device::findByUuidAndUser(self::DEVICE, $this->user->uuid);
        $this->assertNotNull($device);

        return $device;
    }
}
