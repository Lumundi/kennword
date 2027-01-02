<?php

namespace Tests\Differential;

use Tests\Attributes\Parity;
use Tests\Support\EncryptionFixtures;
use Tests\Support\SoftwareAuthenticator;

/**
 * Logging in with a passkey (src/api/core/webauthn_login.rs) and trusted
 * devices, answered by a software authenticator for the servers' default
 * DOMAIN (http://localhost).
 */
class PasskeyTest extends DifferentialTestCase
{
    private const array PASSWORD = ['masterPasswordHash' => 'client-hash'];

    #[Parity('route:GET /api/webauthn')]
    #[Parity('route:POST /api/webauthn')]
    #[Parity('route:PUT /api/webauthn')]
    #[Parity('route:POST /api/webauthn/attestation-options')]
    #[Parity('route:POST /api/webauthn/assertion-options')]
    #[Parity('route:POST /api/webauthn/{id}/delete')]
    #[Parity('route:GET /identity/accounts/webauthn/assertion-options')]
    public function test_passkeys(): void
    {
        $this->assertSameFlows(function (Server $server): array {
            [$auth] = CipherTest::session($server, 'passkey@example.com');
            $steps = [];

            $steps['options with a wrong password'] = $server->json('POST', '/api/webauthn/attestation-options', ['masterPasswordHash' => 'wrong'], $auth);
            $steps['options without password'] = $server->json('POST', '/api/webauthn/attestation-options', [], $auth);
            $steps['options without session'] = $server->json('POST', '/api/webauthn/attestation-options', self::PASSWORD, ['Accept' => 'application/json']);
            $steps['options'] = $creation = $server->json('POST', '/api/webauthn/attestation-options', self::PASSWORD, $auth);
            $passkey = SoftwareAuthenticator::passkey();
            $options = TwoFactorTest::options($creation);
            $steps['create without name'] = self::create($server, $auth, $creation, $passkey, ['name' => ' ']);
            $steps['create with a long name'] = self::create($server, $auth, $creation, $passkey, ['name' => str_repeat('😀', 26)]);
            $steps['create with a bad user key'] = self::create($server, $auth, $creation, $passkey, ['encryptedUserKey' => self::symmetric('user')]);
            $steps['create with a bad public key'] = self::create($server, $auth, $creation, $passkey, ['encryptedPublicKey' => self::rsa('public')]);
            $steps['create with a bad private key'] = self::create($server, $auth, $creation, $passkey, ['encryptedPrivateKey' => '2.YQ==|YQ==|YQ==']);
            $steps['create with a bad token'] = self::create($server, $auth, $creation, $passkey, ['token' => 'nope']);
            $steps['create with a login token'] = self::create($server, $auth, $creation, $passkey, ['token' => self::request($server)->jsonString('token')]);
            $steps['create from another origin'] = self::create($server, $auth, $creation, $passkey, ['deviceResponse' => $passkey->register($options, origin: 'https://evil.example')]);
            $steps['create in a frame'] = self::create($server, $auth, $creation, $passkey, ['deviceResponse' => $passkey->register($options, crossOrigin: true)]);
            $steps['create without user verification'] = self::create($server, $auth, $creation, $passkey, ['deviceResponse' => (new SoftwareAuthenticator)->register($options)]);
            $steps['create with other base64'] = self::create($server, $auth, $creation, $passkey, ['deviceResponse' => [...$passkey->register($options), 'rawId' => '+/+/']]);
            $steps['create without data'] = $server->json('POST', '/api/webauthn', ['name' => 'Key'], $auth);
            $steps['create'] = $created = self::create($server, $auth, $creation, $passkey);
            $steps['create again'] = self::create($server, $auth, $creation, $passkey);
            $steps['options with one to exclude'] = $server->json('POST', '/api/webauthn/attestation-options', self::PASSWORD, $auth);
            $steps['list'] = $server->send('GET', '/api/webauthn', $auth);

            $steps['login options'] = self::request($server);
            $steps['login'] = self::login($server, $passkey);
            $steps['login from the extension'] = self::login($server, $passkey, origin: 'chrome-extension://nngceckbapebfimnlniiiahkandclblb');
            $steps['login in a frame'] = self::login($server, $passkey, crossOrigin: true);
            $steps['login from an unknown extension'] = self::login($server, $passkey, origin: 'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
            $steps['login from another origin'] = self::login($server, $passkey, origin: 'https://evil.example');
            $steps['login with a tampered signature'] = self::login($server, $passkey, tamper: true);
            $steps['login with an old counter'] = self::login($server, $passkey, counter: 1);
            $passkey->counter = 100;
            $steps['login with an unknown passkey'] = self::login($server, SoftwareAuthenticator::passkey());
            $unverified = clone $passkey;
            $unverified->userVerification = false;
            $steps['login without user verification'] = self::login($server, $unverified);
            $synced = clone $passkey;
            $synced->backupEligible = true;
            $steps['login with changed backup eligibility'] = self::login($server, $synced);

            $fields = self::fields(self::request($server), $passkey);
            $steps['login without client version'] = $server->form('/identity/connect/token', $fields, ['Bitwarden-Client-Version' => '']);
            $steps['login after a refused client'] = $server->form('/identity/connect/token', $fields);
            $fields = self::fields(self::request($server), $passkey);
            $steps['login with device'] = $login = $server->form('/identity/connect/token', $fields);
            $steps['login replayed'] = $server->form('/identity/connect/token', $fields);
            $steps['refresh'] = $server->form('/identity/connect/token', ['grant_type' => 'refresh_token', 'client_id' => 'web', 'refresh_token' => $login->jsonString('refresh_token')]);
            $steps['login with another scope'] = $server->form('/identity/connect/token', [...$fields, 'scope' => 'api']);
            $steps['login with a bad token'] = $server->form('/identity/connect/token', [...$fields, 'token' => 'nope']);
            $steps['login without assertion'] = $server->form('/identity/connect/token', [...self::fields(self::request($server), $passkey), 'device_response' => 'nope']);
            foreach (['client_id', 'token', 'device_response', 'scope', 'device_identifier', 'device_name', 'device_type'] as $field) {
                $steps["login without {$field}"] = $server->form('/identity/connect/token', array_diff_key($fields, [$field => true]));
            }
            $steps['sync'] = $server->send('GET', '/api/sync?excludeDomains=true', $auth);

            // Vault unlock for a passkey that only supports it.
            $second = SoftwareAuthenticator::passkey();
            $creation = $server->json('POST', '/api/webauthn/attestation-options', self::PASSWORD, $auth);
            $steps['create without keys'] = self::create($server, $auth, $creation, $second, ['encryptedUserKey' => null, 'encryptedPublicKey' => null, 'encryptedPrivateKey' => null]);
            $steps['login without keys'] = self::login($server, $second);
            $steps['update options with a wrong password'] = $server->json('POST', '/api/webauthn/assertion-options', ['masterPasswordHash' => 'wrong'], $auth);
            $steps['update options'] = $update = $server->json('POST', '/api/webauthn/assertion-options', self::PASSWORD, $auth);
            $assertion = json_decode($second->assert(TwoFactorTest::options($update)));
            $data = ['deviceResponse' => $assertion, 'token' => $update->jsonString('token'), 'encryptedUserKey' => self::rsa('user'),
                'encryptedPublicKey' => self::symmetric('public'), 'encryptedPrivateKey' => self::symmetric('private')];
            $steps['update with a bad key'] = $server->json('PUT', '/api/webauthn', [...$data, 'encryptedUserKey' => '2.x'], $auth);
            $steps['update with a login token'] = $server->json('PUT', '/api/webauthn', [...$data, 'token' => self::request($server)->jsonString('token')], $auth);
            $steps['update'] = $server->json('PUT', '/api/webauthn', $data, $auth);
            $steps['update again'] = $server->json('PUT', '/api/webauthn', $data, $auth);
            $steps['list after the update'] = $server->send('GET', '/api/webauthn', $auth);

            $plain = SoftwareAuthenticator::passkey(prf: false);
            $creation = $server->json('POST', '/api/webauthn/attestation-options', self::PASSWORD, $auth);
            $steps['create without PRF'] = self::create($server, $auth, $creation, $plain, ['supportsPrf' => false]);
            $update = $server->json('POST', '/api/webauthn/assertion-options', self::PASSWORD, $auth);
            $steps['update without PRF'] = $server->json('PUT', '/api/webauthn', [...$data, 'token' => $update->jsonString('token'),
                'deviceResponse' => json_decode($plain->assert(TwoFactorTest::options($update)))], $auth);

            $id = $created->jsonString('id');
            $steps['delete with a wrong password'] = $server->json('POST', "/api/webauthn/{$id}/delete", ['masterPasswordHash' => 'wrong'], $auth);
            $steps['delete an unknown one'] = $server->json('POST', '/api/webauthn/00000000-0000-4000-8000-000000000000/delete', self::PASSWORD, $auth);
            $steps['delete without id'] = $server->json('POST', '/api/webauthn/nope/delete', self::PASSWORD, $auth);
            $steps['delete'] = $server->json('POST', "/api/webauthn/{$id}/delete", self::PASSWORD, $auth);
            $steps['login with a deleted passkey'] = self::login($server, $passkey);

            return $steps;
        });
    }

    #[Parity('route:PUT /api/devices/{device_id}/keys')]
    #[Parity('route:POST /api/devices/untrust')]
    #[Parity('route:POST /api/devices/lost-trust')]
    public function test_trusted_devices(): void
    {
        $this->assertSameFlows(function (Server $server): array {
            [$auth] = CipherTest::session($server, 'trusted-device@example.com');
            $path = '/api/devices/'.LoginTest::DEVICE.'/keys';
            $keys = ['encryptedUserKey' => '4.'.str_repeat('u', 50), 'encryptedPublicKey' => '2.'.str_repeat('p', 50), 'encryptedPrivateKey' => '2.x'];
            $steps = [];

            $steps['keys of another device'] = $server->json('PUT', '/api/devices/nope/keys', $keys, $auth);
            // The message quotes Rust's Debug format.
            $steps['short keys'] = $server->json('PUT', $path, [...$keys, 'encryptedUserKey' => str_repeat('x', 51)], $auth)->withBody('');
            $steps['missing keys'] = $server->json('PUT', $path, [], $auth);
            $steps['keys without session'] = $server->json('PUT', $path, $keys, ['Accept' => 'application/json']);
            $steps['keys'] = $server->json('PUT', $path, $keys, $auth);
            $steps['devices'] = $server->send('GET', '/api/devices', $auth);
            $steps['sync'] = $server->send('GET', '/api/sync?excludeDomains=true', $auth);
            $steps['untrust an unknown device'] = $server->json('POST', '/api/devices/untrust', ['devices' => ['nope']], $auth);
            $steps['untrust without devices'] = $server->json('POST', '/api/devices/untrust', [], $auth);
            $steps['untrust'] = $server->json('POST', '/api/devices/untrust', ['devices' => [LoginTest::DEVICE]], $auth);
            $steps['device'] = $server->send('GET', '/api/devices/identifier/'.LoginTest::DEVICE, $auth);
            $steps['keys again'] = $server->json('PUT', $path, ['EncryptedUserKey' => $keys['encryptedUserKey'], 'EncryptedPublicKey' => $keys['encryptedPublicKey'],
                'EncryptedPrivateKey' => $keys['encryptedPrivateKey']], $auth);
            $steps['lost trust'] = $server->send('POST', '/api/devices/lost-trust', $auth);
            $steps['devices at last'] = $server->send('GET', '/api/devices', $auth);

            return $steps;
        });
    }

    /**
     * Both rotations of the user key need the keys of every passkey and
     * device that unlocks the vault.
     */
    #[Parity('route:GET /api/accounts/key-management/key-rotation-data')]
    #[Parity('route:POST /api/accounts/key-management/rotate-user-keys')]
    #[Parity('route:POST /api/accounts/key-management/rotate-user-account-keys')]
    public function test_key_rotation(): void
    {
        $this->assertSameFlows(function (Server $server): array {
            $email = 'passkey-rotation@example.com';
            [$auth] = CipherTest::session($server, $email);
            $passkey = SoftwareAuthenticator::passkey();
            $id = self::create($server, $auth, $server->json('POST', '/api/webauthn/attestation-options', self::PASSWORD, $auth), $passkey)->jsonString('id');
            $server->json('PUT', '/api/devices/'.LoginTest::DEVICE.'/keys', ['encryptedUserKey' => '4.'.str_repeat('u', 50), 'encryptedPublicKey' => '2.'.str_repeat('p', 50), 'encryptedPrivateKey' => '2.x'], $auth);
            $unlock = ['emergencyAccessUnlockData' => [], 'organizationAccountRecoveryUnlockData' => [],
                'passkeyUnlockData' => [['id' => $id, 'encryptedUserKey' => self::rsa('rotated'), 'encryptedPublicKey' => self::symmetric('rotated')]],
                'deviceKeyUnlockData' => [['deviceId' => LoginTest::DEVICE, 'encryptedUserKey' => '4.rotated', 'encryptedPublicKey' => '2.rotated']]];
            $nothing = ['ciphers' => [], 'folders' => [], 'sends' => []];
            $withPassword = static fn (array $unlock): array => ['accountData' => $nothing, 'oldMasterKeyAuthenticationHash' => 'client-hash',
                'accountKeys' => ['userKeyEncryptedAccountPrivateKey' => '2.rotated', 'accountPublicKey' => 'public-key'],
                'accountUnlockData' => [...$unlock, 'masterPasswordUnlockData' => ['kdfType' => 0, 'kdfIterations' => 600000, 'email' => $email,
                    'masterKeyAuthenticationHash' => 'rotated-hash', 'masterKeyEncryptedUserKey' => '2.rotated']]];
            $withoutPassword = static fn (array $unlock): array => ['accountData' => $nothing, 'wrappedAccountCryptographicState' => EncryptionFixtures::v2Keys(), 'unlockData' => $unlock,
                'unlockMethodData' => ['unlockMethod' => 1, 'masterPasswordUnlockData' => ['salt' => $email, 'kdf' => ['kdfType' => 0, 'iterations' => 600000], 'masterKeyWrappedUserKey' => '7.a2V5']]];
            $steps = [];

            $steps['rotation data'] = $server->send('GET', '/api/accounts/key-management/key-rotation-data', $auth);
            foreach (['rotate-user-account-keys' => $withPassword, 'rotate-user-keys' => $withoutPassword] as $route => $body) {
                foreach ([
                    'without the passkey' => ['passkeyUnlockData' => []],
                    'without the device' => ['deviceKeyUnlockData' => []],
                    'without a key for the passkey' => ['passkeyUnlockData' => [['id' => $id, 'encryptedUserKey' => self::rsa('rotated')]]],
                    'with a bad key for the passkey' => ['passkeyUnlockData' => [['id' => $id, 'encryptedUserKey' => '2.x', 'encryptedPublicKey' => self::symmetric('rotated')]]],
                ] as $name => $change) {
                    $steps["{$route} {$name}"] = $server->json('POST', "/api/accounts/key-management/{$route}", $body([...$unlock, ...$change]), $auth);
                }
            }
            $steps['rotation data unchanged'] = $server->send('GET', '/api/accounts/key-management/key-rotation-data', $auth);

            $steps['rotation without a new password'] = $server->json('POST', '/api/accounts/key-management/rotate-user-keys', $withoutPassword($unlock), $auth);
            $steps['rotation data afterwards'] = $server->send('GET', '/api/accounts/key-management/key-rotation-data', $auth);
            $steps['passkey login afterwards'] = self::login($server, $passkey);
            $steps['devices afterwards'] = $server->send('GET', '/api/devices', $auth);

            return $steps;
        });
    }

    /**
     * POST /api/webauthn with a passkey that unlocks the vault.
     *
     * @param  array<string, string>  $auth
     * @param  array<string, mixed>  $changes
     */
    public static function create(Server $server, array $auth, Exchange $creation, SoftwareAuthenticator $passkey, array $changes = []): Exchange
    {
        return $server->json('POST', '/api/webauthn', ['deviceResponse' => $passkey->register(TwoFactorTest::options($creation)), 'name' => 'Passkey', 'token' => $creation->jsonString('token'),
            'supportsPrf' => true, 'encryptedUserKey' => self::rsa('user'), 'encryptedPublicKey' => self::symmetric('public'), 'encryptedPrivateKey' => self::symmetric('private'), ...$changes], $auth);
    }

    public static function login(Server $server, SoftwareAuthenticator $passkey, ?string $origin = null, bool $tamper = false, ?int $counter = null, bool $crossOrigin = false): Exchange
    {
        $request = self::request($server);

        return $server->form('/identity/connect/token', [...self::fields($request, $passkey), 'device_response' => $passkey->assert(TwoFactorTest::options($request),
            origin: $origin, tamper: $tamper, counter: $counter, crossOrigin: $crossOrigin)]);
    }

    private static function request(Server $server): Exchange
    {
        return $server->send('GET', '/identity/accounts/webauthn/assertion-options');
    }

    /**
     * @return array<string, string>
     */
    private static function fields(Exchange $request, SoftwareAuthenticator $passkey): array
    {
        return ['grant_type' => 'webauthn', 'token' => $request->jsonString('token'), 'device_response' => $passkey->assert(TwoFactorTest::options($request)),
            'scope' => 'api offline_access', 'client_id' => 'web', 'device_identifier' => LoginTest::DEVICE, 'device_name' => 'linux', 'device_type' => '25'];
    }

    private static function rsa(string $text): string
    {
        return '4.'.base64_encode($text);
    }

    private static function symmetric(string $text): string
    {
        return '2.'.base64_encode(str_repeat('i', 16)).'|'.base64_encode($text).'|'.base64_encode(str_repeat('m', 32));
    }
}
