<?php

namespace Tests\Feature\Api;

use App\Auth\AuthMethod;
use App\Auth\Jwt;
use App\Auth\JwtIssuer;
use App\Auth\LoginClaims;
use App\Auth\PasskeyLogin;
use App\Auth\Webauthn\Credential;
use App\Http\ApiError;
use App\Mail\Transport;
use App\Models\Device;
use App\Models\Event;
use App\Models\Membership;
use App\Models\Organization;
use App\Models\OrgPolicy;
use App\Models\TwoFactor;
use App\Models\User;
use App\Models\WebauthnCredential;
use App\Support\Random;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Response;
use Tests\Attributes\Parity;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\Fakes\MailTransportFake;
use Tests\Support\SoftwareAuthenticator;
use Tests\TestCase;

/**
 * Logging in with a passkey (src/api/core/webauthn_login.rs and the webauthn
 * grant of src/api/identity.rs), with a software authenticator.
 */
#[Parity('route:GET /api/webauthn')]
#[Parity('route:POST /api/webauthn')]
#[Parity('route:PUT /api/webauthn')]
#[Parity('route:POST /api/webauthn/*')]
#[Parity('route:GET /identity/accounts/webauthn/assertion-options')]
#[Parity('route:POST /identity/connect/token')]
#[Parity('table:webauthn_credentials')]
class PasskeyLoginTest extends TestCase
{
    use UsesVaultwardenDatabase;

    private const string DEVICE = '0b7f4e5c-1d2a-4b3c-8d9e-0f1a2b3c4d5e';

    private const string EXTENSION = 'chrome-extension://nngceckbapebfimnlniiiahkandclblb';

    private const string BAD_TOKEN = 'The token associated with your request is invalid or has expired. A valid token is required to continue.';

    private const string NOT_REGISTERED = 'Unable to complete WebAuthn registration.';

    private User $user;

    /**
     * @var array<string, string>
     */
    private array $session;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000', 'LOGIN_RATELIMIT_MAX_BURST' => '100', 'UNAUTHENTICATED_RATELIMIT_MAX_BURST' => '100'];
    }

    #[DataProvider('drivers')]
    public function test_registration_and_login(string $driver): void
    {
        $this->useDatabase($driver);
        [$this->user, $this->session] = $this->account('judy@example.com');

        $this->get('/api/webauthn')->assertStatus(401);
        $this->get('/api/webauthn', $this->session)->assertExactJson(['object' => 'list', 'data' => [], 'continuationToken' => null]);
        $this->postJson('/api/webauthn/attestation-options', ['masterPasswordHash' => 'wrong'], $this->session)->assertStatus(400)->assertJsonPath('message', 'Invalid password');

        $creation = $this->creation();
        $this->assertSame(['object', 'options', 'token'], array_keys($creation));
        $this->assertSame('webauthnCredentialCreateOptions', $creation['object']);
        $options = $this->arrayOf($creation['options']);
        $this->assertSame(['attestation', 'authenticatorSelection', 'challenge', 'excludeCredentials', 'extensions', 'pubKeyCredParams', 'rp', 'timeout', 'user'], array_keys($options));
        $this->assertSame([['requireResidentKey' => true, 'residentKey' => 'required', 'userVerification' => 'required'], null, []],
            [$options['authenticatorSelection'], $options['extensions'], $options['excludeCredentials']]);

        $passkey = SoftwareAuthenticator::passkey();
        $created = $this->create($creation, $passkey, prf: true)->assertStatus(200);
        $id = $this->stringOf($created->json('id'));
        $entry = ['encryptedPublicKey' => self::symmetric('public'), 'encryptedUserKey' => self::rsa('user'), 'id' => $id, 'name' => 'Key', 'object' => 'webauthnCredential', 'prfStatus' => 0];
        $created->assertExactJson($entry);
        $this->get('/api/webauthn', $this->session)->assertJsonPath('data', [$entry]);

        // What Vaultwarden reads: a webauthn-rs Passkey.
        $stored = $this->stored();
        $this->assertSame(SoftwareAuthenticator::base64($passkey->credentialId), $stored->credential_id);
        $record = $this->arrayOf(json_decode($stored->credential, true));
        $this->assertSame(['cred'], array_keys($record));
        $this->assertSame([$stored->credential_id, true, 'required', 0, 'none', ['cred_protect' => 'Ignored', 'hmac_create_secret' => ['Unsolicited' => true], 'appid' => 'NotRequested', 'cred_props' => 'Ignored']],
            [data_get($record, 'cred.cred_id'), data_get($record, 'cred.user_verified'), data_get($record, 'cred.registration_policy'), data_get($record, 'cred.counter'),
                data_get($record, 'cred.attestation_format'), data_get($record, 'cred.extensions')]);
        $this->assertNull($stored->last_challenge_issued_at);

        // The next one leaves out the first.
        $this->assertSame([['id' => $stored->credential_id, 'type' => 'public-key']], data_get($this->creation(), 'options.excludeCredentials'));

        $request = $this->request();
        $this->assertSame(['object', 'options', 'token'], array_keys($request));
        $options = $this->arrayOf($request['options']);
        $this->assertSame(['allowCredentials', 'challenge', 'extensions', 'rpId', 'timeout', 'userVerification'], array_keys($options));
        $this->assertSame(['webAuthnLoginAssertionOptions', [], null, 'localhost', 60000, 'required'],
            [$request['object'], $options['allowCredentials'], $options['extensions'], $options['rpId'], $options['timeout'], $options['userVerification']]);

        $login = $this->login($request, $passkey)->assertStatus(200)->assertJsonPath('Key', 'user-key')->assertJsonPath('scope', 'api offline_access');
        $login->assertJsonPath('UserDecryptionOptions.WebAuthnPrfOption', ['CredentialId' => $stored->credential_id, 'EncryptedPrivateKey' => self::symmetric('private'),
            'EncryptedUserKey' => self::rsa('user'), 'Transports' => []]);
        $syncOption = [['credentialId' => $stored->credential_id, 'encryptedPrivateKey' => self::symmetric('private'), 'encryptedUserKey' => self::rsa('user'), 'transports' => []]];
        $login->assertJsonPath('UserDecryptionOptions.webAuthnPrfOptions', $syncOption);
        $this->get('/api/sync', $this->session)->assertJsonPath('userDecryption.webAuthnPrfOptions', $syncOption);
        $this->assertSame([1, 'webauthn'], [data_get(json_decode($this->stored()->credential, true), 'cred.counter'),
            $this->app->make(Jwt::class)->decode($this->stringOf($login->json('refresh_token')), JwtIssuer::Login)['sub']]);

        // The session goes on like any other.
        $this->form(['grant_type' => 'refresh_token', 'refresh_token' => $this->stringOf($login->json('refresh_token')), 'client_id' => 'web'])
            ->assertStatus(200)->assertJsonPath('scope', 'api offline_access');

        // Removing it needs the password and the owner.
        [, $other] = $this->account('mallory@example.com');
        $this->postJson("/api/webauthn/{$id}/delete", ['masterPasswordHash' => 'client-hash'], $other)->assertStatus(404)->assertJsonPath('message', 'Credential not found.');
        $this->postJson("/api/webauthn/{$id}/delete", ['masterPasswordHash' => 'wrong'], $this->session)->assertStatus(400);
        $this->postJson('/api/webauthn/nope/delete', ['masterPasswordHash' => 'client-hash'], $this->session)->assertStatus(422);
        $request = $this->request();
        $this->postJson("/api/webauthn/{$id}/delete", ['masterPasswordHash' => 'client-hash'], $this->session)->assertStatus(200)->assertContent('');
        $this->login($request, $passkey)->assertStatus(400)->assertJsonPath('message', 'Invalid credential');
    }

    #[DataProvider('drivers')]
    public function test_an_assertion_works_once(string $driver): void
    {
        $this->useDatabase($driver);
        [$this->user, $this->session] = $this->account('judy@example.com');
        // Synced passkeys always count 0, so the counter does not stop a replay.
        $passkey = $this->registered();
        $older = $this->request();
        usleep(2_000);
        $request = $this->request();
        $assertion = $passkey->assert($this->arrayOf($request['options']), counter: 0);

        $this->form($this->loginFields($request, $assertion))->assertStatus(200);
        $this->form($this->loginFields($request, $assertion))->assertStatus(400)->assertJsonPath('message', 'Invalid credential');
        // Another answer to the same challenge, and to one issued before it.
        $this->form($this->loginFields($request, $passkey->assert($this->arrayOf($request['options']), counter: 0)))->assertStatus(400);
        $this->form($this->loginFields($older, $passkey->assert($this->arrayOf($older['options']), counter: 0)))->assertStatus(400);
        usleep(2_000);
        $this->login($this->request(), $passkey)->assertStatus(200);

        // A rotation in between leaves the challenge and the counter alone.
        $stored = $this->stored();
        $this->assertTrue($stored->useChallenge(PHP_INT_MAX - 1, $stored->passkey()));
        $stored->rotateKeys(self::rsa('new'), self::symmetric('new'));
        $rotated = $this->stored();
        $this->assertSame([self::rsa('new'), self::symmetric('new'), self::symmetric('private'), PHP_INT_MAX - 1, $stored->credential],
            [$rotated->encrypted_user_key, $rotated->encrypted_public_key, $rotated->encrypted_private_key, $rotated->last_challenge_issued_at, $rotated->credential]);
        $this->assertFalse($rotated->useChallenge(PHP_INT_MAX - 1, $rotated->passkey()));
        $this->assertTrue($rotated->useChallenge(PHP_INT_MAX, $rotated->passkey()));
    }

    public function test_keys_on_p384(): void
    {
        $this->start();
        $passkey = SoftwareAuthenticator::passkey(key: SoftwareAuthenticator::ecKey('secp384r1'));
        $this->create($this->creation(), $passkey)->assertStatus(200);
        $record = json_decode($this->stored()->credential, true);
        $this->assertSame(['ES384', 'SECP384R1'], [data_get($record, 'cred.cred.type_'), data_get($record, 'cred.cred.key.EC_EC2.curve')]);

        $this->login($this->request(), $passkey)->assertStatus(200);

        // Another key of the same kind does not sign for it.
        $forged = SoftwareAuthenticator::passkey(credentialId: $passkey->credentialId, key: SoftwareAuthenticator::ecKey('secp384r1'));
        $forged->userHandle = $passkey->userHandle;
        $forged->counter = $passkey->counter;
        $this->login($this->request(), $forged)->assertStatus(400)->assertJsonPath('message', 'Invalid credential');
    }

    public function test_unsound_assertions_all_read_the_same(): void
    {
        $this->start();
        $passkey = $this->registered();
        $stranger = SoftwareAuthenticator::passkey();
        $unverified = clone $passkey;
        $unverified->userVerification = false;
        $synced = clone $passkey;
        $synced->backupEligible = true;
        $nameless = clone $passkey;
        $nameless->userHandle = null;
        $unknownUser = clone $passkey;
        $unknownUser->userHandle = random_bytes(16);
        $unknownKey = clone $stranger;
        $unknownKey->userHandle = $passkey->userHandle;
        $forged = new SoftwareAuthenticator(credentialId: $passkey->credentialId);
        $forged->userVerification = true;
        $forged->userHandle = $passkey->userHandle;
        // Another account's passkey does not log in as this one.
        [$otherUser] = $this->account('mallory@example.com');
        $claimed = clone $passkey;
        $claimed->userHandle = (string) hex2bin(str_replace('-', '', $otherUser->uuid));

        $answers = [
            'user verification missing' => static fn (array $options): string => $unverified->assert($options),
            'backup eligibility changed' => static fn (array $options): string => $synced->assert($options),
            'no user' => static fn (array $options): string => $nameless->assert($options),
            'unknown user' => static fn (array $options): string => $unknownUser->assert($options),
            'unknown passkey' => static fn (array $options): string => $unknownKey->assert($options),
            'passkey of another user' => static fn (array $options): string => $claimed->assert($options),
            'another key' => static fn (array $options): string => $forged->assert($options),
            'tampered' => static fn (array $options): string => $passkey->assert($options, tamper: true),
            'another origin' => static fn (array $options): string => $passkey->assert($options, origin: 'https://evil.example'),
            'another port' => static fn (array $options): string => $passkey->assert($options, origin: 'http://localhost:8080'),
            'a subdomain' => static fn (array $options): string => $passkey->assert($options, origin: 'http://sub.localhost'),
            'an unknown extension' => static fn (array $options): string => $passkey->assert($options, origin: 'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
            'a path of an extension' => static fn (array $options): string => $passkey->assert($options, origin: self::EXTENSION.'/page'),
            'another rp' => static fn (array $options): string => $passkey->assert([...$options, 'rpId' => 'evil.example']),
            'the app id' => static fn (array $options): string => $passkey->assert($options, appid: 'http://localhost/app-id.json'),
            'another challenge' => static fn (array $options): string => $passkey->assert([...$options, 'challenge' => SoftwareAuthenticator::base64(random_bytes(32))]),
            'a registration' => static fn (array $options): string => $passkey->assert($options, type: 'webauthn.create'),
            'not json' => static fn (array $options): string => 'nope',
            'an empty object' => static fn (array $options): string => '{}',
            'a list' => static fn (array $options): string => '[]',
        ];
        foreach ($answers as $name => $answer) {
            $request = $this->request();
            $response = $this->form($this->loginFields($request, $answer($this->arrayOf($request['options']))));
            $this->assertSame([400, 'Invalid credential'], [$response->getStatusCode(), $response->json('message')], $name);
        }
        $this->assertNull($this->stored()->last_challenge_issued_at);

        $this->login($this->request(), $passkey, counter: 7)->assertStatus(200);
        usleep(2_000);
        // A counter that does not grow means a cloned key.
        $this->login($this->request(), $passkey, counter: 7)->assertStatus(400)->assertJsonPath('message', 'Invalid credential');
        $this->login($this->request(), $passkey, counter: 8)->assertStatus(200);
    }

    public function test_the_token_is_bound_to_its_step(): void
    {
        $this->start();
        $passkey = $this->registered();
        $request = $this->request();
        $options = $this->arrayOf($request['options']);
        $update = $this->arrayOf($this->postJson('/api/webauthn/assertion-options', ['masterPasswordHash' => 'client-hash'], $this->session)->assertStatus(200)->json());
        $creation = $this->creation();

        $jwt = $this->app->make(Jwt::class);
        $claims = $jwt->decode($this->stringOf($request['token']), JwtIssuer::Webauthn);
        $this->assertSame(['nbf', 'exp', 'iss', 'scope', 'sub', 'issued_at', 'state'], array_keys($claims));
        $this->assertIsInt($claims['nbf']);
        $this->assertSame([$claims['nbf'] + 17 * 60, 'Authentication', null], [$claims['exp'], $claims['scope'], $claims['sub']]);
        $this->assertSame([], data_get($claims, 'state.ast.credentials'));
        $registration = $jwt->decode($this->stringOf($creation['token']), JwtIssuer::Webauthn);
        $this->assertIsInt($registration['nbf']);
        $this->assertSame([$registration['nbf'] + 7 * 60, 'Registration', $this->user->uuid], [$registration['exp'], $registration['scope'], $registration['sub']]);

        $bad = [
            'nope', $update['token'], $creation['token'],
            $jwt->encode([...$claims, 'exp' => time() - 60]),
            $jwt->encode([...$claims, 'nbf' => time() + 600]),
            $jwt->encode([...$claims, 'iss' => $jwt->issuer(JwtIssuer::Login)]),
            $jwt->encode([...$claims, 'sub' => $this->user->uuid]),
            substr($this->stringOf($request['token']), 0, -4).'AAAA',
        ];
        foreach ($bad as $token) {
            $this->form($this->loginFields(['token' => $token], $passkey->assert($options)))->assertStatus(400)->assertJsonPath('message', self::BAD_TOKEN);
        }
        // A session token is none of a ceremony, nor the other way round.
        $this->get('/api/webauthn', ['Authorization' => 'Bearer '.$this->stringOf($request['token'])])->assertStatus(401);

        // A registration belongs to the user who started it.
        [, $other] = $this->account('mallory@example.com');
        $this->create($creation, SoftwareAuthenticator::passkey(), session: $other)->assertStatus(400)->assertJsonPath('message', self::BAD_TOKEN);
        $this->create([...$creation, 'token' => $request['token']], SoftwareAuthenticator::passkey())->assertStatus(400)->assertJsonPath('message', self::BAD_TOKEN);
    }

    public function test_refused_registrations(): void
    {
        $this->start();
        $creation = $this->creation();
        $options = $this->arrayOf($creation['options']);
        $passkey = SoftwareAuthenticator::passkey();

        foreach (['', "\u{2003} ", str_repeat('x', 51), str_repeat('😀', 26)] as $name) {
            $this->create($creation, $passkey, ['name' => $name])->assertStatus(400)
                ->assertJsonPath('message', 'The field Name must be a string with a maximum length of 50.');
        }
        $invalid = ['encryptedUserKey' => [self::symmetric('user'), '4.', '4.not-base64', '4.'.base64_encode(random_bytes(1600)), 'plain'],
            'encryptedPublicKey' => [self::rsa('public'), '2.YQ==|YQ==|YQ==', '7.', ''], 'encryptedPrivateKey' => [self::rsa('private'), '0.YQ==|YQ==']];
        foreach ($invalid as $field => $values) {
            foreach ($values as $value) {
                $this->create($creation, $passkey, [$field => $value])->assertStatus(400)
                    ->assertJsonPath('message', 'The field '.ucfirst($field).' is not a valid encrypted string.');
            }
        }

        $unverified = new SoftwareAuthenticator;
        $responses = [
            $unverified->register($options), $passkey->register($options, origin: 'https://evil.example'), $passkey->register($options, type: 'webauthn.get'),
            $passkey->register($options, crossOrigin: true), $passkey->register([...$options, 'rp' => ['id' => 'evil.example']]),
            $passkey->register([...$options, 'challenge' => SoftwareAuthenticator::base64(random_bytes(32))]),
        ];
        foreach ($responses as $response) {
            $this->create($creation, $passkey, ['deviceResponse' => $response])->assertStatus(400)->assertJsonPath('message', self::NOT_REGISTERED);
        }
        $response = $passkey->register($options);
        // webauthn-rs 0.6 takes no other base64 and no lists of bytes.
        foreach (['+/+/', [1, 2, 3], null, 'AA=AA'] as $rawId) {
            $this->create($creation, $passkey, ['deviceResponse' => [...$response, 'rawId' => $rawId]])->assertStatus(422);
        }
        $this->postJson('/api/webauthn', ['name' => 'Key'], $this->session)->assertStatus(422);
        $this->assertCount(0, WebauthnCredential::findByUser($this->user->uuid));

        // The same authenticator again, though its browser should have refused.
        $this->create($creation, $passkey, prf: false)->assertStatus(200)->assertJsonPath('prfStatus', 2);
        $this->create($creation, $passkey)->assertStatus(400)->assertJsonPath('message', self::NOT_REGISTERED);
        $this->create($this->creation(), $passkey)->assertStatus(400)->assertJsonPath('message', self::NOT_REGISTERED);

        // Five at most.
        for ($i = 2; $i <= 5; $i++) {
            $this->create($this->creation(), SoftwareAuthenticator::passkey(), ['encryptedUserKey' => null, 'name' => str_repeat('😀', 25)])->assertStatus(200)->assertJsonPath('prfStatus', 1);
        }
        $this->create($this->creation(), SoftwareAuthenticator::passkey())->assertStatus(400)->assertJsonPath('message', self::NOT_REGISTERED);
        $this->assertCount(5, WebauthnCredential::findByUser($this->user->uuid));
    }

    public function test_vault_unlock_for_an_existing_passkey(): void
    {
        $this->start();
        $passkey = SoftwareAuthenticator::passkey();
        $this->create($this->creation(), $passkey, ['encryptedUserKey' => null, 'encryptedPublicKey' => null, 'encryptedPrivateKey' => null])
            ->assertStatus(200)->assertJsonPath('prfStatus', 1);
        $this->login($this->request(), $passkey)->assertStatus(200)->assertJsonMissingPath('UserDecryptionOptions.WebAuthnPrfOption')
            ->assertJsonMissingPath('UserDecryptionOptions.webAuthnPrfOptions');
        usleep(2_000);

        $this->postJson('/api/webauthn/assertion-options', ['masterPasswordHash' => 'wrong'], $this->session)->assertStatus(400);
        $options = fn (): array => $this->arrayOf($this->postJson('/api/webauthn/assertion-options', ['masterPasswordHash' => 'client-hash'], $this->session)->assertStatus(200)->json());
        $put = fn (array $request, SoftwareAuthenticator $key, array $changes = [], ?array $session = null): TestResponse => $this->putJson('/api/webauthn', [
            'deviceResponse' => json_decode($key->assert($this->arrayOf($request['options'] ?? null))), 'token' => $request['token'] ?? null,
            'encryptedUserKey' => self::rsa('user'), 'encryptedPublicKey' => self::symmetric('public'), 'encryptedPrivateKey' => self::symmetric('private'), ...$changes,
        ], $session ?? $this->session);

        $request = $options();
        $put($request, $passkey, ['encryptedUserKey' => '2.wrong'])->assertStatus(400)->assertJsonPath('message', 'The field EncryptedUserKey is not a valid encrypted string.');
        $put($request, $passkey, ['encryptedPrivateKey' => null])->assertStatus(422);
        $put($request, $passkey, ['deviceResponse' => ['id' => 'x']])->assertStatus(422);
        $put([...$request, 'token' => $this->request()['token']], $passkey)->assertStatus(400)->assertJsonPath('message', self::BAD_TOKEN);

        // Neither another user's token nor another user's passkey.
        [$mallory, $session] = $this->account('mallory@example.com');
        $put($request, $passkey, session: $session)->assertStatus(400)->assertJsonPath('message', self::BAD_TOKEN);
        $theirs = SoftwareAuthenticator::passkey();
        $this->create($this->creation($session), $theirs, session: $session)->assertStatus(200);
        $put($options(), $theirs, ['encryptedUserKey' => self::rsa('stolen')])->assertStatus(400)->assertJsonPath('message', 'Unable to update credential.');
        $this->assertSame(self::rsa('user'), WebauthnCredential::findByUser($mallory->uuid)->first()?->encrypted_user_key);

        $request = $options();
        $put($request, $passkey)->assertStatus(200)->assertContent('');
        $this->get('/api/webauthn', $this->session)->assertJsonPath('data.0.prfStatus', 0);
        $put($request, $passkey)->assertStatus(400)->assertJsonPath('message', 'Invalid credential');
        usleep(2_000);
        $this->login($this->request(), $passkey)->assertStatus(200)->assertJsonPath('UserDecryptionOptions.WebAuthnPrfOption.EncryptedUserKey', self::rsa('user'));

        // A passkey without PRF cannot unlock the vault.
        $plain = SoftwareAuthenticator::passkey(prf: false);
        $this->create($this->creation(), $plain, prf: false)->assertStatus(200);
        $put($options(), $plain)->assertStatus(400)->assertJsonPath('message', 'Unable to update credential.');
    }

    #[Parity('config:PASSKEY_LOGIN_EXTRA_ORIGINS')]
    public function test_origins(): void
    {
        $this->start();
        $passkey = $this->registered();
        $this->login($this->request(), $passkey, origin: self::EXTENSION)->assertStatus(200);
        usleep(2_000);
        $this->login($this->request(), $passkey, origin: 'android:apk-key-hash:abc')->assertStatus(400);

        $this->changeVaultwardenEnvironment(['PASSKEY_LOGIN_EXTRA_ORIGINS' => ' chrome-extension://self-built/ , android:apk-key-hash:abc,https://vault.example']);
        foreach (['chrome-extension://self-built', 'android:apk-key-hash:abc', 'https://vault.example'] as $origin) {
            $this->login($this->request(), $passkey, origin: $origin)->assertStatus(200);
            usleep(2_000);
        }
        foreach (['android:apk-key-hash:abcd', 'android:apk-key-hash:ABC', 'chrome-extension://self-built.evil', 'http://vault.example', 'https://vault.example:444', 'null', 'data:x'] as $origin) {
            $this->login($this->request(), $passkey, origin: $origin)->assertStatus(400)->assertJsonPath('message', 'Invalid credential');
        }

        // They do not count for security keys as a second factor.
        $token = $this->postJson('/api/two-factor/get-webauthn', ['masterPasswordHash' => 'client-hash'], $this->session)->json('userVerificationToken');
        $challenge = $this->postJson('/api/two-factor/get-webauthn-challenge', ['userVerificationToken' => $token], $this->session)->json('options');
        $this->postJson('/api/two-factor/webauthn', ['id' => 1, 'name' => 'Key', 'userVerificationToken' => $token,
            'deviceResponse' => (new SoftwareAuthenticator)->register($this->arrayOf($challenge), origin: 'https://vault.example')], $this->session)->assertStatus(400);
    }

    public function test_refused_accounts_and_clients(): void
    {
        $this->start();
        $this->changeVaultwardenEnvironment(['ORG_EVENTS_ENABLED' => 'true']);
        $passkey = $this->registered();

        $this->login($this->request(), $passkey, server: ['HTTP_BITWARDEN_CLIENT_VERSION' => ''])->assertStatus(400)->assertJsonPath('error', 'version_header_missing');
        usleep(2_000);
        $this->user->private_key = '7.private';
        $this->user->security_version = 2;
        $this->user->save();
        $this->login($this->request(), $passkey, server: ['HTTP_BITWARDEN_CLIENT_VERSION' => '2026.10.0'])->assertStatus(400)->assertJsonPath('error', 'invalid_client_version');
        usleep(2_000);
        $this->user->enabled = false;
        $this->user->save();
        $this->login($this->request(), $passkey)->assertStatus(400)->assertJsonPath('message', 'This user has been disabled');
        // Only a sound assertion tells so.
        $this->login($this->request(), $passkey, origin: 'https://evil.example')->assertStatus(400)->assertJsonPath('message', 'Invalid credential');
        $this->assertNull(Device::findByUuidAndUser(self::DEVICE, $this->user->uuid));
        $this->assertSame(0, Event::query()->where('event_type', Event::USER_LOGGED_IN)->count());

        $fields = $this->loginFields($this->request(), '{}');
        foreach (['client_id' => 'client_id', 'token' => 'token', 'device_response' => 'deviceResponse', 'scope' => 'scope', 'device_identifier' => 'device_identifier',
            'device_name' => 'device_name', 'device_type' => 'device_type'] as $field => $name) {
            $this->form(array_diff_key($fields, [$field => true]))->assertStatus(400)->assertJsonPath('message', "{$name} cannot be blank");
        }
        $this->form([...$fields, 'scope' => 'api'])->assertStatus(400)->assertJsonPath('message', 'Scope (api) not supported');
        unset($fields['device_response']);
        $this->form([...$fields, 'deviceResponse' => '{}'])->assertStatus(400)->assertJsonPath('message', 'Invalid credential');
    }

    public function test_unverified_addresses(): void
    {
        $this->start();
        $passkey = $this->registered();
        $mails = new MailTransportFake;
        $this->app->instance(Transport::class, $mails);
        $this->changeVaultwardenEnvironment(['SMTP_HOST' => 'mail.example.com', 'SMTP_FROM' => 'vault@example.com', 'SIGNUPS_VERIFY' => 'true']);

        $this->login($this->request(), $passkey)->assertStatus(400)->assertJsonPath('message', 'Please verify your email before trying again.');
        $this->assertSame(['judy@example.com'], array_column($mails->sent, 'to'));
    }

    public function test_two_step_login(): void
    {
        $this->start();
        $passkey = $this->registered();
        $org = Organization::new('2.org', 'billing@example.com', null, null);
        $org->save();
        $member = Membership::new($this->user->uuid, $org->uuid, null);
        $member->atype = Membership::TYPE_USER;
        $member->status = Membership::STATUS_CONFIRMED;
        $member->save();
        OrgPolicy::new($org->uuid, OrgPolicy::TYPE_TWO_FACTOR_AUTHENTICATION, true, 'null')->save();
        $status = static fn (): ?int => Membership::findByUuid($member->uuid)?->status;

        // The passkey stands in for the second factor, so there is no prompt.
        TwoFactor::new($this->user->uuid, TwoFactor::TYPE_AUTHENTICATOR, 'JBSWY3DPEHPK3PXP')->save();
        $this->login($this->request(), $passkey)->assertStatus(200)->assertJsonMissingPath('TwoFactorToken');
        $this->assertSame(Membership::STATUS_CONFIRMED, $status());
        usleep(2_000);

        // Without one, an organization that requires it still revokes the member.
        TwoFactor::deleteAllByUser($this->user->uuid);
        $this->login($this->request(), $passkey)->assertStatus(200);
        $this->assertLessThan(0, $status());
    }

    public function test_sso_only_refuses_passkeys(): void
    {
        $this->start();
        $passkey = $this->registered();
        $request = $this->request();
        $creation = $this->creation();
        $refresh = $this->stringOf($this->login($this->request(), $passkey)->json('refresh_token'));
        $id = $this->stored()->uuid;

        $this->changeVaultwardenEnvironment(['SSO_ENABLED' => 'true', 'SSO_ONLY' => 'true', 'SSO_AUTHORITY' => 'https://sso.example', 'SSO_CLIENT_ID' => 'id', 'SSO_CLIENT_SECRET' => 'secret']);
        $this->get('/identity/accounts/webauthn/assertion-options')->assertStatus(400)->assertJsonPath('message', 'Passkey login is not available');
        $this->login($request, $passkey)->assertStatus(400)->assertJsonPath('message', 'SSO sign-in is required');
        $this->form(['grant_type' => 'refresh_token', 'refresh_token' => $refresh, 'client_id' => 'web'])->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
        $sso = 'Passkeys cannot be created for your account. SSO login is required.';
        $this->postJson('/api/webauthn/attestation-options', ['masterPasswordHash' => 'client-hash'], $this->session)->assertStatus(400)->assertJsonPath('message', $sso);
        $this->create($creation, SoftwareAuthenticator::passkey())->assertStatus(400)->assertJsonPath('message', $sso);

        // The ones there are can go.
        $this->get('/api/webauthn', $this->session)->assertJsonCount(1, 'data');
        $this->postJson("/api/webauthn/{$id}/delete", ['masterPasswordHash' => 'client-hash'], $this->session)->assertStatus(200);
    }

    public function test_domains_without_passkeys(): void
    {
        $this->changeVaultwardenEnvironment(['DOMAIN' => 'http://127.0.0.1']);
        $this->start();
        $this->get('/identity/accounts/webauthn/assertion-options')->assertStatus(400)->assertJsonPath('message', 'Passkey login is not available');
        $this->form($this->loginFields(['token' => 'x'], '{}'))->assertStatus(400)->assertJsonPath('message', 'Passkey login is not available');
        foreach (['attestation-options', 'assertion-options'] as $route) {
            $this->postJson("/api/webauthn/{$route}", ['masterPasswordHash' => 'client-hash'], $this->session)
                ->assertStatus(400)->assertJsonPath('message', 'Configured `DOMAIN` is not compatible with Webauthn');
        }
    }

    public function test_rate_limits(): void
    {
        $this->changeVaultwardenEnvironment(['LOGIN_RATELIMIT_MAX_BURST' => '2', 'UNAUTHENTICATED_RATELIMIT_MAX_BURST' => '2']);
        $this->start();
        $this->request();
        $this->request();
        $this->get('/identity/accounts/webauthn/assertion-options')->assertStatus(429);
        $fields = $this->loginFields(['token' => 'x'], '{}');
        $this->form($fields)->assertStatus(400);
        $this->form($fields)->assertStatus(400);
        $this->form($fields)->assertStatus(429);
    }

    /**
     * What the key rotation uses.
     */
    public function test_rotation_data(): void
    {
        $this->start();
        $this->registered();
        $this->create($this->creation(), SoftwareAuthenticator::passkey(), prf: false)->assertStatus(200);
        $uuid = $this->stored()->uuid;
        $this->assertSame([['encryptedPublicKey' => self::symmetric('public'), 'encryptedUserKey' => self::rsa('user'), 'id' => $uuid, 'object' => 'passkeyKeyData']],
            PasskeyLogin::rotationKeyData($this->user->uuid));

        $existing = WebauthnCredential::findByUser($this->user->uuid);
        $rotated = PasskeyLogin::validateRotation($existing, [['id' => $uuid, 'encryptedUserKey' => self::rsa('new'), 'encryptedPublicKey' => self::symmetric('new')]]);
        $this->assertCount(1, $rotated);
        $this->assertSame([$uuid, self::rsa('new'), self::symmetric('new')], [$rotated[0][0]->uuid, $rotated[0][1], $rotated[0][2]]);

        $refused = [
            'All existing webauthn prf keys must be included in the rotation.' => [],
            'WebAuthn prf keys must have user-key during rotation.' => [['id' => $uuid, 'encryptedUserKey' => null, 'encryptedPublicKey' => null]],
            'WebAuthn prf keys must have public-key during rotation.' => [['id' => $uuid, 'encryptedUserKey' => self::rsa('new'), 'encryptedPublicKey' => null]],
            'The field EncryptedUserKey is not a valid encrypted string.' => [['id' => $uuid, 'encryptedUserKey' => '2.x', 'encryptedPublicKey' => self::symmetric('new')]],
            'The field EncryptedPublicKey is not a valid encrypted string.' => [['id' => $uuid, 'encryptedUserKey' => self::rsa('new'), 'encryptedPublicKey' => '4.YQ==']],
        ];
        foreach ($refused as $message => $data) {
            try {
                PasskeyLogin::validateRotation($existing, $data);
                $this->fail($message);
            } catch (ApiError $error) {
                $this->assertSame($message, $error->getMessage());
            }
        }

        $this->user->deleteUser();
        $this->assertSame(0, WebauthnCredential::query()->count());
    }

    /**
     * The passkey of the tests of webauthn_credential.rs, whose key has lists of bytes.
     */
    public function test_vaultwardens_stored_form_is_read(): void
    {
        $json = '{"cred":{"cred_id":"dmF1bHR3YXJkZW4gdGVzdCBwYXNza2V5","cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":[194,126,127,109,252,23,131,21,252,6,223,99,44,254,140,27,230,17,94,5,133,28,104,41,144,69,171,149,161,26,200,243],"y":[143,123,183,156,24,178,21,248,117,159,162,69,171,52,188,252,26,59,6,47,103,92,19,58,117,103,249,0,219,8,95,196]}}},"counter":2,"user_verified":true,"backup_eligible":false,"backup_state":false,"registration_policy":"required","extensions":{"cred_protect":"NotRequested","hmac_create_secret":"NotRequested"},"attestation":{"data":"None","metadata":"None"},"attestation_format":"None"}}';
        $passkey = Credential::fromPasskey($json);
        $this->assertNotNull($passkey);
        $this->assertSame(['vaultwarden test passkey', 2, 'required'], [$passkey->credId, $passkey->counter, $passkey->registrationPolicy]);
        $written = $passkey->toPasskey();
        $this->assertSame($written, Credential::fromPasskey($written)?->toPasskey());
        $this->assertNull(Credential::fromPasskey('{}'));
        $this->assertNull(Credential::fromPasskey('nope'));
    }

    private function start(): void
    {
        $this->useDatabase('sqlite');
        [$this->user, $this->session] = $this->account('judy@example.com');
    }

    /**
     * @return array{User, array<string, string>}
     */
    private function account(string $email): array
    {
        $user = User::new($email, 'Judy');
        $user->setPassword('client-hash', 'user-key', resetSecurityStamp: false, allowNextRoute: null);
        $user->save();
        $device = Device::new(Random::uuid(), $user->uuid, 'cli', 25);
        $device->save();
        $jwt = $this->app->make(Jwt::class);

        return [$user, ['Authorization' => 'Bearer '.LoginClaims::default($device, $user, AuthMethod::Password, 'cli', $jwt)->token($jwt)]];
    }

    /**
     * @param  array<string, string>|null  $session
     * @return array<mixed>
     */
    private function creation(?array $session = null): array
    {
        return $this->arrayOf($this->postJson('/api/webauthn/attestation-options', ['masterPasswordHash' => 'client-hash'], $session ?? $this->session)->assertStatus(200)->json());
    }

    /**
     * @param  array<mixed>  $creation
     * @param  array<string, mixed>  $changes
     * @param  array<string, string>|null  $session
     * @return TestResponse<Response>
     */
    private function create(array $creation, SoftwareAuthenticator $passkey, array $changes = [], bool $prf = true, ?array $session = null): TestResponse
    {
        return $this->postJson('/api/webauthn', ['deviceResponse' => $passkey->register($this->arrayOf($creation['options'] ?? null)), 'name' => 'Key', 'token' => $creation['token'] ?? null,
            'supportsPrf' => $prf, 'encryptedUserKey' => self::rsa('user'), 'encryptedPublicKey' => self::symmetric('public'), 'encryptedPrivateKey' => self::symmetric('private'), ...$changes],
            $session ?? $this->session);
    }

    private function registered(): SoftwareAuthenticator
    {
        $passkey = SoftwareAuthenticator::passkey();
        $this->create($this->creation(), $passkey)->assertStatus(200);

        return $passkey;
    }

    /**
     * @return array<mixed>
     */
    private function request(): array
    {
        return $this->arrayOf($this->get('/identity/accounts/webauthn/assertion-options')->assertStatus(200)->json());
    }

    /**
     * @param  array<mixed>  $request
     * @param  array<string, string>  $server
     * @return TestResponse<Response>
     */
    private function login(array $request, SoftwareAuthenticator $passkey, ?string $origin = null, ?int $counter = null, array $server = []): TestResponse
    {
        return $this->form($this->loginFields($request, $passkey->assert($this->arrayOf($request['options'] ?? null), origin: $origin, counter: $counter)), $server);
    }

    /**
     * @param  array<mixed>  $request
     * @return array<string, string>
     */
    private function loginFields(array $request, string $assertion): array
    {
        return ['grant_type' => 'webauthn', 'token' => $this->stringOf($request['token'] ?? null), 'device_response' => $assertion, 'scope' => 'api offline_access',
            'client_id' => 'web', 'device_identifier' => self::DEVICE, 'device_name' => 'firefox', 'device_type' => '10'];
    }

    /**
     * @param  array<string, string>  $fields
     * @param  array<string, string>  $server
     * @return TestResponse<Response>
     */
    private function form(array $fields, array $server = []): TestResponse
    {
        return $this->call('POST', '/identity/connect/token', server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded', ...$server], content: http_build_query($fields));
    }

    private function stored(): WebauthnCredential
    {
        $stored = WebauthnCredential::findByUser($this->user->uuid)->first();
        $this->assertNotNull($stored);

        return $stored;
    }

    private static function rsa(string $text): string
    {
        return '4.'.base64_encode($text);
    }

    private static function symmetric(string $text): string
    {
        return '2.'.base64_encode(str_repeat('i', 16)).'|'.base64_encode($text).'|'.base64_encode(str_repeat('m', 32));
    }

    /**
     * @return array<mixed>
     */
    private function arrayOf(mixed $value): array
    {
        $this->assertIsArray($value);

        return $value;
    }

    private function stringOf(mixed $value): string
    {
        $this->assertIsString($value);

        return $value;
    }
}
