<?php

namespace Tests\Feature\Api;

use App\Models\SsoUser;
use App\Models\User;
use Illuminate\Support\Facades\Log;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Symfony\Component\HttpFoundation\Response;
use Tests\Attributes\Parity;
use Tests\Concerns\UsesFakeServices;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\TestCase;

/**
 * SSO logins at the fake OpenID provider of .github/scripts/fake-services.php,
 * through authorize, the provider, the callback and the token endpoint.
 */
class SsoProviderTest extends TestCase
{
    use UsesFakeServices {
        setUpBeforeClass as private startServices;
    }
    use UsesVaultwardenDatabase;

    private const string SECRET = 'sso-provider-secret';

    private const string VERIFIER = 'a-verifier-of-the-client-that-is-long-enough-for-pkce-0123456789';

    public static function setUpBeforeClass(): void
    {
        // The provider reads its client's secret from the environment it starts with.
        putenv('SSO_CLIENT_SECRET='.self::SECRET);
        self::startServices();
    }

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000', 'SSL_CERT_FILE' => self::$servicesFolder.'/ca.pem', 'SSO_ENABLED' => 'true',
            'SSO_AUTHORITY' => 'https://'.self::$servicesHost.'/oidc', 'SSO_CLIENT_ID' => 'vaultwarden', 'SSO_CLIENT_SECRET' => self::SECRET,
            'SSO_SCOPES' => 'email profile offline_access', 'SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION' => 'true'];
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->useDatabase('sqlite');
    }

    /**
     * Vaultwarden's openidconnect takes booleans only: a provider that sends
     * "false" as a string must not pass for one whose verification is
     * unknown, which SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION lets link an
     * existing account with that address.
     */
    public function test_a_verification_status_that_is_not_a_boolean_is_refused(): void
    {
        $victim = User::new('victim@example.com');
        $victim->setPassword('hash', 'user-key', false, null);
        $victim->private_key = '2.private';
        $victim->save();

        foreach (['text-false', 'text-true'] as $verified) {
            $this->login($this->ssoCode(['email' => 'victim@example.com', 'verified' => $verified]))
                ->assertStatus(400)->assertJsonPath('message', 'Failed to contact token endpoint: Parse(..)');
        }
        $this->assertNull((SsoUser::findByMail('victim@example.com') ?? [null, null])[1]);

        // Without a status at all, the setting allows the link.
        $this->login($this->ssoCode(['email' => 'victim@example.com', 'verified' => 'unknown']))->assertStatus(200);
        $this->assertNotNull((SsoUser::findByMail('victim@example.com') ?? [null, null])[1]);
    }

    /**
     * Trusted devices: only an SSO login is offered them, and only with a master password.
     */
    #[Parity('config:SSO_TRUSTED_DEVICE_ENCRYPTION')]
    public function test_trusted_devices_after_an_sso_login(): void
    {
        $user = User::new('trusted@example.com');
        $user->setPassword('hash', 'user-key', false, null);
        $user->private_key = '2.private';
        $user->save();
        $code = fn (string $email): string => $this->ssoCode(['email' => $email, 'verified' => 'true']);

        $this->login($code('trusted@example.com'))->assertStatus(200)->assertJsonMissingPath('UserDecryptionOptions.trustedDeviceOption');

        $this->changeVaultwardenEnvironment(['SSO_TRUSTED_DEVICE_ENCRYPTION' => 'true']);
        $this->login($code('trusted@example.com'))->assertStatus(200)
            ->assertJsonPath('UserDecryptionOptions.trustedDeviceOption', ['hasAdminApproval' => false, 'hasLoginApprovingDevice' => false,
                'hasManageResetPasswordPermission' => false, 'isTdeOffboarding' => false]);
        $this->login($code('fresh@example.com'))->assertStatus(200)->assertJsonPath('UserDecryptionOptions.hasMasterPassword', false)
            ->assertJsonMissingPath('UserDecryptionOptions.trustedDeviceOption');
    }

    /**
     * A provider account whose subject or verified address differs from an
     * existing user's only in case or accents is not that user: it gets an
     * account of its own, or none, but never logs in as the other.
     */
    #[DataProvider('drivers')]
    public function test_a_similar_identity_or_address_is_not_another_user(string $driver): void
    {
        $this->useDatabase($driver);

        $this->login($this->ssoCode(['email' => 'alice@example.com', 'sub' => 'SubAlice']))->assertStatus(200);
        $alice = User::findByMail('alice@example.com') ?? throw new RuntimeException('No account for alice.');
        $jose = User::new('jose@example.com');
        $jose->setPassword('hash', 'user-key', false, null);
        $jose->private_key = '2.private';
        $jose->save();

        foreach (['subalice', 'SúbAlice'] as $index => $sub) {
            $response = $this->login($this->ssoCode(['email' => "other-{$index}@example.com", 'sub' => $sub]));
            $response->assertStatus(200);
            $this->assertNotSame($alice->uuid, self::userOf($response));
        }

        // Unknown to the database or refused by it as an address; the password account stays unlinked.
        foreach (['josé@example.com', 'jose@exämple.com'] as $email) {
            $this->login($this->ssoCode(['email' => $email, 'sub' => 'sub-'.sha1($email)]))->assertStatus(400);
        }
        $this->assertNull((SsoUser::findByMail('jose@example.com') ?? [null, null])[1]);
        $this->assertSame($jose->uuid, User::findByMail('jose@example.com')?->uuid);
        $this->assertSame(['https://'.self::$servicesHost.'/oidc/SubAlice'], SsoUser::query()->where('user_uuid', $alice->uuid)->pluck('identifier')->all());

        // The account with the same address is linked to its own identity, however similar to another user's.
        $response = $this->login($this->ssoCode(['email' => 'jose@example.com', 'sub' => 'SUBALICE']));
        $this->assertSame($jose->uuid, self::userOf($response->assertStatus(200)));

        // The same identity and address still log in.
        $this->assertSame($alice->uuid, self::userOf($this->login($this->ssoCode(['email' => 'alice@example.com', 'sub' => 'SubAlice']))->assertStatus(200)));
    }

    /**
     * A subject or address with a NUL byte: PostgreSQL would cut it there
     * and MySQL's collation skip the byte. Nothing is signed up or linked.
     */
    #[DataProvider('drivers')]
    public function test_an_identity_or_address_with_a_nul_byte_is_refused(string $driver): void
    {
        $this->useDatabase($driver);
        $this->login($this->ssoCode(['email' => 'alice@example.com', 'sub' => 'SubAlice']))->assertStatus(200);

        foreach ([['email' => 'other@example.com', 'sub' => "SubAlice\0zz"], ['email' => 'fresh@example.com', 'sub' => "SubFresh\0A"],
            ['email' => "alice@example.com\0zz", 'sub' => 'SubOther'], ['email' => "alice\0@example.com", 'sub' => 'SubAnother']] as $user) {
            $this->login($this->ssoCode($user))->assertStatus(400)
                ->assertJsonPath('message', 'The identity or the email from the provider contains a NUL byte');
        }
        $this->assertSame(['alice@example.com'], User::query()->pluck('email')->all());
        $this->assertSame(['https://'.self::$servicesHost.'/oidc/SubAlice'], SsoUser::query()->pluck('identifier')->all());
    }

    /**
     * Towards the clients this server is the authorization server: it checks
     * the client's verifier against the challenge itself, with or without
     * SSO_PKCE, and also when the provider ignores PKCE. A refused verifier
     * leaves the code to the client that has the right one.
     */
    public function test_the_clients_verifier_is_checked_here(): void
    {
        foreach (['true', 'false'] as $pkce) {
            $this->changeVaultwardenEnvironment(['SSO_PKCE' => $pkce, 'LOGIN_RATELIMIT_MAX_BURST' => '100']);
            foreach ([[], ['pkce' => 'ignore']] as $provider) {
                $code = $this->ssoCode(['email' => 'pkce@example.com', ...$provider]);
                foreach (['', str_repeat('x', 64), substr(self::VERIFIER, 1)] as $verifier) {
                    $this->login($code, $verifier)->assertStatus(400)->assertJsonPath('message', 'PKCE client challenge failed');
                }
                $this->login($code)->assertStatus(200);
            }
        }
    }

    /**
     * Vaultwarden be5d3ad9 and 6ed6921c: only SSO_DEBUG_TOKENS logs the
     * provider's tokens, and its errors are escaped.
     */
    public function test_the_log_keeps_the_tokens_and_the_errors_are_escaped(): void
    {
        $log = Log::spy();
        $this->login($this->ssoCode(['email' => 'logged@example.com', 'name' => 'logged']))->assertStatus(200);
        $identifier = 'https://'.self::$servicesHost.'/oidc/sub-'.substr(sha1('logged@example.com'), 0, 12);
        $log->shouldHaveReceived('debug')->with("Authenticated user {$identifier}");

        $this->changeVaultwardenEnvironment(['SSO_DEBUG_TOKENS' => 'true']);
        $this->login($this->ssoCode(['email' => 'logged@example.com', 'name' => 'logged']))->assertStatus(200);
        $log->shouldHaveReceived('debug')->withArgs(static fn (string $message): bool => str_starts_with($message, 'Authenticated user OIDCAuthenticatedUser { refresh_token: Some("')
            && str_ends_with($message, "\", expires_in: Some(3600s), identifier: OIDCIdentifier(\"{$identifier}\"), email: \"logged@example.com\", "
                .'email_verified: Some(true), user_name: Some("logged") }'));

        $this->login($this->ssoCode(['deny' => '1', 'deny_description' => "The user's \"no\"\n"]))
            ->assertStatus(400)->assertJsonPath('message', 'SSO authorization failed: access_denied, The user\\\'s \\"no\\"\\n');
    }

    /**
     * Authorize, log in at the provider as the given user and come back: the
     * code the client then has.
     *
     * @param  array<string, string>  $user  The provider's test parameters
     */
    private function ssoCode(array $user): string
    {
        $authorize = $this->get('/identity/connect/authorize?'.http_build_query(['client_id' => 'web', 'redirect_uri' => 'https://example.com/redirect',
            'response_type' => 'code', 'scope' => 'api offline_access', 'state' => 'state-'.bin2hex(random_bytes(4)),
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', self::VERIFIER, true)), '+/', '-_'), '='), 'code_challenge_method' => 'S256']))
            ->assertStatus(307);
        $binding = $authorize->getCookie('VW_SSO_BINDING', decrypt: false)?->getValue() ?? throw new RuntimeException('No binding cookie.');

        $context = stream_context_create(['http' => ['follow_location' => 0, 'ignore_errors' => true], 'ssl' => ['cafile' => self::$servicesFolder.'/ca.pem']]);
        file_get_contents((string) $authorize->headers->get('Location').'&'.http_build_query($user), false, $context);
        $back = '';
        foreach (http_get_last_response_headers() ?? [] as $header) {
            if (stripos($header, 'Location:') === 0) {
                $back = trim(substr($header, strlen('Location:')));
            }
        }

        $signin = $this->withUnencryptedCookie('VW_SSO_BINDING', $binding)
            ->get('/identity/connect/oidc-signin?'.parse_url($back, PHP_URL_QUERY))->assertStatus(307);
        parse_str((string) parse_url((string) $signin->headers->get('Location'), PHP_URL_QUERY), $params);

        return is_string($params['code'] ?? null) ? $params['code'] : throw new RuntimeException('No code for the client.');
    }

    /**
     * The user an access token was made for.
     *
     * @param  TestResponse<Response>  $response
     */
    private static function userOf(TestResponse $response): string
    {
        $token = $response->json('access_token');
        $payload = explode('.', is_string($token) ? $token : '')[1] ?? '';
        $claims = json_decode((string) base64_decode(strtr($payload, '-_', '+/'), true), true);

        return is_array($claims) && is_string($claims['sub'] ?? null) ? $claims['sub'] : throw new RuntimeException('No user in the access token.');
    }

    /**
     * @return TestResponse<Response>
     */
    private function login(string $code, string $verifier = self::VERIFIER): TestResponse
    {
        return $this->call('POST', '/identity/connect/token', [], [], [], ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'], http_build_query([
            'grant_type' => 'authorization_code', 'code' => $code, 'code_verifier' => $verifier, 'client_id' => 'web',
            'scope' => 'api offline_access', 'device_identifier' => 'b4e5c4a8-8c6b-4b1e-9d36-5a6f1f2f3f4f', 'device_name' => 'firefox', 'device_type' => '10']));
    }
}
