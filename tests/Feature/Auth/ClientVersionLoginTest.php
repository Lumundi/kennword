<?php

namespace Tests\Feature\Auth;

use App\Models\User;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Response;
use Tests\Attributes\Parity;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\TestCase;

/**
 * check_client_version in src/api/identity.rs.
 */
#[Parity('route:POST /identity/connect/token')]
class ClientVersionLoginTest extends TestCase
{
    use UsesVaultwardenDatabase;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000'];
    }

    public function test_every_login_needs_the_version(): void
    {
        $this->user(null, '2.private');

        $this->login('')->assertStatus(400)->assertJsonPath('error', 'version_header_missing')->assertJsonPath('ErrorModel.Object', 'error');
        $this->login('not-a-version')->assertStatus(400)->assertJsonPath('error', 'version_header_missing');
        // A wrong password is told first.
        $this->login('', password: 'wrong')->assertStatus(400)->assertJsonPath('message', 'Username or password is incorrect. Try again');
        $this->login('2024.1.0')->assertStatus(200);
    }

    /**
     * @return iterable<string, array{string, int, bool}>
     */
    public static function versions(): iterable
    {
        yield 'browser' => ['2026.10.1', 9, true];
        yield 'browser too old' => ['2026.10.0', 9, false];
        yield 'browser pre-release' => ['2026.10.1-beta', 9, false];
        yield 'later pre-release' => ['2026.11.0-beta', 9, true];
        yield 'desktop' => ['2026.10.2', 7, true];
        yield 'desktop too old' => ['2026.10.1', 7, false];
    }

    #[DataProvider('versions')]
    public function test_accounts_with_v2_encryption_need_a_client_that_knows_it(string $version, int $type, bool $allowed): void
    {
        $this->user(2, '7.private');

        $response = $this->login($version, $type);
        $allowed ? $response->assertStatus(200) : $response->assertStatus(400)->assertJsonPath('error', 'invalid_client_version')
            ->assertJsonPath('error_description', 'Please update your app to continue using Bitwarden');
    }

    private function user(?int $securityVersion, string $privateKey): void
    {
        $this->useDatabase('sqlite');
        $user = User::new('version@example.com');
        $user->setPassword('hash', '2.key', false, null);
        $user->private_key = $privateKey;
        $user->security_version = $securityVersion;
        $user->save();
    }

    /**
     * @return TestResponse<Response>
     */
    private function login(string $version, int $type = 9, string $password = 'hash'): TestResponse
    {
        return $this->call('POST', '/identity/connect/token', server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded',
            'HTTP_BITWARDEN_CLIENT_VERSION' => $version, 'HTTP_DEVICE_TYPE' => (string) $type], content: http_build_query([
                'grant_type' => 'password', 'username' => 'version@example.com', 'password' => $password, 'scope' => 'api offline_access', 'client_id' => 'web',
                'device_identifier' => 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', 'device_name' => 'firefox', 'device_type' => (string) $type]));
    }
}
