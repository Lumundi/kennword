<?php

namespace Tests\Feature\Http;

use App\Config\Config;
use App\Http\ApiError;
use App\Support\RateLimiter;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Repository;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Which addresses share a rate limit (limit_key in src/ratelimit.rs, Vaultwarden 31b1abac).
 */
class RateLimiterTest extends TestCase
{
    protected function vaultwardenEnvironment(): array
    {
        return ['LOGIN_RATELIMIT_MAX_BURST' => '1'];
    }

    #[DataProvider('addresses')]
    public function test_ipv6_clients_are_limited_per_64(string $first, string $second, bool $same): void
    {
        $limiter = new RateLimiter($this->app->make(Config::class), new Repository(new ArrayStore));
        $limiter->check('login', $first);

        $limited = false;
        try {
            $limiter->check('login', $second);
        } catch (ApiError) {
            $limited = true;
        }

        $this->assertSame($same, $limited);
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function addresses(): array
    {
        return [
            'one /64' => ['2001:db8:1:2::1', '2001:db8:1:2:ffff:ffff:ffff:ffff', true],
            'two /64' => ['2001:db8:1:2::1', '2001:db8:1:3::1', false],
            'two IPv4 addresses' => ['192.0.2.1', '192.0.2.2', false],
            'IPv4-mapped and IPv4' => ['::ffff:192.0.2.1', '192.0.2.1', true],
            'two IPv4-mapped addresses' => ['::ffff:192.0.2.1', '::ffff:192.0.2.2', false],
        ];
    }
}
