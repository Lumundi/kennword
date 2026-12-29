<?php

namespace App\Support;

use App\Config\Config;
use App\Http\ApiError;
use FilesystemIterator;
use Illuminate\Cache\FileStore;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\Repository;
use LogicException;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

/**
 * Vaultwarden's per-IP rate limits (src/ratelimit.rs): governor's GCRA with
 * a burst of `*_MAX_BURST` requests and one more every `*_SECONDS`. The state
 * lives in the cache, so all PHP workers share it.
 */
final readonly class RateLimiter
{
    private const array LIMITS = [
        'login' => ['login_ratelimit_seconds', 'login_ratelimit_max_burst', 'Too many login requests'],
        'admin' => ['admin_ratelimit_seconds', 'admin_ratelimit_max_burst', 'Too many admin requests'],
        'unauthenticated' => ['unauthenticated_ratelimit_seconds', 'unauthenticated_ratelimit_max_burst', 'Too many requests'],
        // Not one of Vaultwarden's: icon downloads (cache misses of the unauthenticated icon route), a
        // burst of 60 and one more every second, so 60 a minute. Fixed values, not settings.
        'icons' => [1, 60, 'Too many icon downloads'],
    ];

    /**
     * One check in this many removes the expired entries of a file cache. Laravel's file store
     * removes an entry only when its key is read again, and the limits keep one per address:
     * without this, every address that ever sent a request would stay on disk.
     */
    private const int PURGE_ODDS = 1000;

    public function __construct(
        private Config $config,
        private Repository $cache,
    ) {}

    /**
     * @param  'login'|'admin'|'unauthenticated'|'icons'  $limit
     *
     * @throws ApiError With status 429
     */
    public function check(string $limit, string $ip): void
    {
        [$secondsSetting, $burstSetting, $message] = self::LIMITS[$limit];
        $interval = (is_int($secondsSetting) ? $secondsSetting : $this->config->int($secondsSetting)) * 1_000_000;
        $burst = is_int($burstSetting) ? $burstSetting : $this->config->int($burstSetting);
        $client = self::clientOf($ip);
        $key = "vaultwarden:ratelimit:{$limit}:{$client}";

        $store = $this->cache->getStore();
        if (! $store instanceof LockProvider) {
            throw new LogicException('The cache store must support locks.');
        }

        $allowed = $store->lock("{$key}:lock", 5)->block(5, function () use ($key, $interval, $burst): bool {
            $now = (int) (microtime(true) * 1_000_000);
            $stored = $this->cache->get($key);
            // The theoretical arrival time of the next request.
            $tat = max(is_int($stored) ? $stored : $now, $now) + $interval;
            if ($tat - $now > $interval * $burst) {
                return false;
            }

            $this->cache->put($key, $tat, (int) ceil(($tat - $now) / 1_000_000) + 1);

            return true;
        });

        if (random_int(1, self::PURGE_ODDS) === 1) {
            $this->purgeExpired();
        }
        if ($allowed !== true) {
            throw ApiError::message($message, 429);
        }
    }

    /**
     * limit_key: a single IPv6 client usually controls a whole /64, so all of
     * its addresses count as one. IPv4-mapped addresses count as IPv4.
     */
    private static function clientOf(string $ip): string
    {
        $ip = IpNetwork::toCanonical($ip);
        $binary = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false ? false : inet_pton($ip);

        return $binary === false ? $ip : (string) inet_ntop(substr($binary, 0, 8).str_repeat("\0", 8));
    }

    /**
     * Removes the files of a file cache whose time has passed, and the folders left empty.
     * Each file starts with its expiry as ten digits (FileStore::put).
     */
    public function purgeExpired(): void
    {
        $store = $this->cache->getStore();
        if (! $store instanceof FileStore || ! is_dir($store->getDirectory())) {
            return;
        }
        $now = time();
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($store->getDirectory(), FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($files as $file) {
            if (! $file instanceof SplFileInfo) {
                continue;
            }
            $path = $file->getPathname();
            if ($file->isDir()) {
                // Fails for folders that still hold entries.
                @rmdir($path);

                continue;
            }
            $expiry = @file_get_contents($path, false, null, 0, 10);
            if (is_string($expiry) && strlen($expiry) === 10 && ctype_digit($expiry) && (int) $expiry <= $now) {
                @unlink($path);
            }
        }
    }
}
