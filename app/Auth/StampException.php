<?php

namespace App\Auth;

use App\Support\Dates;

/**
 * UserStampException in src/db/models/user.rs: a previous security stamp
 * that is still accepted for a while, on some routes or on all.
 */
final readonly class StampException
{
    /**
     * @param  list<string>|null  $routes  Names of the Rust handlers, null for any route
     */
    public function __construct(
        public ?array $routes,
        public string $securityStamp,
        public int $expire,
    ) {}

    /**
     * The column `users.stamp_exception`: a list, or the single exception
     * Vaultwarden stored before 1.38.0. Anything else holds none.
     *
     * @return list<self>
     */
    public static function listFromJson(?string $json): array
    {
        $stored = json_decode((string) $json, true);
        if (! is_array($stored)) {
            return [];
        }
        $exceptions = [];
        foreach (array_is_list($stored) ? $stored : [$stored] as $item) {
            $exception = is_array($item) ? self::fromArray($item) : null;
            if ($exception === null) {
                return [];
            }
            $exceptions[] = $exception;
        }

        return $exceptions;
    }

    /**
     * The fields in the order serde writes them.
     *
     * @return array{routes: list<string>|null, security_stamp: string, expire: int}
     */
    public function toArray(): array
    {
        return ['routes' => $this->routes, 'security_stamp' => $this->securityStamp, 'expire' => $this->expire];
    }

    public function isExpired(): bool
    {
        return Dates::now()->getTimestamp() > $this->expire;
    }

    public function allows(string $securityStamp, string $route): bool
    {
        return ! $this->isExpired() && $this->securityStamp === $securityStamp && ($this->routes === null || in_array($route, $this->routes, true));
    }

    /**
     * @param  array<mixed>  $item
     */
    private static function fromArray(array $item): ?self
    {
        $routes = $item['routes'] ?? null;
        $stamp = $item['security_stamp'] ?? null;
        $expire = $item['expire'] ?? null;
        if (! is_string($stamp) || ! is_int($expire)) {
            return null;
        }
        if ($routes === null) {
            // Only a null that was written means every route.
            return array_key_exists('routes', $item) ? new self(null, $stamp, $expire) : null;
        }
        if (! is_array($routes)) {
            return null;
        }
        $names = array_values(array_filter($routes, is_string(...)));

        return count($names) === count($routes) ? new self($names, $stamp, $expire) : null;
    }
}
