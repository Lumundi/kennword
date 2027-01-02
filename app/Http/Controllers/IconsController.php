<?php

namespace App\Http\Controllers;

use App\Auth\ClientIp;
use App\Config\Config;
use App\Http\ApiError;
use App\Http\Cached;
use App\Http\EmptyResponse;
use App\Http\HttpStatus;
use App\Http\Redirect;
use App\Icons\IconService;
use App\Support\EscapeDebug;
use App\Support\HttpClient;
use App\Support\RateLimiter;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Log;

/**
 * src/api/icons.rs: one of the two routes is mounted, depending on ICON_SERVICE.
 */
final readonly class IconsController
{
    public function __construct(
        private Config $config,
        private IconService $icons,
        private RateLimiter $rateLimiter,
    ) {}

    /**
     * routes(): whether Vaultwarden fetches the icons itself.
     */
    public static function internal(Config $config): bool
    {
        return $config->string('icon_service') === 'internal';
    }

    /**
     * GET /icons/<host>/icon.png with an external ICON_SERVICE: a redirect
     * to the icon there. AppHeaders leaves out Cross-Origin-Resource-Policy
     * for this route, which would break the icons in the clients.
     */
    public function iconExternal(string $host): Redirect
    {
        $valid = HttpClient::validHost($host);
        if ($valid === null) {
            Log::warning('Invalid host: '.EscapeDebug::of($host));

            throw new HttpStatus(404, 'Invalid host');
        }
        if (HttpClient::blockReason($valid) !== null) {
            Log::warning("Blocked address: {$valid}");

            throw new HttpStatus(404, 'Blocked address');
        }

        $url = str_replace('{}', $valid, $this->config->string('_icon_service_url'));
        $code = $this->config->int('icon_redirect_code');
        if (! in_array($code, [301, 302, 307, 308], true)) {
            Log::error("Unexpected redirect code {$code}");

            throw new HttpStatus(404, 'Unexpected redirect code');
        }

        return Cached::ttl(new Redirect($url, $code), $this->config->int('icon_cache_ttl'), immutable: true);
    }

    /**
     * GET /icons/<host>/icon.png with the internal ICON_SERVICE: the icon of
     * the host, or 404, which is cached for ICON_CACHE_NEGTTL.
     */
    public function iconInternal(Request $request, string $host): Response
    {
        $valid = HttpClient::validHost($host);
        if ($valid === null) {
            Log::warning('Invalid host: '.EscapeDebug::of($host));

            return $this->notFound();
        }
        if (HttpClient::blockReason($valid) !== null) {
            Log::warning("Blocked address: {$valid}");

            return $this->notFound();
        }

        // Every download holds a worker, and the route needs no login: one address may start only so many.
        // Cached icons and remembered failures are not counted. The 404 it gets instead is not cached.
        try {
            $icon = $this->icons->icon($valid, fn () => $this->rateLimiter->check('icons', ClientIp::resolve($request, $this->config)));
        } catch (ApiError) {
            Log::warning('Too many icon downloads from one address, answering 404');

            return $this->notFound(cached: false);
        }
        if ($icon === null) {
            return $this->notFound();
        }

        return Cached::ttl(new Response($icon[0], 200, ['Content-Type' => "image/{$icon[1]}"]), $this->config->int('icon_cache_ttl'), immutable: true);
    }

    /**
     * Rocket's NotFound(()): no body and no content type.
     */
    private function notFound(bool $cached = true): EmptyResponse
    {
        $response = (new EmptyResponse)->setStatusCode(404);
        if (! $cached) {
            $response->headers->set('Cache-Control', 'no-store');

            return $response;
        }

        return Cached::ttl($response, $this->config->int('icon_cache_negttl'), immutable: true);
    }
}
