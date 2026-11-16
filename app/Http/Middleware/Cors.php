<?php

namespace App\Http\Middleware;

use App\Config\Config;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Vaultwarden's CORS handling (util::Cors): only its own origin and the
 * clients' file origins are allowed, and every OPTIONS request is answered
 * as a successful preflight. Unlike Vaultwarden, every response says that
 * it depends on the Origin header, so that caches keep the answers for
 * different origins apart.
 *
 * The admin panel takes no cross-origin requests: below its path no
 * response carries CORS headers, so that no other origin passes the
 * preflight that its JSON requests need. The SSO provider's origin is
 * allowed without credentials, which none of the login's steps needs.
 */
final readonly class Cors
{
    public function __construct(
        private Config $config,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);
        $response->setVary('Origin', replace: false);
        $admin = $this->isAdminPath($request);

        $origin = $admin ? null : $this->allowedOrigin((string) $request->headers->get('Origin'));
        if ($origin !== null) {
            $response->headers->set('Access-Control-Allow-Origin', $origin);
        }

        if ($request->getMethod() === 'OPTIONS') {
            if (! $admin) {
                $response->headers->set('Access-Control-Allow-Methods', (string) $request->headers->get('Access-Control-Request-Method'));
                $response->headers->set('Access-Control-Allow-Headers', (string) $request->headers->get('Access-Control-Request-Headers'));
                if (! $this->isSsoAuthorityOnly($origin)) {
                    $response->headers->set('Access-Control-Allow-Credentials', 'true');
                }
            }
            // Laravel's automatic OPTIONS response lists the allowed methods, Rocket's does not.
            $response->headers->remove('Allow');
            $response->setStatusCode(200);
            $response->headers->set('Content-Type', 'text/plain; charset=utf-8');
            $response->setContent('');
        }

        return $response;
    }

    private function allowedOrigin(string $origin): ?string
    {
        $allowed = $this->isOwnOrigin($origin) || $this->isSsoAuthority($origin);

        return $allowed ? $origin : null;
    }

    private function isOwnOrigin(string $origin): bool
    {
        return $origin === $this->config->string('domain_origin')
            // Safari extension and desktop app
            || $origin === 'file://'
            || $origin === 'bw-desktop-file://bundle';
    }

    private function isSsoAuthority(string $origin): bool
    {
        return $this->config->bool('sso_enabled') && $origin === $this->config->string('sso_authority');
    }

    /**
     * The origin is allowed only as the SSO provider's: its pages send the
     * browser back with redirects, never with requests of their own.
     */
    private function isSsoAuthorityOnly(?string $origin): bool
    {
        return $origin !== null && ! $this->isOwnOrigin($origin) && $this->isSsoAuthority($origin);
    }

    /**
     * Whether the path lies below the admin panel's mount point, before or
     * after percent-decoding, which the router applies before it matches.
     */
    private function isAdminPath(Request $request): bool
    {
        $mount = $this->config->string('domain_path').'/admin';
        $path = $request->getPathInfo();

        foreach ([$path, rawurldecode($path)] as $candidate) {
            if ($candidate === $mount || str_starts_with($candidate, "{$mount}/")) {
                return true;
            }
        }

        return false;
    }
}
