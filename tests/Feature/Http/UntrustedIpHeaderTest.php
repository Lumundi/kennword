<?php

namespace Tests\Feature\Http;

use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Event;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\TestCase;

/**
 * auth::warn_untrusted_ip_header: a client IP header from an address that is
 * no trusted proxy is ignored, and the log says so, once an hour.
 */
class UntrustedIpHeaderTest extends TestCase
{
    use UsesVaultwardenDatabase;

    public function test_an_ignored_client_ip_header_is_logged_once_an_hour(): void
    {
        $this->useDatabase('sqlite');
        $warnings = [];
        Event::listen(MessageLogged::class, static function (MessageLogged $event) use (&$warnings): void {
            if ($event->level === 'warning' && str_contains($event->message, 'trusted proxy')) {
                $warnings[] = $event->message;
            }
        });
        $request = fn (string $remote, array $headers) => $this->withServerVariables(['REMOTE_ADDR' => $remote])
            ->postJson('/identity/accounts/register/send-verification-email', ['email' => 'kim@example.com', 'name' => null], $headers);

        $request('10.0.0.1', ['X-Real-IP' => '203.0.113.9']);
        $request('198.51.100.7', []);
        $this->assertSame([], $warnings);

        $request('::ffff:198.51.100.7', ['X-Real-IP' => '203.0.113.9']);
        $request('198.51.100.7', ['X-Real-IP' => '203.0.113.9']);
        $request('198.51.100.8', ['X-Real-IP' => '203.0.113.9']);
        $this->assertSame(["Ignoring the 'X-Real-IP' header sent from 198.51.100.7, which is not a trusted proxy. "
            .'Every client behind it now shares that single address for the rate limits. '
            .'If this is your reverse proxy, add it to `IP_HEADER_TRUSTED_PROXIES` (currently `local`).'], $warnings);

        $this->travel(61)->minutes();
        $request('198.51.100.8', ['X-Real-IP' => '203.0.113.9']);
        $this->assertCount(2, $warnings);
    }
}
