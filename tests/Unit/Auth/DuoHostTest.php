<?php

namespace Tests\Unit\Auth;

use App\Auth\DuoHost;
use Tests\TestCase;

/**
 * Kennword: the hosts that a user's own Duo keys may name, Duo's own as
 * Bitwarden's server checks them, and the operator's DUO_HOST.
 */
class DuoHostTest extends TestCase
{
    public function test_duos_own_api_hosts(): void
    {
        foreach (['api-1234abcd.duosecurity.com', 'API-1234ABCD.DuoSecurity.com', 'api-1234abcd.duofederal.com', 'api-eu.region.duosecurity.com'] as $host) {
            $this->assertTrue(DuoHost::allowed($host), $host);
        }

        foreach ([
            '', 'duosecurity.com', '1234abcd.duosecurity.com', 'api-1234abcd.duosecurity.com.', 'api-1234abcd.duosecurity.com.example.com',
            'api-1234abcd.notduosecurity.com', 'api-1234abcdduosecurity.com', 'api-.duosecurity.com',
            // Nothing but the host: no port, path, query, fragment, user name or spaces.
            'api-1234abcd.duosecurity.com:443', 'api-1234abcd.duosecurity.com/', 'api-1234abcd.duosecurity.com/auth/v2/check',
            'api-1234abcd.duosecurity.com?x', 'api-1234abcd.duosecurity.com#x', 'user@api-1234abcd.duosecurity.com', ' api-1234abcd.duosecurity.com',
            'api-1234abcd.duosecurity.com\\', '127.0.0.1', '127.0.0.1:443', '[::1]', 'localhost',
        ] as $host) {
            $this->assertFalse(DuoHost::allowed($host), $host);
        }
    }

    public function test_the_host_of_duo_host(): void
    {
        $this->assertFalse(DuoHost::allowed('127.0.0.1:2503'));

        $this->changeVaultwardenEnvironment(['DUO_HOST' => '127.0.0.1:2503', 'DUO_IKEY' => 'DIGLOBAL', 'DUO_SKEY' => 'secret']);
        $this->assertTrue(DuoHost::allowed('127.0.0.1:2503'));
        $this->assertFalse(DuoHost::allowed('127.0.0.1:2504'));
        $this->assertFalse(DuoHost::allowed('127.0.0.1'));

        $this->changeVaultwardenEnvironment(['DUO_HOST' => 'Duo.Example.com', 'DUO_IKEY' => 'DIGLOBAL', 'DUO_SKEY' => 'secret']);
        $this->assertTrue(DuoHost::allowed('duo.example.com'));
        $this->assertTrue(DuoHost::allowed('api-1234abcd.duosecurity.com'));
    }
}
