<?php

namespace Tests\Unit\Auth\Webauthn;

use App\Auth\Webauthn\Base64UrlSafe;
use PHPUnit\Framework\TestCase;

class Base64UrlSafeTest extends TestCase
{
    public function test_requests_are_read_more_strictly_than_stored_data(): void
    {
        foreach (['' => '', '-_8' => "\xFB\xFF", '-_8=' => "\xFB\xFF", 'YQ' => 'a', 'YQ=' => 'a', 'YQ==' => 'a', 'YWJj' => 'abc'] as $value => $bytes) {
            $this->assertSame($bytes, Base64UrlSafe::decodeRequest($value), $value);
        }
        foreach (['+/8', 'YQ===', 'YWJj=', 'YR', 'Y', 'Y Q', "YQ\n", 'Y=Q=', [97], null, 97] as $value) {
            $this->assertNull(Base64UrlSafe::decodeRequest($value));
        }

        $this->assertSame("\xFB\xFF", Base64UrlSafe::decode('+/8'));
        $this->assertSame('a', Base64UrlSafe::decode([97]));
    }
}
