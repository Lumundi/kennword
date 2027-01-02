<?php

namespace Tests\Unit\Support;

use App\Support\EncString;
use PHPUnit\Framework\TestCase;

class EncStringTest extends TestCase
{
    /**
     * The cases of encrypted_string_tests in src/util.rs.
     */
    public function test_rsa_encrypted_strings(): void
    {
        foreach (['3.YWJjZA==', '4.YWJjZA==', '6.YWJjZA==|YWJjZA=='] as $valid) {
            $this->assertTrue(EncString::isValidRsa($valid), $valid);
        }
        foreach ([
            'symmetric type' => '2.YWJjZA==|YWJjZA==|YWJjZA==',
            'no type' => 'YWJjZA==',
            'no base64' => '4.not base64!',
            'one piece too many' => '4.YWJjZA==|YWJjZA==',
            'one piece too few' => '5.YWJjZA==',
            'padding bits set' => '4.YWJjZB==',
            'empty piece' => '4.',
            'empty' => '',
            'line break' => "4.YWJjZA==\n",
            'type with a zero' => '04.YWJjZA==',
        ] as $reason => $invalid) {
            $this->assertFalse(EncString::isValidRsa($invalid), $reason);
        }
    }

    public function test_symmetric_encrypted_strings(): void
    {
        $iv = base64_encode(str_repeat('i', 16));
        $mac = base64_encode(str_repeat('m', 32));

        $this->assertTrue(EncString::isValidSymmetric("2.{$iv}|YWJjZA==|{$mac}"));
        $this->assertTrue(EncString::isValidSymmetric('7.YWJjZA=='));
        foreach (["2.{$iv}|YWJjZA==", "2.{$mac}|YWJjZA==|{$mac}", "2.{$iv}|YWJjZA==|{$iv}", "2.{$iv}||{$mac}", "0.{$iv}|YWJjZA==", '4.YWJjZA==', '7.', '7.YWJjZB=='] as $invalid) {
            $this->assertFalse(EncString::isValidSymmetric($invalid), $invalid);
        }
    }

    public function test_any_encrypted_string(): void
    {
        $iv = base64_encode(str_repeat('i', 16));
        $mac = base64_encode(str_repeat('m', 32));

        foreach (["2.{$iv}|YWJjZA==|{$mac}", "0.{$iv}|YWJjZA==", '3.YWJjZA==', '4.YWJjZA==', '5.YWJjZA==|YWJjZA==', '6.YWJjZA==|YWJjZA==', '7.YWJjZA==',
            // The unused bits may have any value here.
            '7.YWJjZB==', "{$iv}|YWJjZA==|{$mac}", "{$iv}|YWJjZA=="] as $valid) {
            $this->assertTrue(EncString::isValid($valid), $valid);
        }
        foreach (['', '2.', '1.YWJjZA==', '8.YWJjZA==', 'x.YWJjZA==', "2.{$iv}|YWJjZA==", 'YWJjZA==', "{$mac}|YWJjZA==", '7.YWJjZA', '7.YW=jZA==', '7.Y==='] as $invalid) {
            $this->assertFalse(EncString::isValid($invalid), $invalid);
        }
    }

    public function test_the_type_is_what_stands_before_the_dot(): void
    {
        $this->assertSame('7', EncString::type('7.abc.def'));
        $this->assertSame('', EncString::type('.abc'));
        $this->assertNull(EncString::type('abc'));
    }
}
