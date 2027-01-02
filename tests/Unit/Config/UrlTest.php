<?php

namespace Tests\Unit\Config;

use App\Config\Url;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Expectations follow Rust's url crate.
 */
class UrlTest extends TestCase
{
    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function urls(): iterable
    {
        yield 'plain' => ['https://vault.example.com', 'https://vault.example.com', ''];
        yield 'default port' => ['https://vault.example.com:443/', 'https://vault.example.com', ''];
        yield 'other port' => ['http://vault.example.com:8080/vw/', 'http://vault.example.com:8080', '/vw'];
        yield 'case' => ['HTTPS://Vault.Example.COM/Path', 'https://vault.example.com', '/Path'];
        yield 'dot segments' => ['https://a.example/x/./y/../z', 'https://a.example', '/x/z'];
        yield 'encoded path' => ['https://a.example/my vault', 'https://a.example', '/my%20vault'];
        yield 'query and fragment' => ['https://a.example/p?q=1#f', 'https://a.example', '/p'];
        yield 'credentials' => ['https://user:pw@a.example/p', 'https://a.example', '/p'];
        yield 'ipv6' => ['http://[::1]:8000/', 'http://[::1]:8000', ''];
        yield 'opaque' => ['mailto:a@example.com', 'null', 'a@example.com'];
        yield 'no scheme' => ['vault.example.com', '', ''];
        yield 'no host' => ['https://', '', ''];
        yield 'bad port' => ['https://a.example:99999', '', ''];
    }

    #[DataProvider('urls')]
    public function test_origin_and_path(string $url, string $origin, string $path): void
    {
        $this->assertSame($origin, Url::origin($url));
        $this->assertSame($path, Url::pathWithoutTrailingSlash($url));
        $this->assertSame($origin !== '', Url::isValid($url));
    }

    public function test_domain_is_only_set_for_domain_names(): void
    {
        $this->assertSame('vault.example.com', Url::domain('https://Vault.Example.com:8443'));
        $this->assertNull(Url::domain('http://192.168.1.2'));
        $this->assertNull(Url::domain('http://[::1]'));
        $this->assertNull(Url::domain('invalid'));
    }

    public function test_same_origin(): void
    {
        $same = [['https://a.example', 'https://a.example/'], ['https://A.example:443/path?x', 'https://a.example'], ['http://[::1]:8080', 'http://[::1]:8080'],
            ['chrome-extension://abc', 'Chrome-Extension://abc'], ['android:apk-key-hash:a-B', 'android:apk-key-hash:a-B']];
        foreach ($same as [$url, $other]) {
            $this->assertTrue(Url::sameOrigin($url, $other), "{$url} {$other}");
            $this->assertTrue(Url::sameOrigin($other, $url), "{$other} {$url}");
        }
        $different = [['https://a.example', 'http://a.example'], ['https://a.example', 'https://a.example:444'], ['https://sub.a.example', 'https://a.example'],
            ['https://a.example.evil', 'https://a.example'], ['https://a.example@evil.example', 'https://a.example'], ['chrome-extension://abc', 'chrome-extension://abcd'],
            ['chrome-extension://abc/', 'chrome-extension://abc'], ['moz-extension://abc', 'chrome-extension://abc'], ['android:apk-key-hash:a-b', 'android:apk-key-hash:a-B'],
            ['https://a.example', 'chrome-extension://abc'], ['null', 'null'], ['', ''], ['nope', 'nope']];
        foreach ($different as [$url, $other]) {
            $this->assertFalse(Url::sameOrigin($url, $other), "{$url} {$other}");
            $this->assertFalse(Url::sameOrigin($other, $url), "{$other} {$url}");
        }
    }
}
