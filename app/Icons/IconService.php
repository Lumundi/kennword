<?php

namespace App\Icons;

use App\Config\Config;
use App\Support\BlockedHost;
use App\Support\DataUrl;
use App\Support\EscapeDebug;
use App\Support\HttpClient;
use App\Support\HttpRequestFailed;
use App\Support\HttpResponse;
use Closure;
use Illuminate\Support\Facades\Log;
use Uri\WhatWg\Url;

/**
 * The internal icon service of src/api/icons.rs: the icon of a domain from
 * ICON_CACHE_FOLDER, or downloaded from the site and cached. Failures are
 * remembered too (a ".miss" file), unless a blocked host caused them.
 */
final readonly class IconService
{
    public function __construct(
        private Config $config,
        private IconClient $client,
    ) {}

    /**
     * get_icon: the icon and its image type, or null for the fallback icon.
     * $beforeDownload is called when the icon is not cached and a download
     * is about to start; what it throws ends the lookup.
     *
     * @param  (Closure(): void)|null  $beforeDownload
     * @return array{string, string}|null
     */
    public function icon(string $domain, ?Closure $beforeDownload = null): ?array
    {
        $path = "{$domain}.png";

        if ($this->isNegcached($path)) {
            return null;
        }
        $cached = $this->cachedIcon($path);
        if ($cached !== null) {
            return [$cached, self::iconType($cached) ?? 'x-icon'];
        }
        if ($this->config->bool('disable_icon_download')) {
            return null;
        }

        if ($beforeDownload !== null) {
            $beforeDownload();
        }

        $deadline = $this->deadline();
        try {
            [$icon, $type] = $this->downloadIcon($domain, $deadline);
        } catch (BlockedHost $blocked) {
            // A blocked domain or address: no miss file, which would reveal it.
            Log::warning($blocked->getMessage());

            return null;
        } catch (HttpRequestFailed $failed) {
            Log::warning("Unable to download icon: {$failed->getMessage()}");
            $this->save("{$path}.miss", '');

            return null;
        }
        $this->save($path, $icon);

        return [$icon, $type];
    }

    /**
     * get_icon_priority: lower is better. Square sizes come first, 32x32
     * best; without a size the file extension counts.
     */
    public static function priority(string $href, string $sizes): int
    {
        [$width, $height] = self::parseSizes($sizes);
        if ($width !== 0 && $height !== 0) {
            if ($width !== $height) {
                return 200;
            }

            return match (true) {
                $width === 32 => 1,
                $width === 64 => 2,
                $width >= 24 && $width <= 192 => 3,
                $width === 16 => 4,
                default => 5,
            };
        }

        $dot = strrpos($href, '.');
        if ($dot === false) {
            return 30;
        }

        return match (strtolower(substr($href, $dot + 1))) {
            'png' => 10,
            'jpg', 'jpeg' => 20,
            default => 30,
        };
    }

    /**
     * parse_sizes: the first two numbers of a sizes attribute like "32x32",
     * or zeros, also when one of them does not fit a u16.
     *
     * @return array{int, int}
     */
    public static function parseSizes(string $sizes): array
    {
        // Rust's \d matches every Unicode digit, which u16::from_str then refuses.
        if ($sizes === '' || ! mb_check_encoding($sizes, 'UTF-8') || preg_match('/(\p{Nd}+)\P{Nd}+(\p{Nd}+)/u', $sizes, $match) !== 1) {
            return [0, 0];
        }
        $fits = static fn (string $digits): bool => preg_match('/^[0-9]+$/D', $digits) === 1 && strlen(ltrim($digits, '0')) <= 5 && (int) $digits <= 0xFFFF;

        return $fits($match[1]) && $fits($match[2]) ? [(int) $match[1], (int) $match[2]] : [0, 0];
    }

    /**
     * get_icon_type: the image type of the bytes by their signature, or null for anything else.
     */
    public static function iconType(string $bytes): ?string
    {
        return match (true) {
            str_starts_with($bytes, "\x89PNG\r\n\x1A\n") => 'png',
            strlen($bytes) >= 6 && str_starts_with($bytes, "\0\0\1\0") && substr($bytes, 4, 2) !== "\0\0" => 'x-icon',
            strlen($bytes) >= 12 && str_starts_with($bytes, 'RIFF') && substr($bytes, 8, 4) === 'WEBP' => 'webp',
            strlen($bytes) >= 4 && str_starts_with($bytes, "\xFF\xD8\xFF") && ord($bytes[3]) >= 0xC0 => 'jpeg',
            str_starts_with($bytes, 'GIF87a') || str_starts_with($bytes, 'GIF89a') => 'gif',
            strlen($bytes) >= 10 && str_starts_with($bytes, 'BM') && substr($bytes, 6, 4) === "\0\0\0\0" => 'bmp',
            str_starts_with($bytes, '<svg') => 'svg+xml',
            // An SVG after an XML declaration: an svg tag within the first KB.
            str_starts_with($bytes, '<?xml') => stripos(substr($bytes, 0, 1024), '<svg') !== false ? 'svg+xml' : null,
            default => null,
        };
    }

    /**
     * get_icon_url: the candidates for the domain's icon, best first, and
     * the page they come from, for the Referer.
     *
     * @return array{list<array{int, string}>, string}
     */
    public function iconUrls(string $domain, ?float $deadline = null): array
    {
        $sslDomain = "https://{$domain}";
        $httpDomain = "http://{$domain}";
        $deadline ??= $this->deadline();

        try {
            $page = $this->fetch($sslDomain, '', $deadline);
        } catch (BlockedHost $blocked) {
            $page = $blocked;
        } catch (HttpRequestFailed) {
            // Unless the host was blocked, HTTP is next, then the domain without
            // subdomains or with www. in front.
            $page = $this->firstPage([$httpDomain], $deadline);
            if ($page instanceof HttpRequestFailed && filter_var($domain, FILTER_VALIDATE_IP) === false) {
                $dots = substr_count($domain, '.');
                $labels = explode('.', $domain);
                $other = $dots > 1 ? implode('.', array_slice($labels, -2)) : "www.{$domain}";
                if (HttpClient::validHost($other) !== null) {
                    $page = $this->firstPage(["https://{$other}", "http://{$other}"], $deadline);
                }
            }
        }

        $icons = [];
        $referer = '';
        if ($page instanceof HttpRequestFailed) {
            $icons[] = [35, "{$sslDomain}/favicon.ico"];
            $icons[] = [40, "{$sslDomain}/apple-touch-icon.png"];
            $icons[] = [35, "{$httpDomain}/favicon.ico"];
            $icons[] = [40, "{$httpDomain}/apple-touch-icon.png"];
        } else {
            // The URL after redirects, also as Referer, which some sites check.
            $url = $page->url;
            $referer = $url->toAsciiString();
            $icons[] = [35, (string) Url::parse('/favicon.ico', $url)?->toAsciiString()];
            $icons[] = [40, (string) Url::parse('/apple-touch-icon.png', $url)?->toAsciiString()];
            // 384KB should be more than enough for the HTML, though as we only really need the HTML header.
            $icons = [...$icons, ...self::faviconsInPage($page->read(384 * 1024), $url)];
        }
        usort($icons, static fn (array $a, array $b): int => $a[0] <=> $b[0]);

        return [$icons, $referer];
    }

    /**
     * get_favicons_node: the icon links in the head of the page, with their
     * priorities, resolved against its base.
     *
     * @return list<array{int, string}>
     */
    public static function faviconsInPage(string $html, Url $url): array
    {
        $baseHref = null;
        $tags = [];
        $tokenizer = new HtmlTokenizer($html);
        while (($token = $tokenizer->next()) !== null) {
            if ($token['name'] === 'link') {
                $tags[] = $token['attributes'];
            } elseif ($token['name'] === 'base') {
                // Only the first base counts.
                $baseHref ??= $token['attributes']['href'] ?? null;
            } elseif ($token['name'] === 'head' ? $token['closing'] : ! $token['closing']) {
                // The end of head, or the start of body or frameset.
                break;
            }
        }

        $base = $url;
        if ($baseHref !== null && mb_check_encoding($baseHref, 'UTF-8')) {
            Log::debug('Found base href: '.EscapeDebug::of($baseHref));
            $parsed = Url::parse($baseHref, $url);
            if ($parsed !== null && ! in_array($parsed->getScheme(), ['data', 'javascript'], true)) {
                $base = $parsed;
            }
        }

        $icons = [];
        foreach ($tags as $attributes) {
            $href = isset($attributes['href']) ? Url::parse(self::utf8OrEmpty($attributes['href']), $base) : null;
            if ($href !== null) {
                $full = $href->toAsciiString();
                // Only the path, so that a query like ?v=1 does not hide the extension.
                $icons[] = [self::priority($href->getPath(), self::utf8OrEmpty($attributes['sizes'] ?? '')), $full];
            }
        }

        return $icons;
    }

    /**
     * download_icon: the first of the five best candidates that is an
     * image, and its type.
     *
     * @return array{string, string}
     *
     * @throws HttpRequestFailed
     */
    private function downloadIcon(string $domain, float $deadline): array
    {
        [$icons, $referer] = $this->iconUrls($domain, $deadline);
        $icons = array_slice($icons, 0, 5);

        foreach ($icons as $index => [, $href]) {
            if (str_starts_with($href, 'data:image')) {
                $buffer = DataUrl::process($href)?->decode();
                if ($buffer === null) {
                    Log::debug('Extracted icon from data:image uri is invalid');

                    continue;
                }
                // The minimum size of an icon in a data URI.
                if (strlen($buffer) < 67) {
                    continue;
                }
            } else {
                Log::debug("Trying {$href}");
                try {
                    $response = $this->fetch($href, $referer, $deadline);
                } catch (HttpRequestFailed $failed) {
                    // Make sure all icons are checked before returning an error, unless the host is blocked.
                    if ($index === count($icons) - 1 || $failed instanceof BlockedHost) {
                        throw $failed;
                    }
                    Log::warning("Unable to download icon: {$failed->getMessage()}");

                    continue;
                }
                // 5120KB/5MB for each icon max (Same as icons.bitwarden.net).
                $buffer = $response->read(5120 * 1024);
            }

            $type = self::iconType($buffer);
            if ($type === null) {
                Log::debug("Icon candidate for {$domain} is not a valid image type");

                continue;
            }
            if ($type === 'svg+xml') {
                $buffer = SvgFilter::filter($buffer);
                if ($buffer === null || $buffer === '') {
                    Log::debug("SVG icon candidate for {$domain} could not be sanitized");

                    continue;
                }
            }
            Log::info("Found valid icon for {$domain}");

            return [$buffer, $type];
        }

        throw new HttpRequestFailed("Empty response or unable find a valid icon for {$domain}");
    }

    /**
     * The first page of the URLs that can be fetched, or the last failure.
     *
     * @param  non-empty-list<string>  $urls
     */
    private function firstPage(array $urls, float $deadline): HttpResponse|HttpRequestFailed
    {
        $failure = null;
        foreach ($urls as $url) {
            try {
                return $this->fetch($url, '', $deadline);
            } catch (HttpRequestFailed $failed) {
                $failure = $failed;
            }
        }

        return $failure;
    }

    /**
     * When a download stops. ICON_DOWNLOAD_TIMEOUT bounds each request, as in
     * Vaultwarden, which waits asynchronously. Here a PHP worker waits, so the
     * page and icon requests of one download also share a deadline: twice that
     * time, enough for a request that runs out of time and the one after it.
     */
    private function deadline(): float
    {
        return microtime(true) + 2 * $this->config->int('icon_download_timeout');
    }

    /**
     * A request that ends at the download's deadline; past it, none is made.
     *
     * @throws HttpRequestFailed
     */
    private function fetch(string $url, string $referer, float $deadline): HttpResponse
    {
        $remaining = $deadline - microtime(true);
        if ($remaining <= 0) {
            throw new HttpRequestFailed("Icon download timed out before {$url}");
        }

        return $this->client->get($url, $referer, $remaining);
    }

    /**
     * icon_is_negcached: whether a download failed less than ICON_CACHE_NEGTTL ago. An older marker is removed.
     */
    private function isNegcached(string $path): bool
    {
        $marker = "{$path}.miss";
        $expired = $this->isExpired($marker, $this->config->int('icon_cache_negttl'));
        if ($expired === true) {
            if (! @unlink($this->file($marker))) {
                Log::error("Could not remove negative cache indicator for icon {$path}");
            }

            return false;
        }

        return $expired === false;
    }

    /**
     * get_cached_icon: the cached icon unless it is older than ICON_CACHE_TTL.
     */
    private function cachedIcon(string $path): ?string
    {
        if ($this->isExpired($path, $this->config->int('icon_cache_ttl')) ?? true) {
            return null;
        }
        $icon = @file_get_contents($this->file($path));

        return $icon === false ? null : $icon;
    }

    /**
     * file_is_expired: null when the file is missing or was modified in the future.
     */
    private function isExpired(string $path, int $ttl): ?bool
    {
        clearstatcache(true, $this->file($path));
        $modified = @filemtime($this->file($path));
        if ($modified === false || $modified > time()) {
            return null;
        }

        return $ttl > 0 && $ttl <= time() - $modified;
    }

    private function save(string $path, string $icon): void
    {
        $folder = $this->config->path('icon_cache_folder');
        if (! is_dir($folder)) {
            @mkdir($folder, 0777, true);
        }
        if (@file_put_contents($this->file($path), $icon) === false) {
            Log::warning("Unable to save icon: {$path}");
        }
    }

    private function file(string $path): string
    {
        return $this->config->path('icon_cache_folder').DIRECTORY_SEPARATOR.$path;
    }

    /**
     * std::str::from_utf8(..).unwrap_or_default().
     */
    private static function utf8OrEmpty(string $bytes): string
    {
        return mb_check_encoding($bytes, 'UTF-8') ? $bytes : '';
    }
}
