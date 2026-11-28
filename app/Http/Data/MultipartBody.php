<?php

namespace App\Http\Data;

use Closure;
use Illuminate\Http\Request;
use RequestParseBodyException;

/**
 * The fields and files of a multipart POST body. PHP parses them before the request starts, unless
 * enable_post_data_reading is off: then they are parsed here, when a handler asks for them after its
 * request guards, as Rocket's Form guard reads a body only then.
 */
final class MultipartBody
{
    private const string PARSED = 'kennword.multipart_parsed';

    /**
     * Stands in for request_parse_body() in tests, which run without a request body.
     *
     * @var (Closure(): array{0: array<array-key, mixed>, 1: array<array-key, mixed>})|null
     */
    public static ?Closure $parser = null;

    /**
     * Fill the request's fields and files from the body, if PHP left it unread.
     */
    public static function load(Request $request): void
    {
        if ($request->getRealMethod() !== 'POST' || $request->attributes->getBoolean(self::PARSED)
            || ! str_starts_with(strtolower((string) $request->headers->get('Content-Type')), 'multipart/form-data')
            || (self::$parser === null && filter_var(ini_get('enable_post_data_reading'), FILTER_VALIDATE_BOOL))) {
            return;
        }
        $request->attributes->set(self::PARSED, true);

        try {
            [$fields, $files] = self::$parser !== null ? (self::$parser)() : @request_parse_body();
        } catch (RequestParseBodyException $exception) {
            // PHP's own parsing leaves such a body out with a warning, a body above post_max_size for example.
            logger()->warning("The multipart body could not be read: {$exception->getMessage()}");

            return;
        }

        $request->request->replace(self::named($fields));
        $request->files->replace(self::named($files));
    }

    /**
     * The values under string names, as the request's bags hold them: PHP turns a numeric name into an integer key.
     *
     * @param  array<array-key, mixed>  $values
     * @return array<string, mixed>
     */
    private static function named(array $values): array
    {
        $named = [];
        foreach ($values as $name => $value) {
            $named[(string) $name] = $value;
        }

        return $named;
    }
}
