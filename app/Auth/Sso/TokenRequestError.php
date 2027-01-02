<?php

namespace App\Auth\Sso;

use RuntimeException;

/**
 * RequestTokenError of oauth2: why a token request failed, in its Display form.
 */
final class TokenRequestError extends RuntimeException
{
    /**
     * @param  int  $status  refresh_error_status: 400 when the provider refused the token, 503 when it could not handle the request
     */
    public function __construct(string $message, public readonly int $status)
    {
        parent::__construct($message);
    }
}
