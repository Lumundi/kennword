<?php

namespace App\Support;

/**
 * Why a logout is pushed (LogOutReason in src/api/notifications.rs); a plain one has no reason.
 */
enum LogOutReason: int
{
    case KdfChange = 0;
    case KeyRotation = 1;
}
