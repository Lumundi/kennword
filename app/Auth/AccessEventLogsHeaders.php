<?php

namespace App\Auth;

use App\Models\CustomPermission;

/**
 * auth::AccessEventLogsHeaders: for the routes that read the event logs of an organization.
 */
final readonly class AccessEventLogsHeaders extends PermissionHeaders
{
    protected static function permission(): CustomPermission
    {
        return CustomPermission::AccessEventLogs;
    }
}
