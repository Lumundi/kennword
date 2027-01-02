<?php

namespace App\Auth;

use App\Models\CustomPermission;

/**
 * auth::AccessImportExportHeaders: for the routes that export the vault of an organization.
 */
final readonly class AccessImportExportHeaders extends PermissionHeaders
{
    protected static function permission(): CustomPermission
    {
        return CustomPermission::AccessImportExport;
    }
}
