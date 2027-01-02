<?php

namespace App\Auth;

use App\Models\CustomPermission;

/**
 * auth::ManageGroupsHeaders: for the routes that manage the groups of an organization.
 */
final readonly class ManageGroupsHeaders extends PermissionHeaders
{
    protected static function permission(): CustomPermission
    {
        return CustomPermission::ManageGroups;
    }
}
