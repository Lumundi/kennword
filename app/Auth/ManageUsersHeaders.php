<?php

namespace App\Auth;

use App\Models\CustomPermission;

/**
 * auth::ManageUsersHeaders: for the routes that manage the members of an organization.
 */
final readonly class ManageUsersHeaders extends PermissionHeaders
{
    protected static function permission(): CustomPermission
    {
        return CustomPermission::ManageUsers;
    }
}
