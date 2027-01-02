<?php

namespace App\Auth;

use App\Models\CustomPermission;

/**
 * auth::ManageResetPasswordHeaders: for the routes that recover the accounts of the members.
 */
final readonly class ManageResetPasswordHeaders extends PermissionHeaders
{
    protected static function permission(): CustomPermission
    {
        return CustomPermission::ManageResetPassword;
    }
}
