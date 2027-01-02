<?php

namespace App\Auth;

use App\Models\CustomPermission;

/**
 * auth::ManagePoliciesHeaders: for the routes that manage the policies of an organization.
 */
final readonly class ManagePoliciesHeaders extends PermissionHeaders
{
    protected static function permission(): CustomPermission
    {
        return CustomPermission::ManagePolicies;
    }
}
