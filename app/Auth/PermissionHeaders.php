<?php

namespace App\Auth;

use App\Http\HttpStatus;
use App\Models\CustomPermission;
use App\Models\Membership;
use Illuminate\Http\Request;

/**
 * auth::permission_headers!: a confirmed admin or owner, or a confirmed Custom
 * member with the permission of the guard. Like Bitwarden, others get a 403.
 */
abstract readonly class PermissionHeaders extends OrgHeaders
{
    abstract protected static function permission(): CustomPermission;

    /**
     * @throws HttpStatus
     */
    final protected function check(Request $request): void
    {
        $admin = $this->isConfirmed() && $this->membership->atLeast(Membership::TYPE_ADMIN);
        if (! $admin && ! $this->membership->hasCustomPermission(static::permission())) {
            throw new HttpStatus(403, 'The current user is missing the permission for this endpoint');
        }
    }
}
