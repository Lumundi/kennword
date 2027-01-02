<?php

namespace App\Auth;

use App\Http\Unauthorized;
use App\Models\Membership;
use App\Models\OrgCollection;
use Illuminate\Http\Request;

/**
 * auth::ManagerHeadersLoose: for requests without a collection to check. A
 * confirmed manager, admin or owner, a Custom member, or any member who
 * manages a collection; the routes check what each of them may do.
 */
final readonly class ManagerHeadersLoose extends OrgHeaders
{
    protected function check(Request $request): void
    {
        if (! $this->isConfirmed() || ! ($this->membership->atLeast(Membership::TYPE_MANAGER) || $this->isCustom() || $this->managesCollection())) {
            throw new Unauthorized('You need to be a Manager, Admin or Owner, or to manage a collection, to call this endpoint');
        }
    }

    private function isCustom(): bool
    {
        return $this->membership->atype === Membership::TYPE_CUSTOM && Membership::customRolesEnabled();
    }

    /**
     * auth::is_collection_manager. A user's access to all collections only
     * extends its own vault and never counts: these routes would take it for
     * the organization-wide access of an admin.
     */
    private function managesCollection(): bool
    {
        return ! $this->membership->hasFullAccess()
            && OrgCollection::findExplicitlyManageableByUser($this->membership->org_uuid, $this->membership->user_uuid) !== [];
    }
}
