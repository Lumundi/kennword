<?php

namespace App\Auth;

use App\Models\CustomPermission;
use App\Models\Membership;
use App\Models\OrgCollection;

/**
 * What a route does with its collection, which decides what a Custom member
 * needs for it (auth::CollectionAction).
 */
enum CollectionAction
{
    case Edit;
    case Read;
    case ReadAccess;
    case Delete;

    /**
     * auth::member_may: whether the member, if confirmed, may do this with a
     * collection of its organization.
     *
     * Owners, admins and managers manage collections by their role, by access
     * to all or by the manage option. Below them every member may edit and
     * read those they have the manage option on; a Custom member may also edit
     * any with Edit any collection, and read them with Delete any collection.
     * Deleting needs Delete any collection: the clients are told that deletion
     * is limited, so the manage option does not allow it.
     */
    public function allowedFor(Membership $member, string $collectionUuid): bool
    {
        if ($member->status !== Membership::STATUS_CONFIRMED || OrgCollection::findByUuidAndOrg($collectionUuid, $member->org_uuid) === null) {
            return false;
        }
        if ($member->atLeast(Membership::TYPE_MANAGER)) {
            return OrgCollection::isCollManageableByUser($collectionUuid, $member->user_uuid);
        }
        // A user's access to all only extends its own vault and manages nothing. While it lasts, the manage option
        // does not count either, as in ManagerHeadersLoose.
        if ($member->hasFullAccess()) {
            return false;
        }

        $any = match ($this) {
            self::Delete => $member->hasCustomPermission(CustomPermission::DeleteAnyCollection),
            self::Edit => $member->canEditAnyCollection(),
            self::Read => $member->canViewAllCollectionAccessDetails(),
            // Like Bitwarden, not with Manage users alone.
            self::ReadAccess => $member->canViewAllCollections(),
        };

        return $any || ($this !== self::Delete
            && in_array($collectionUuid, OrgCollection::findExplicitlyManageableByUser($member->org_uuid, $member->user_uuid), true));
    }
}
