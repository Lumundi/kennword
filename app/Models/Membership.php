<?php

namespace App\Models;

use App\Config\Config;
use App\Http\ApiError;
use App\Http\Json;
use App\Support\Random;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Database\Query\JoinClause;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;

/**
 * A user's membership in an organization (Membership in
 * src/db/models/organization.rs). Revoking keeps the previous status, lowered
 * by 128.
 *
 * @property string $uuid
 * @property string $user_uuid
 * @property string $org_uuid
 * @property bool $access_all
 * @property ?string $akey
 * @property int $status
 * @property int $atype
 * @property ?string $reset_password_key
 * @property ?string $external_id
 * @property ?string $invited_by_email
 * @property ?string $v2_upgrade_token For the organization to get from the recovery key, which wraps the V1 user key, to the V2 one
 * @property bool $manage_users
 * @property bool $manage_groups
 * @property bool $manage_policies
 * @property bool $create_new_collections
 * @property bool $edit_any_collection
 * @property bool $delete_any_collection
 * @property bool $access_event_logs
 * @property bool $access_import_export
 * @property bool $access_reports
 * @property bool $manage_reset_password
 */
final class Membership extends Model
{
    public const int STATUS_REVOKED = -1;

    public const int STATUS_INVITED = 0;

    public const int STATUS_ACCEPTED = 1;

    public const int STATUS_CONFIRMED = 2;

    public const int TYPE_OWNER = 0;

    public const int TYPE_ADMIN = 1;

    public const int TYPE_USER = 2;

    /**
     * The legacy Manager role. The clients no longer know it and are shown a Custom role instead.
     */
    public const int TYPE_MANAGER = 3;

    /**
     * The most account recovery V2 upgrades one request reads or writes.
     */
    public const int MAX_V2_UPGRADES = 100;

    /**
     * Only granted while EXPERIMENTAL_CUSTOM_ROLES is enabled.
     */
    public const int TYPE_CUSTOM = 4;

    /**
     * Every role MembershipType knows; whoever has another stored one is let in nowhere.
     */
    public const array TYPES = [self::TYPE_OWNER, self::TYPE_ADMIN, self::TYPE_USER, self::TYPE_MANAGER, self::TYPE_CUSTOM];

    /**
     * ORG_ADMIN_ATYPES: the roles with authority over the whole organization,
     * for queries. `atype <= Admin` would match unknown values below, too.
     */
    public const array ADMIN_TYPES = [self::TYPE_OWNER, self::TYPE_ADMIN];

    /**
     * Revoking lowers the status by this much, restoring raises it again.
     */
    private const int ACTIVATE_REVOKE_DIFF = 128;

    /**
     * The statuses of members who accepted their invitation, revoked ones included.
     */
    private const array ACCEPTED_INVITATION_STATUSES = [
        self::STATUS_ACCEPTED,
        self::STATUS_CONFIRMED,
        self::STATUS_ACCEPTED - self::ACTIVATE_REVOKE_DIFF,
        self::STATUS_CONFIRMED - self::ACTIVATE_REVOKE_DIFF,
    ];

    /**
     * MembershipType::rank, the authority of the roles. A Custom member gets
     * its authority from its permissions, never from its role, so the role
     * itself is right above user and below manager.
     */
    private const array ACCESS_LEVEL = [self::TYPE_USER => 0, self::TYPE_CUSTOM => 1, self::TYPE_MANAGER => 2, self::TYPE_ADMIN => 3, self::TYPE_OWNER => 4];

    protected $table = 'users_organizations';

    protected $primaryKey = 'uuid';

    protected function casts(): array
    {
        return [
            'status' => 'integer',
            'atype' => 'integer',
            'access_all' => 'boolean',
            ...array_fill_keys(array_column(CustomPermission::cases(), 'value'), 'boolean'),
        ];
    }

    public static function new(string $userUuid, string $orgUuid, ?string $invitedByEmail): self
    {
        return new self([
            'uuid' => Random::uuid(),
            'user_uuid' => $userUuid,
            'org_uuid' => $orgUuid,
            'invited_by_email' => $invitedByEmail,
            'access_all' => false,
            'akey' => '',
            'status' => self::STATUS_ACCEPTED,
            'atype' => self::TYPE_USER,
            'reset_password_key' => null,
            'external_id' => null,
            'v2_upgrade_token' => null,
            ...array_fill_keys(array_column(CustomPermission::cases(), 'value'), false),
        ]);
    }

    /**
     * custom_roles_enabled(): nothing is ever granted through a Custom role otherwise.
     */
    public static function customRolesEnabled(): bool
    {
        return app(Config::class)->bool('experimental_custom_roles');
    }

    /**
     * MembershipType::from_str: a number or a name.
     */
    public static function typeFromString(string $type): ?int
    {
        return match ($type) {
            '0', 'Owner' => self::TYPE_OWNER,
            '1', 'Admin' => self::TYPE_ADMIN,
            '2', 'User' => self::TYPE_USER,
            '3', 'Manager' => self::TYPE_MANAGER,
            '4', 'Custom' => self::TYPE_CUSTOM,
            default => null,
        };
    }

    /**
     * MembershipType::requested: the role an invitation (without a current
     * member) or edit by the clients asks for. They know no Manager and show
     * one as a Custom member, so a requested Custom role is the Manager unless
     * Custom roles are enabled, when $permissions are those requested with it.
     * A Manager or Custom member keeps the role when the request repeats it,
     * so that an unrelated edit never turns one into the other; a Manager only
     * becomes a Custom member when the permissions it is shown with change.
     *
     * @param  list<CustomPermission>|null  $permissions  Null while Custom roles are disabled
     */
    public static function requestedType(int $requested, ?self $current, ?array $permissions): int
    {
        return match (true) {
            $requested !== self::TYPE_CUSTOM => $requested,
            $current?->atype === self::TYPE_CUSTOM => self::TYPE_CUSTOM,
            $permissions === null => self::TYPE_MANAGER,
            $current?->atype === self::TYPE_MANAGER => self::samePermissions($permissions, $current->legacyManagerPermissions()) ? self::TYPE_MANAGER : self::TYPE_CUSTOM,
            default => self::TYPE_CUSTOM,
        };
    }

    /**
     * `type >= other` of MembershipType, by access; unknown types are below nothing.
     */
    public static function typeAtLeast(int $type, int $other): bool
    {
        $own = self::ACCESS_LEVEL[$type] ?? null;

        return $own !== null && $own >= self::ACCESS_LEVEL[$other];
    }

    /**
     * `self.atype < other`: an i32 that is no type counts as below.
     */
    public function typeBelow(int $type): bool
    {
        $own = self::ACCESS_LEVEL[$this->atype] ?? null;

        return $own === null || $own < self::ACCESS_LEVEL[$type];
    }

    public function atLeast(int $type): bool
    {
        return self::typeAtLeast($this->atype, $type);
    }

    public function hasFullAccess(): bool
    {
        return ($this->access_all || $this->atLeast(self::TYPE_ADMIN)) && $this->status === self::STATUS_CONFIRMED;
    }

    /**
     * Whether the member may edit every collection and its items in the Admin
     * Console: with full access, or a Custom member with Edit any collection.
     * Unlike full access, the permission adds nothing to the member's vault.
     */
    public function canEditAnyCollection(): bool
    {
        return $this->hasFullAccess() || $this->hasCustomPermission(CustomPermission::EditAnyCollection);
    }

    /**
     * Whether the member may see every collection and who has access to it.
     * Deleting any collection needs that, but not the items in them.
     */
    public function canViewAllCollections(): bool
    {
        return $this->canEditAnyCollection() || $this->hasCustomPermission(CustomPermission::DeleteAnyCollection);
    }

    /**
     * Whether the member may read the member and group assignments of every
     * collection. Manage users allows that, but neither listing nor editing
     * them all.
     */
    public function canViewAllCollectionAccessDetails(): bool
    {
        return $this->canViewAllCollections() || $this->hasCustomPermission(CustomPermission::ManageUsers);
    }

    /**
     * Whether the member may list every collection, without who has access.
     * Managing groups and import/export need the list, but allow neither
     * editing a collection nor its items.
     */
    public function canListAllCollections(): bool
    {
        return $this->canViewAllCollections()
            || $this->hasCustomPermission(CustomPermission::ManageGroups)
            || $this->hasCustomPermission(CustomPermission::AccessImportExport);
    }

    /**
     * Whether the member may list every cipher of the organization: who may
     * edit any collection, and Custom members with Access import/export, as
     * the export holds them all, or Access reports, as the reports read them
     * all. It adds nothing to the member's vault.
     */
    public function canListAllCiphers(): bool
    {
        return $this->canEditAnyCollection()
            || $this->hasCustomPermission(CustomPermission::AccessImportExport)
            || $this->hasCustomPermission(CustomPermission::AccessReports);
    }

    /**
     * Whether the member may act with the permission: only a Custom role
     * grants one, only while Custom roles are enabled, and like any other
     * authority only to a confirmed member.
     */
    public function hasCustomPermission(CustomPermission $permission): bool
    {
        return $this->status === self::STATUS_CONFIRMED && $this->grantsCustomPermission($permission);
    }

    /**
     * Whether the member may act with every permission stored for the other.
     */
    public function hasCustomPermissionsOf(self $other): bool
    {
        return array_all(CustomPermission::cases(), fn (CustomPermission $permission): bool => ! $other->customPermission($permission) || $this->hasCustomPermission($permission));
    }

    private function grantsCustomPermission(CustomPermission $permission): bool
    {
        return $this->atype === self::TYPE_CUSTOM && $this->customPermission($permission) && self::customRolesEnabled();
    }

    private function customPermission(CustomPermission $permission): bool
    {
        return $this->getAttribute($permission->value) === true;
    }

    /**
     * Membership::set_type: nothing the old role carried survives a change of
     * the role, so that changing it back starts without permissions. A Custom
     * role never has the access to all collections of the older roles.
     */
    public function setType(int $type): void
    {
        if ($this->atype !== $type) {
            $this->setCustomPermissions([]);
        }
        if ($type === self::TYPE_CUSTOM) {
            $this->access_all = false;
        }
        $this->atype = $type;
    }

    /**
     * Membership::change_type: the access to all collections follows the new
     * role. The caller logs the event and saves the member.
     *
     * @param  bool  $managesAllCollections  Whether a Manager gets access to all collections
     * @param  list<CustomPermission>|null  $permissions  The new ones of a Custom member, null to keep them
     *
     * @throws ApiError
     */
    public function changeType(int $type, bool $managesAllCollections, ?array $permissions): void
    {
        if ($this->atype === self::TYPE_OWNER && $type !== self::TYPE_OWNER && $this->status === self::STATUS_CONFIRMED
            && self::countConfirmedByOrgAndType($this->org_uuid, self::TYPE_OWNER) <= 1) {
            throw ApiError::message("Can't change the type of the last owner");
        }

        $this->setType($type);
        $this->access_all = self::typeAtLeast($type, self::TYPE_ADMIN) || ($type === self::TYPE_MANAGER && $managesAllCollections);
        if ($permissions !== null && $type === self::TYPE_CUSTOM) {
            $this->setCustomPermissions($permissions);
        }

        // After the change: owners and admins are exempt.
        OrgPolicy::checkUserAllowed($this, 'modify');
    }

    /**
     * Exactly these permissions.
     *
     * @param  list<CustomPermission>  $permissions
     */
    public function setCustomPermissions(array $permissions): void
    {
        foreach (CustomPermission::cases() as $permission) {
            $this->setAttribute($permission->value, in_array($permission, $permissions, true));
        }
    }

    /**
     * Membership::custom_role_conversion_loss: why this Manager cannot become
     * a Custom member with the permissions without losing what it may do now.
     * A Custom role has no access to all collections, which also puts them all
     * into the Manager's own vault, unless the permissions it is shown as are
     * given up as well. And it only manages every collection with Edit any
     * collection, not through a group with access to all.
     *
     * @param  list<CustomPermission>  $permissions
     */
    public function customRoleConversionLoss(array $permissions): ?string
    {
        if ($this->atype !== self::TYPE_MANAGER) {
            return null;
        }
        if ($this->access_all && array_all($this->legacyManagerPermissions(), static fn (CustomPermission $permission): bool => in_array($permission, $permissions, true))) {
            return "This Manager has access to all collections, which a Custom member can't have: the collections they aren't assigned to would "
                .'disappear from their vault. Uncheck Manage all collections for them to give that access up, or keep the Manager role.';
        }
        if (! in_array(CustomPermission::EditAnyCollection, $permissions, true) && GroupUser::hasFullAccessByMember($this->org_uuid, $this->uuid)) {
            return 'This Manager manages every collection through a group with access to all collections, which a Custom member only does with '
                .'Edit any collection. Grant that permission, or remove them from the group first.';
        }

        return null;
    }

    /**
     * What the "Manage all collections" a Manager is shown with stands for: its access to all.
     *
     * @return list<CustomPermission>
     */
    public function legacyManagerPermissions(): array
    {
        return $this->atype === self::TYPE_MANAGER && $this->access_all
            ? [CustomPermission::CreateNewCollections, CustomPermission::EditAnyCollection, CustomPermission::DeleteAnyCollection]
            : [];
    }

    /**
     * The permissions the clients are shown, a Manager as a Custom member.
     *
     * @return list<CustomPermission>
     */
    public function shownCustomPermissions(): array
    {
        return $this->atype === self::TYPE_MANAGER
            ? $this->legacyManagerPermissions()
            : array_values(array_filter(CustomPermission::cases(), $this->grantsCustomPermission(...)));
    }

    /**
     * @param  list<CustomPermission>  $one
     * @param  list<CustomPermission>  $other
     */
    private static function samePermissions(array $one, array $other): bool
    {
        return array_all(CustomPermission::cases(), static fn (CustomPermission $permission): bool => in_array($permission, $one, true) === in_array($permission, $other, true));
    }

    /**
     * Whether the external id changed; no blank ones in the database.
     */
    public function setExternalId(?string $externalId): bool
    {
        $externalId = $externalId === null || trim($externalId) === '' ? null : $externalId;
        if ($this->external_id === $externalId) {
            return false;
        }
        $this->external_id = $externalId;

        return true;
    }

    /**
     * The clients are shown a manager as a custom member.
     */
    public function typeManagerAsCustom(): int
    {
        return $this->atype === self::TYPE_MANAGER ? self::TYPE_CUSTOM : $this->atype;
    }

    /**
     * The status clients see: -1 for every revoked one.
     */
    public function displayStatus(): int
    {
        return $this->status < self::STATUS_REVOKED ? self::STATUS_REVOKED : $this->status;
    }

    public function unrevokedStatus(): int
    {
        return $this->status <= self::STATUS_REVOKED ? $this->status + self::ACTIVATE_REVOKE_DIFF : $this->status;
    }

    /**
     * Membership::has_accepted_invitation of Vaultwarden 1.38.0: accepted or
     * confirmed, also while revoked.
     */
    public function hasAcceptedInvitation(): bool
    {
        return in_array($this->status, self::ACCEPTED_INVITATION_STATUSES, true);
    }

    public function restore(): bool
    {
        if ($this->status < self::STATUS_INVITED) {
            $this->status += self::ACTIVATE_REVOKE_DIFF;

            return true;
        }

        return false;
    }

    /**
     * Membership::to_json, the ProfileOrganizationResponseModel.
     *
     * @return array<string, mixed>
     */
    public function toApiProfile(): array
    {
        $org = Organization::findByUuid($this->org_uuid) ?? throw new \LogicException("Organization {$this->org_uuid} of membership {$this->uuid} is missing");
        $config = app(Config::class);

        return Json::sorted([
            'id' => $this->org_uuid,
            'identifier' => null,
            'name' => $org->name,
            // The web vault's maxEmailsCount.
            'seats' => 20,
            'maxCollections' => null,
            'usersGetPremium' => true,
            'use2fa' => true,
            'useDirectory' => false,
            'useEvents' => $config->bool('org_events_enabled'),
            'useGroups' => $config->bool('org_groups_enabled'),
            'useTotp' => true,
            'useScim' => false,
            'usePolicies' => true,
            'useApi' => true,
            'selfHost' => true,
            'hasPublicAndPrivateKeys' => $org->private_key !== null && $org->public_key !== null,
            'organizationKeyId' => $org->key_id,
            'resetPasswordEnrolled' => $this->reset_password_key !== null,
            'useResetPassword' => $config->mailEnabled(),
            'ssoBound' => false,
            'useSso' => false,
            'ssoEnabled' => false,
            'useKeyConnector' => false,
            'useSecretsManager' => false,
            'usePasswordManager' => true,
            'useCustomPermissions' => true,
            'useActivateAutofillPolicy' => false,
            'useAdminSponsoredFamilies' => false,
            'useRiskInsights' => false,
            'useDisableSMAdsForUsers' => true,
            'useInviteLinks' => false,
            'useMyItems' => true,
            'useOrganizationDomains' => false,
            'usePam' => false,
            'usePhishingBlocker' => false,
            'useAutomaticUserConfirmation' => false,
            'organizationUserId' => $this->uuid,
            'providerId' => null,
            'providerName' => null,
            'providerType' => null,
            'familySponsorshipFriendlyName' => null,
            'familySponsorshipAvailable' => false,
            'isAdminInitiated' => false,
            // The enterprise tier.
            'productTierType' => 3,
            'keyConnectorEnabled' => false,
            'keyConnectorUrl' => null,
            'familySponsorshipLastSyncDate' => null,
            'familySponsorshipValidUntil' => null,
            'familySponsorshipToDelete' => null,
            'accessSecretsManager' => false,
            'accessPam' => false,
            // Only managers with access to all may create collections.
            'limitCollectionCreation' => $this->typeBelow(self::TYPE_MANAGER) || ! $this->access_all,
            'limitCollectionDeletion' => true,
            'limitItemDeletion' => false,
            'allowAdminAccessToAllCollectionItems' => true,
            'userIsClaimedByOrganization' => false,
            'permissions' => $this->permissionsJson(),
            'maxStorageGb' => 32767,
            'userId' => $this->user_uuid,
            // Accepted members have no key yet.
            'key' => $this->akey === '' || $this->akey === null ? null : $this->akey,
            'status' => $this->status,
            'type' => $this->typeManagerAsCustom(),
            'enabled' => true,
            'object' => 'profileOrganization',
        ]);
    }

    /**
     * Membership::to_json_details_for_admin: how admins see a member.
     *
     * @return array<string, mixed>
     */
    public function toApiDetailsForAdmin(bool $includeCollections, bool $includeGroups): array
    {
        $user = User::findByUuid($this->user_uuid) ?? throw new \LogicException("User {$this->user_uuid} of membership {$this->uuid} is missing");

        $groups = $includeGroups && Group::enabled()
            ? array_map(static fn (GroupUser $groupUser): string => $groupUser->groupUuid, GroupUser::findByMember($this->uuid))
            : [];
        // Whatever the member's status: admins look at other members here.
        $fullAccessGroup = Group::enabled() && GroupUser::hasFullAccessByMember($this->org_uuid, $this->uuid);

        // Only the collections assigned to the member itself, and none with
        // full access; those of groups come with the groups.
        $collections = [];
        if ($includeCollections && ! $fullAccessGroup && ! $this->access_all) {
            // The member's My Items are no part of its collection access.
            $myItems = OrgCollection::findDefaultByUserAndOrg($this->user_uuid, $this->org_uuid)?->uuid;
            foreach (CollectionUser::findByOrganizationAndUserUuid($this->org_uuid, $this->user_uuid) as $access) {
                if ($access->collectionUuid === $myItems) {
                    continue;
                }
                $collections[] = [
                    'hidePasswords' => $access->hidePasswords,
                    'id' => $access->collectionUuid,
                    'manage' => $access->manage,
                    'readOnly' => $access->readOnly,
                ];
            }
        }

        return Json::sorted([
            'id' => $this->uuid,
            'userId' => $this->user_uuid,
            'name' => $this->unrevokedStatus() >= self::STATUS_ACCEPTED ? $user->name : null,
            'email' => $user->email,
            'externalId' => $this->external_id,
            'avatarColor' => $user->avatar_color,
            'groups' => $groups,
            'collections' => $collections,
            'status' => $this->displayStatus(),
            'type' => $this->typeManagerAsCustom(),
            'twoFactorEnabled' => TwoFactor::findByUser($user->uuid)->isNotEmpty(),
            'resetPasswordEnrolled' => $this->reset_password_key !== null,
            'hasMasterPassword' => $user->password_hash !== '',
            // Only when there are any; clients assume false otherwise.
            'permissions' => $this->shownCustomPermissions() === [] ? null : $this->permissionsJson(),
            'ssoBound' => false,
            'claimedByOrganization' => false,
            'usesKeyConnector' => false,
            'accessSecretsManager' => false,
            'object' => 'organizationUserUserDetails',
        ]);
    }

    /**
     * Membership::to_json_mini_details
     *
     * @return array<string, mixed>
     */
    public function toApiMiniDetails(): array
    {
        $user = User::findByUuid($this->user_uuid) ?? throw new \LogicException("User {$this->user_uuid} of membership {$this->uuid} is missing");

        return Json::sorted([
            'id' => $this->uuid,
            'userId' => $this->user_uuid,
            'type' => $this->typeManagerAsCustom(),
            'status' => $this->displayStatus(),
            'name' => $user->name,
            'email' => $user->email,
            'object' => 'organizationUserUserMiniDetails',
        ]);
    }

    /**
     * Membership::to_json_user_access_restrictions
     *
     * @return array<string, mixed>
     */
    public function toApiUserAccessRestrictions(CollectionUser $access): array
    {
        return ['hidePasswords' => $access->hidePasswords, 'id' => $this->uuid, 'manage' => $access->manage, 'readOnly' => $access->readOnly];
    }

    /**
     * Membership::custom_permissions_json
     *
     * @return array<string, bool>
     */
    private function permissionsJson(): array
    {
        $shown = $this->shownCustomPermissions();
        $permissions = ['manageScim' => false, 'manageSso' => false];
        foreach (CustomPermission::cases() as $permission) {
            $permissions[$permission->jsonKey()] = in_array($permission, $shown, true);
        }

        return $permissions;
    }

    public function revoke(): bool
    {
        if ($this->status > self::STATUS_REVOKED) {
            $this->status -= self::ACTIVATE_REVOKE_DIFF;

            return true;
        }

        return false;
    }

    /**
     * Saving also tells the member's clients to sync.
     *
     * @param  array<string, mixed>  $options
     *
     * @throws ApiError
     */
    public function save(array $options = []): bool
    {
        // It reaches every collection, which a Custom role only does through its permissions (setType).
        if ($this->atype === self::TYPE_CUSTOM && $this->access_all) {
            throw ApiError::message("A Custom role membership can't have access to all collections");
        }

        User::updateUuidRevision($this->user_uuid);
        $this->upsertRow(['uuid'], 'Error adding user to organization');

        return true;
    }

    /**
     * With its collection accesses and group memberships. The member's My
     * Items stay in the organization as a shared collection named by the
     * former member's email address, converted in the same transaction, so that
     * a failure leaves both as they were.
     *
     * @throws ApiError
     */
    public function deleteMembership(): void
    {
        User::updateUuidRevision($this->user_uuid);

        try {
            $converted = DB::transaction(function (): array {
                DB::table('groups_users')->where('users_organizations_uuid', $this->uuid)->delete();
                // Before the conversion: the lock of the row (on SQLite of the database) makes a concurrent
                // OrgCollection::createDefaultUserCollections() finish first, so that its collection is found
                // below, or wait and then find the member gone.
                self::query()->where('uuid', $this->uuid)->delete();

                $myItems = DB::table('collections')->where('org_uuid', $this->org_uuid)->where('default_user_uuid', $this->user_uuid);
                $converted = (clone $myItems)->pluck('uuid')->all();
                $myItems->update([
                    'default_user_uuid' => null,
                    'default_user_collection_email' => DB::table('users')->where('uuid', $this->user_uuid)->value('email'),
                ]);
                DB::table('users_collections')->where('user_uuid', $this->user_uuid)
                    ->whereIn('collection_uuid', DB::table('collections')->select('uuid')->where('org_uuid', $this->org_uuid))
                    ->delete();

                return array_values(array_filter($converted, is_string(...)));
            });
        } catch (QueryException) {
            throw ApiError::message('Error removing user from organization');
        }

        // Whoever reaches the former My Items now syncs them.
        foreach ($converted as $collectionUuid) {
            OrgCollection::findByUuid($collectionUuid)?->updateUsersRevision();
        }
    }

    /**
     * @throws ApiError
     */
    public static function deleteAllByOrganization(string $orgUuid): void
    {
        foreach (self::findByOrg($orgUuid) as $member) {
            $member->deleteMembership();
        }
    }

    /**
     * @throws ApiError
     */
    public static function deleteAllByUser(string $userUuid): void
    {
        foreach (self::query()->where('user_uuid', $userUuid)->get() as $member) {
            $member->deleteMembership();
        }
    }

    public static function findByUuid(string $uuid): ?self
    {
        return self::query()->where('uuid', $uuid)->first();
    }

    public static function findByUuidAndOrg(string $uuid, string $orgUuid): ?self
    {
        return self::query()->where('uuid', $uuid)->where('org_uuid', $orgUuid)->first();
    }

    public static function findByEmailAndOrg(string $email, string $orgUuid): ?self
    {
        $user = User::findByMail($email);

        return $user === null ? null : self::findByUserAndOrg($user->uuid, $orgUuid);
    }

    public static function findByExternalIdAndOrg(string $externalId, string $orgUuid): ?self
    {
        return self::query()->where('external_id', $externalId)->where('org_uuid', $orgUuid)->first();
    }

    /**
     * @return Collection<int, self>
     */
    public static function findByUser(string $userUuid): Collection
    {
        return self::query()->where('user_uuid', $userUuid)->get();
    }

    /**
     * The membership that is not revoked with the lowest type: owners first.
     */
    public static function findMainUserOrg(string $userUuid): ?self
    {
        return self::query()->where('user_uuid', $userUuid)->where('status', '>=', self::STATUS_INVITED)->orderBy('atype')->first();
    }

    public static function findByUserAndOrg(string $userUuid, string $orgUuid): ?self
    {
        return self::query()->where('user_uuid', $userUuid)->where('org_uuid', $orgUuid)->first();
    }

    public static function findConfirmedByUserAndOrg(string $userUuid, string $orgUuid): ?self
    {
        return self::query()->where('user_uuid', $userUuid)->where('org_uuid', $orgUuid)->where('status', self::STATUS_CONFIRMED)->first();
    }

    /**
     * @return Collection<int, self>
     */
    public static function findConfirmedByUser(string $userUuid): Collection
    {
        return self::query()->where('user_uuid', $userUuid)->where('status', self::STATUS_CONFIRMED)->get();
    }

    /**
     * @return Collection<int, self>
     */
    public static function findAcceptedAndConfirmedByUser(string $userUuid): Collection
    {
        return self::query()->where('user_uuid', $userUuid)->whereIn('status', [self::STATUS_ACCEPTED, self::STATUS_CONFIRMED])->get();
    }

    /**
     * @return Collection<int, self>
     */
    public static function findInvitedByUser(string $userUuid): Collection
    {
        return self::query()->where('user_uuid', $userUuid)->where('status', self::STATUS_INVITED)->get();
    }

    /**
     * Revoked, invited, accepted and confirmed.
     *
     * @return Collection<int, self>
     */
    public static function findAnyStateByUser(string $userUuid): Collection
    {
        return self::query()->where('user_uuid', $userUuid)->get();
    }

    /**
     * Members of the organization in any state.
     */
    public static function countByOrg(string $orgUuid): int
    {
        return self::query()->where('org_uuid', $orgUuid)->count();
    }

    public static function countAcceptedAndConfirmedByUser(string $userUuid, string $excludedOrgUuid): int
    {
        return self::query()->where('user_uuid', $userUuid)->where('org_uuid', '!=', $excludedOrgUuid)
            ->whereIn('status', [self::STATUS_ACCEPTED, self::STATUS_CONFIRMED])->count();
    }

    /**
     * The user's accepted and confirmed memberships in other organizations,
     * revoked ones included: what Bitwarden's single organization policy
     * counts when it is enabled and when a member joins.
     */
    public static function countAcceptedConfirmedOrRevokedByUser(string $userUuid, string $excludedOrgUuid): int
    {
        return self::query()->where('user_uuid', $userUuid)->where('org_uuid', '!=', $excludedOrgUuid)
            ->whereIn('status', self::ACCEPTED_INVITATION_STATUSES)->count();
    }

    /**
     * @return Collection<int, self>
     */
    public static function findByOrg(string $orgUuid): Collection
    {
        return self::query()->where('org_uuid', $orgUuid)->get();
    }

    /**
     * Confirmed owners and admins, and managers with access to all. Not the
     * Custom members with Edit any collection: the Admin Console sends this
     * list back when a collection is saved, which would assign them to it for
     * good, while the others are skipped for their access to all.
     *
     * @return Collection<int, self>
     */
    public static function findConfirmedAndManageAllByOrg(string $orgUuid): Collection
    {
        return self::query()->where('org_uuid', $orgUuid)->where('status', self::STATUS_CONFIRMED)
            ->where(static fn ($query) => $query->whereIn('atype', self::ADMIN_TYPES)
                ->orWhere(static fn ($query) => $query->where('atype', self::TYPE_MANAGER)->where('access_all', true)))
            ->get();
    }

    /**
     * Membership::find_pending_v2_upgrades: the next page of members whose
     * account recovery key still wraps their V1 user key. Re-wrapping it
     * needs the id of their V2 key, and only an owner sees owners.
     *
     * @return list<array{memberId: string, userKeyId: string, accountRecoveryKey: string, v2UpgradeToken: string}>
     */
    public static function findPendingV2Upgrades(string $orgUuid, bool $includeOwners, ?string $after): array
    {
        $accepted = [self::STATUS_ACCEPTED, self::STATUS_CONFIRMED];
        $query = DB::table('users_organizations')
            ->join('users', 'users.uuid', '=', 'users_organizations.user_uuid')
            ->where('users_organizations.org_uuid', $orgUuid)
            ->whereIn('users_organizations.status', [...$accepted, ...array_map(static fn (int $status): int => $status - self::ACTIVATE_REVOKE_DIFF, $accepted)])
            ->whereNotNull('users_organizations.v2_upgrade_token')
            ->whereNotNull('users_organizations.reset_password_key')
            ->whereNotNull('users.key_id')
            ->orderBy('users_organizations.uuid')
            ->limit(self::MAX_V2_UPGRADES)
            ->select('users_organizations.uuid', 'users.key_id', 'users_organizations.reset_password_key', 'users_organizations.v2_upgrade_token');
        if (! $includeOwners) {
            $query->where('users_organizations.atype', '!=', self::TYPE_OWNER);
        }
        if ($after !== null) {
            $query->where('users_organizations.uuid', '>', $after);
        }

        try {
            $rows = $query->get();
        } catch (QueryException) {
            // Like upstream's unwrap_or_default().
            return [];
        }
        $pending = [];
        foreach ($rows as $row) {
            if (is_string($row->uuid) && is_string($row->key_id) && is_string($row->reset_password_key) && is_string($row->v2_upgrade_token)) {
                $pending[] = ['memberId' => $row->uuid, 'userKeyId' => $row->key_id, 'accountRecoveryKey' => $row->reset_password_key, 'v2UpgradeToken' => $row->v2_upgrade_token];
            }
        }

        return $pending;
    }

    /**
     * Membership::apply_v2_upgrade: replaces the account recovery key, or
     * unenrolls the member without one, and uses up the upgrade token. Only
     * while nothing changed since the admin read the membership; returns
     * whether it applied. The caller updates the user's revision.
     *
     * @throws ApiError
     */
    public function applyV2Upgrade(bool $includeOwners, string $userKeyId, ?string $accountRecoveryKey): bool
    {
        $query = self::query()->where('uuid', $this->uuid)
            ->whereNotNull('v2_upgrade_token')
            ->whereNotNull('reset_password_key')
            ->whereExists(fn (QueryBuilder $users) => $users->selectRaw('1')->from('users')->where('uuid', $this->user_uuid)->where('key_id', $userKeyId));
        if (! $includeOwners) {
            $query->where('atype', '!=', self::TYPE_OWNER);
        }

        try {
            return $query->update(['reset_password_key' => $accountRecoveryKey, 'v2_upgrade_token' => null]) > 0;
        } catch (QueryException) {
            throw ApiError::message('Error saving membership');
        }
    }

    public static function countConfirmedByOrgAndType(string $orgUuid, int $type): int
    {
        return self::query()->where('org_uuid', $orgUuid)->where('atype', $type)->where('status', self::STATUS_CONFIRMED)->count();
    }

    /**
     * Confirmed members with access to all, or to the collection itself.
     *
     * @return Collection<int, self>
     */
    public static function findByCollectionAndOrg(string $collectionUuid, string $orgUuid): Collection
    {
        return self::query()
            ->select('users_organizations.*')
            ->leftJoin('users_collections', 'users_collections.user_uuid', '=', 'users_organizations.user_uuid')
            ->where('users_organizations.org_uuid', $orgUuid)
            ->where('users_organizations.status', self::STATUS_CONFIRMED)
            ->where(static fn ($query) => $query->where('users_organizations.access_all', true)->orWhere('users_collections.collection_uuid', $collectionUuid))
            ->get();
    }

    /**
     * Confirmed members who reach the cipher: with access to all, or through
     * one of its collections.
     *
     * @return Collection<int, self>
     */
    public static function findByCipherAndOrg(string $cipherUuid, string $orgUuid): Collection
    {
        return self::query()
            ->select('users_organizations.*')
            ->leftJoin('users_collections', 'users_collections.user_uuid', '=', 'users_organizations.user_uuid')
            ->leftJoin('ciphers_collections', function (JoinClause $join) use ($cipherUuid): void {
                $join->on('ciphers_collections.collection_uuid', '=', 'users_collections.collection_uuid')
                    ->where('ciphers_collections.cipher_uuid', '=', $cipherUuid);
            })
            ->where('users_organizations.org_uuid', $orgUuid)
            ->where('users_organizations.status', self::STATUS_CONFIRMED)
            ->where(static fn ($query) => $query->where('users_organizations.access_all', true)->orWhere('ciphers_collections.cipher_uuid', $cipherUuid))
            ->distinct()
            ->get();
    }

    /**
     * The confirmed members who reach the cipher through a group: one with
     * access to all, or with a collection of the cipher.
     *
     * @return Collection<int, self>
     */
    public static function findByCipherAndOrgWithGroup(string $cipherUuid, string $orgUuid): Collection
    {
        return self::query()
            ->select('users_organizations.*')
            ->join('groups_users', 'groups_users.users_organizations_uuid', '=', 'users_organizations.uuid')
            ->leftJoin('collections_groups', 'collections_groups.groups_uuid', '=', 'groups_users.groups_uuid')
            ->leftJoin('groups', function (JoinClause $join): void {
                $join->on('groups.uuid', '=', 'groups_users.groups_uuid')
                    ->on('groups.organizations_uuid', '=', 'users_organizations.org_uuid');
            })
            ->leftJoin('ciphers_collections', function (JoinClause $join) use ($cipherUuid): void {
                $join->on('ciphers_collections.collection_uuid', '=', 'collections_groups.collections_uuid')
                    ->where('ciphers_collections.cipher_uuid', '=', $cipherUuid);
            })
            ->where('users_organizations.org_uuid', $orgUuid)
            ->where('users_organizations.status', self::STATUS_CONFIRMED)
            ->where(static fn ($query) => $query->where('groups.access_all', true)->orWhere('ciphers_collections.cipher_uuid', $cipherUuid))
            ->distinct()
            ->get();
    }

    /**
     * @throws ApiError
     */
    public static function acceptUserInvitations(string $userUuid): void
    {
        try {
            self::query()->where('user_uuid', $userUuid)->where('status', self::STATUS_INVITED)
                ->update(['status' => self::STATUS_ACCEPTED]);
        } catch (QueryException) {
            throw ApiError::message('Error confirming invitations');
        }
    }

    /**
     * Accepted and confirmed memberships in organizations where a policy is enabled.
     *
     * @return Collection<int, self>
     */
    public static function findByUserAndPolicy(string $userUuid, int $policyType): Collection
    {
        try {
            return self::query()
                ->select('users_organizations.*')
                ->join('org_policies', function (JoinClause $join) use ($userUuid, $policyType): void {
                    $join->on('org_policies.org_uuid', '=', 'users_organizations.org_uuid')
                        ->where('users_organizations.user_uuid', '=', $userUuid)
                        ->where('org_policies.atype', '=', $policyType)
                        ->where('org_policies.enabled', '=', true);
                })
                ->whereIn('users_organizations.status', [self::STATUS_ACCEPTED, self::STATUS_CONFIRMED])
                ->get();
        } catch (QueryException) {
            return new Collection;
        }
    }
}
