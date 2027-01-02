<?php

namespace App\Models;

use App\Http\ApiError;
use App\Http\Json;
use App\Support\Random;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Query\JoinClause;
use Illuminate\Database\QueryException;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;

/**
 * A collection of an organization (Collection in src/db/models/collection.rs;
 * renamed so that it does not shadow Eloquent's collections). Members reach
 * it directly or, with ORG_GROUPS_ENABLED, through their groups. Access to
 * all collections and admin rights do not reach the members' My Items
 * (Bitwarden's default user collections), which only their owners have.
 *
 * @property string $uuid
 * @property string $org_uuid
 * @property string $name
 * @property ?string $external_id
 * @property ?string $default_user_uuid The member whose My Items this is, null for a shared collection
 * @property ?string $default_user_collection_email Of the former owner of My Items that became a shared collection
 */
final class OrgCollection extends Model
{
    protected $table = 'collections';

    protected $primaryKey = 'uuid';

    public static function new(string $orgUuid, string $name, ?string $externalId): self
    {
        return new self([
            'uuid' => Random::uuid(),
            'org_uuid' => $orgUuid,
            'name' => $name,
            // No blank strings in the database.
            'external_id' => $externalId === null || trim($externalId) === '' ? null : $externalId,
            'default_user_uuid' => null,
            'default_user_collection_email' => null,
        ]);
    }

    /**
     * Whether this is a member's My Items.
     */
    public function isDefaultUserCollection(): bool
    {
        return $this->default_user_uuid !== null;
    }

    /**
     * Collection::check_cipher_assignment: an item that is only in shared
     * collections cannot be put into My Items, nor can one of another
     * member's My Items, which the acting user may administer but not see.
     *
     * @param  list<string>  $currentCollections  The item's collections the acting user sees
     * @param  list<string>  $cipherMyItems  All My Items the item is in
     *
     * @throws ApiError
     */
    public function checkCipherAssignment(array $currentCollections, array $cipherMyItems): void
    {
        if (! $this->isDefaultUserCollection()) {
            return;
        }
        if ($currentCollections !== [] && ! in_array($this->uuid, $currentCollections, true)) {
            throw ApiError::message('The cipher(s) cannot be assigned to a default collection when only assigned to non-default collections.');
        }
        if (array_diff($cipherMyItems, [$this->uuid]) !== []) {
            throw ApiError::message("The cipher(s) cannot be assigned to a default collection when in another member's default collection.");
        }
    }

    /**
     * Collection::to_json
     *
     * @return array<string, mixed>
     */
    public function toApi(): array
    {
        return Json::sorted([
            'externalId' => $this->external_id,
            'id' => $this->uuid,
            'organizationId' => $this->org_uuid,
            'name' => $this->name,
            // 0 for a shared collection, 1 for My Items.
            'type' => $this->isDefaultUserCollection() ? 1 : 0,
            // The clients show it as the name.
            'defaultUserCollectionEmail' => $this->default_user_collection_email,
            'object' => 'collection',
        ]);
    }

    /**
     * Collection::to_json_details: the user's own restrictions on the collection.
     *
     * @param  array{members: array<string, Membership>, userCollections: array<string, CollectionUser>, groupCollections: array<string, CollectionGroup>}|null  $sync
     * @return array<string, mixed>
     */
    public function toApiDetails(string $userUuid, ?array $sync = null): array
    {
        if ($sync !== null) {
            $member = $sync['members'][$this->org_uuid] ?? null;
            if ($member === null) {
                [$readOnly, $hidePasswords, $manage] = [true, true, false];
            } elseif ($member->hasFullAccess()) {
                // Owners and admins always manage; of full access members, managers too.
                [$readOnly, $hidePasswords, $manage] = [false, false, $member->atLeast(Membership::TYPE_MANAGER)];
            } else {
                $access = $sync['userCollections'][$this->uuid] ?? $sync['groupCollections'][$this->uuid] ?? null;
                [$readOnly, $hidePasswords, $manage] = $this->shownAccess($member, $access === null ? null : [$access->readOnly, $access->hidePasswords, $access->manage]);
            }
        } else {
            $member = Membership::findConfirmedByUserAndOrg($userUuid, $this->org_uuid);
            if ($member === null) {
                [$readOnly, $hidePasswords, $manage] = [true, true, false];
            } elseif ($member->hasFullAccess()) {
                [$readOnly, $hidePasswords, $manage] = [false, false, $member->atLeast(Membership::TYPE_MANAGER)];
            } elseif ($member->atype === Membership::TYPE_MANAGER && $this->isManageableByUser($userUuid)) {
                [$readOnly, $hidePasswords, $manage] = [false, false, true];
            } else {
                [$readOnly, $hidePasswords, $manage] = $this->shownAccess($member, $this->assignedAccess($userUuid));
            }
        }

        return Json::sorted([
            ...$this->toApi(),
            'object' => 'collectionDetails',
            'readOnly' => $readOnly,
            'hidePasswords' => $hidePasswords,
            'manage' => $manage,
        ]);
    }

    /**
     * What a member without full access is shown of its assignment. Everyone
     * manages a collection with the manage option; a manager also those with
     * full read and write access, and the owner of My Items always does.
     *
     * @param  array{bool, bool, bool}|null  $access  Null when it is not assigned
     * @return array{bool, bool, bool}
     */
    private function shownAccess(Membership $member, ?array $access): array
    {
        if ($access === null) {
            return [false, false, false];
        }
        [$readOnly, $hidePasswords, $manage] = $access;
        $isManager = $member->atype === Membership::TYPE_MANAGER || $this->isDefaultUserCollection();

        return [$readOnly, $hidePasswords, $manage || ($isManager && ! $readOnly && ! $hidePasswords)];
    }

    /**
     * Collection::can_access_collection
     */
    public static function canAccessCollection(Membership $member, string $collectionUuid): bool
    {
        return $member->status === Membership::STATUS_CONFIRMED
            && ($member->hasFullAccess()
                || CollectionUser::hasAccessToCollectionByUser($collectionUuid, $member->user_uuid)
                || (Group::enabled() && (GroupUser::hasFullAccessByMember($member->org_uuid, $member->uuid)
                    || GroupUser::hasAccessToCollectionByMember($collectionUuid, $member->uuid))));
    }

    /**
     * Saving tells the clients of everyone with access to sync.
     *
     * @param  array<string, mixed>  $options
     *
     * @throws ApiError
     */
    public function save(array $options = []): bool
    {
        $this->updateUsersRevision();
        if ($this->isDefaultUserCollection()) {
            // Only ever updated here; createDefaultUserCollections() makes them. On MySQL the upsert would also match
            // the unique index of (org_uuid, default_user_uuid) and overwrite the member's existing My Items.
            try {
                self::query()->where('uuid', $this->uuid)->update($this->getAttributes());
            } catch (QueryException) {
                throw ApiError::message('Error saving collection');
            }

            return true;
        }
        $this->upsertRow(['uuid'], 'Error saving collection');

        return true;
    }

    /**
     * With its cipher links and accesses.
     *
     * @throws ApiError
     */
    public function deleteCollection(): void
    {
        $this->updateUsersRevision();
        CollectionCipher::deleteAllByCollection($this->uuid);
        CollectionUser::deleteAllByCollection($this->uuid);
        CollectionGroup::deleteAllByCollection($this->uuid, $this->org_uuid);

        try {
            self::query()->where('uuid', $this->uuid)->delete();
        } catch (QueryException) {
            throw ApiError::message('Error deleting collection');
        }
    }

    /**
     * @throws ApiError
     */
    public static function deleteAllByOrganization(string $orgUuid): void
    {
        foreach (self::findByOrganization($orgUuid) as $collection) {
            $collection->deleteCollection();
        }
    }

    public function updateUsersRevision(): void
    {
        if ($this->default_user_uuid !== null) {
            if (Membership::findConfirmedByUserAndOrg($this->default_user_uuid, $this->org_uuid) !== null) {
                User::updateUuidRevision($this->default_user_uuid);
            }

            return;
        }
        foreach (Membership::findByCollectionAndOrg($this->uuid, $this->org_uuid) as $member) {
            User::updateUuidRevision($member->user_uuid);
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

    public static function findDefaultByUserAndOrg(string $userUuid, string $orgUuid): ?self
    {
        return self::query()->where('org_uuid', $orgUuid)->where('default_user_uuid', $userUuid)->first();
    }

    /**
     * Collection::create_default_user_collection: a member's My Items, when
     * the organization data ownership policy applies to it. The client
     * encrypted the name; without one nothing is created.
     *
     * @throws ApiError
     */
    public static function createDefaultUserCollection(Membership $member, ?string $name): void
    {
        if (OrgPolicy::isPersonalOwnershipEnforcedFor($member)) {
            self::createDefaultUserCollections($member->org_uuid, [$member], $name);
        }
    }

    /**
     * Collection::create_default_user_collections: the missing My Items of
     * the confirmed members below admin, for an enabled organization data
     * ownership policy, which the caller checks. Members who lost the access
     * to their existing ones get it back. Safe to repeat; the unique index on
     * (org_uuid, default_user_uuid) keeps racing requests from making two.
     *
     * @param  iterable<Membership>  $members  Of the organization
     *
     * @throws ApiError
     */
    public static function createDefaultUserCollections(string $orgUuid, iterable $members, ?string $name): void
    {
        $users = [];
        foreach ($members as $member) {
            if ($member->org_uuid === $orgUuid && $member->status === Membership::STATUS_CONFIRMED && $member->typeBelow(Membership::TYPE_ADMIN)) {
                $users[] = $member->user_uuid;
            }
        }
        if ($name === null || trim($name) === '' || $users === []) {
            return;
        }

        // A racing request may create one between the read and the insert. MySQL often reports that as a deadlock. The
        // next read finds what the other one created.
        for ($attempt = 0; $attempt < 3; $attempt++) {
            if ($attempt > 0) {
                usleep(100_000);
            }
            try {
                $changed = DB::transaction(static fn (): array => self::provisionDefaultUserCollections($orgUuid, $users, $name));
            } catch (QueryException $error) {
                if ($error instanceof UniqueConstraintViolationException || in_array($error->getCode(), ['40001', '40P01'], true)) {
                    continue;
                }

                throw ApiError::message('Error creating My Items collections');
            }
            User::updateUuidRevisions($changed);

            return;
        }

        throw ApiError::message('A concurrent request kept changing the My Items collections; please retry');
    }

    /**
     * The transaction of createDefaultUserCollections().
     *
     * @param  non-empty-list<string>  $users
     * @return list<string> The users whose access changed
     */
    private static function provisionDefaultUserCollections(string $orgUuid, array $users, string $name): array
    {
        // Read again, as they were loaded before. The locks (on SQLite that of the database, which the transaction
        // begins with) make a concurrent Membership::deleteMembership() wait and convert what is created here, or make
        // this wait and not find the member.
        $eligible = [];
        foreach (array_chunk($users, 500) as $chunk) {
            $rows = Membership::query()->where('org_uuid', $orgUuid)->whereIn('user_uuid', $chunk)->where('status', Membership::STATUS_CONFIRMED)
                ->whereIn('atype', [Membership::TYPE_USER, Membership::TYPE_CUSTOM, Membership::TYPE_MANAGER])->lockForUpdate()->get();
            foreach ($rows as $member) {
                $eligible[] = $member->user_uuid;
            }
        }

        $existing = [];
        foreach (self::query()->where('org_uuid', $orgUuid)->whereNotNull('default_user_uuid')->get() as $collection) {
            $existing[(string) $collection->default_user_uuid] = $collection->uuid;
        }

        $changed = [];
        foreach ($eligible as $userUuid) {
            $collectionUuid = $existing[$userUuid] ?? null;
            if ($collectionUuid !== null && CollectionUser::hasAccessToCollectionByUser($collectionUuid, $userUuid)) {
                continue;
            }
            if ($collectionUuid === null) {
                $collection = self::new($orgUuid, $name, null);
                $collection->default_user_uuid = $userUuid;
                $collectionUuid = $collection->uuid;
                DB::table('collections')->insert($collection->getAttributes());
            }
            DB::table('users_collections')->insert(['user_uuid' => $userUuid, 'collection_uuid' => $collectionUuid, 'read_only' => false, 'hide_passwords' => false, 'manage' => true]);
            $changed[] = $userUuid;
        }

        return $changed;
    }

    /**
     * Collection::release_all_by_user: what remains of a deleted account in
     * the organizations once its memberships are gone. My Items still
     * attributed to the user become shared collections named by the email
     * address, and accesses that would keep the user from being deleted go.
     *
     * @throws ApiError
     */
    public static function releaseAllByUser(string $userUuid, string $email): void
    {
        try {
            DB::transaction(static function () use ($userUuid, $email): void {
                DB::table('collections')->where('default_user_uuid', $userUuid)->update(['default_user_uuid' => null, 'default_user_collection_email' => $email]);
                DB::table('users_collections')->where('user_uuid', $userUuid)->delete();
            });
        } catch (QueryException) {
            throw ApiError::message("Error removing the user's collection access");
        }
    }

    /**
     * The collections the user reaches: directly, with access to all of a
     * confirmed membership, or through its groups.
     *
     * @return Collection<int, self>
     */
    public static function findByUserUuid(string $userUuid): Collection
    {
        $groups = Group::enabled();

        return self::withAccessOf($userUuid, $groups)
            ->where(static function (Builder $query) use ($userUuid, $groups): void {
                $query->where('users_collections.user_uuid', $userUuid)
                    ->orWhere(static fn (Builder $query) => $query->where('users_organizations.access_all', true)->whereNull('collections.default_user_uuid'));
                if ($groups) {
                    $query->orWhere(static fn (Builder $query) => $query->where('groups.access_all', true)->whereNull('collections.default_user_uuid'))
                        ->orWhereNotNull('collections_groups.collections_uuid');
                }
            })
            ->select('collections.*')
            ->distinct()
            ->get();
    }

    /**
     * @return Collection<int, self>
     */
    public static function findByOrganizationAndUserUuid(string $orgUuid, string $userUuid): Collection
    {
        return self::findByUserUuid($userUuid)->filter(static fn (self $collection): bool => $collection->org_uuid === $orgUuid)->values();
    }

    /**
     * @return Collection<int, self>
     */
    public static function findByOrganization(string $orgUuid): Collection
    {
        return self::query()->where('org_uuid', $orgUuid)->get();
    }

    public static function countByOrg(string $orgUuid): int
    {
        return self::query()->where('org_uuid', $orgUuid)->count();
    }

    /**
     * The collection, if the user reaches it, or is admin or owner of its organization.
     */
    public static function findByUuidAndUser(string $uuid, string $userUuid): ?self
    {
        $groups = Group::enabled();

        return self::withAccessOf($userUuid, $groups)
            ->where('collections.uuid', $uuid)
            ->where(static function (Builder $query) use ($uuid, $groups): void {
                $query->where('users_collections.collection_uuid', $uuid)
                    ->orWhere('users_organizations.access_all', true)
                    ->orWhereIn('users_organizations.atype', Membership::ADMIN_TYPES);
                if ($groups) {
                    $query->orWhere('groups.access_all', true)->orWhereNotNull('collections_groups.collections_uuid');
                }
            })
            ->select('collections.*')
            ->first();
    }

    /**
     * Whether the user may put items into the collection, or take them out.
     */
    public function isWritableByUser(string $userUuid): bool
    {
        // Only the owner, whatever the rights of others, and only while a confirmed member.
        if ($this->default_user_uuid !== null) {
            return $this->default_user_uuid === $userUuid && Membership::findConfirmedByUserAndOrg($userUuid, $this->org_uuid) !== null;
        }

        $groups = Group::enabled();
        $query = self::query()
            ->join('users_organizations', function (JoinClause $join) use ($userUuid): void {
                $join->on('collections.org_uuid', '=', 'users_organizations.org_uuid')
                    ->where('users_organizations.user_uuid', '=', $userUuid)
                    ->where('users_organizations.status', '=', Membership::STATUS_CONFIRMED);
            })
            ->leftJoin('users_collections', function (JoinClause $join) use ($userUuid): void {
                $join->on('users_collections.collection_uuid', '=', 'collections.uuid')
                    ->where('users_collections.user_uuid', '=', $userUuid);
            });
        if ($groups) {
            self::joinGroups($query);
        }

        return $query
            ->where('collections.uuid', $this->uuid)
            ->where(function (Builder $query) use ($groups): void {
                $query->whereIn('users_organizations.atype', Membership::ADMIN_TYPES)
                    ->orWhere('users_organizations.access_all', true)
                    ->orWhere(fn (Builder $query) => $query->where('users_collections.collection_uuid', $this->uuid)->where('users_collections.read_only', false));
                if ($groups) {
                    $query->orWhere('groups.access_all', true)
                        // A group's access only counts without an own one.
                        ->orWhere(static fn (Builder $query) => $query->whereNotNull('collections_groups.collections_uuid')->where('collections_groups.read_only', false)
                            ->whereNull('users_collections.user_uuid'));
                }
            })
            ->exists();
    }

    /**
     * Collection::assigned_access: how the user is assigned to the collection,
     * as [read only, hide passwords, manage]: by its own assignment, or else by
     * the highest ranked one of its groups. The caller checks that the user is
     * a confirmed member.
     *
     * @return array{bool, bool, bool}|null Null when it is not assigned
     */
    public function assignedAccess(string $userUuid): ?array
    {
        $own = CollectionUser::findByCollectionAndUser($this->uuid, $userUuid);
        if ($own !== null) {
            return [$own->readOnly, $own->hidePasswords, $own->manage];
        }

        return Group::enabled() ? AccessRank::highest(array_map(
            static fn (CollectionGroup $access): array => [$access->readOnly, $access->hidePasswords, $access->manage],
            CollectionGroup::findByUser($userUuid, $this->uuid),
        )) : null;
    }

    public static function isCollManageableByUser(string $uuid, string $userUuid): bool
    {
        $groups = Group::enabled();

        return self::withAccessOf($userUuid, $groups)
            ->where('collections.uuid', $uuid)
            ->where(static function (Builder $query) use ($uuid, $groups): void {
                $query->where(static fn (Builder $query) => $query->where('users_collections.collection_uuid', $uuid)->where('users_collections.manage', true))
                    ->orWhere('users_organizations.access_all', true)
                    ->orWhereIn('users_organizations.atype', Membership::ADMIN_TYPES);
                if ($groups) {
                    $query->orWhere('groups.access_all', true)
                        ->orWhere(static fn (Builder $query) => $query->whereNotNull('collections_groups.collections_uuid')->where('collections_groups.manage', true));
                }
            })
            ->exists();
    }

    /**
     * Collection::find_explicitly_manageable_by_user: the shared collections
     * of the organization that the user has the manage option on, its own one
     * or, for lack of an own assignment, a group's (for managers either way).
     * Neither the role nor any access to all counts.
     *
     * @return list<string>
     */
    public static function findExplicitlyManageableByUser(string $orgUuid, string $userUuid): array
    {
        $groups = Group::enabled();
        $ids = self::withAccessOf($userUuid, $groups)
            ->where('collections.org_uuid', $orgUuid)
            ->whereNull('collections.default_user_uuid')
            ->where(static function (Builder $query) use ($groups): void {
                $query->where('users_collections.manage', true);
                if ($groups) {
                    $query->orWhere(static fn (Builder $query) => $query->where('collections_groups.manage', true)
                        ->where(static fn (Builder $query) => $query->whereNull('users_collections.user_uuid')->orWhere('users_organizations.atype', Membership::TYPE_MANAGER)));
                }
            })
            ->distinct()
            ->pluck('collections.uuid');

        return array_values(array_filter($ids->all(), is_string(...)));
    }

    public function isManageableByUser(string $userUuid): bool
    {
        return self::isCollManageableByUser($this->uuid, $userUuid);
    }

    /**
     * Collections joined with the user's direct access and confirmed
     * membership, and optionally with the membership's groups.
     *
     * @return Builder<self>
     */
    private static function withAccessOf(string $userUuid, bool $groups = false): Builder
    {
        $query = self::query()
            ->leftJoin('users_collections', function (JoinClause $join) use ($userUuid): void {
                $join->on('users_collections.collection_uuid', '=', 'collections.uuid')
                    ->where('users_collections.user_uuid', '=', $userUuid);
            })
            ->leftJoin('users_organizations', function (JoinClause $join) use ($userUuid): void {
                $join->on('collections.org_uuid', '=', 'users_organizations.org_uuid')
                    ->where('users_organizations.user_uuid', '=', $userUuid);
            });
        if ($groups) {
            self::joinGroups($query);
        }

        return $query->where('users_organizations.status', Membership::STATUS_CONFIRMED);
    }

    /**
     * The groups of the membership joined as users_organizations, and their
     * access to the collection.
     *
     * @param  Builder<self>  $query
     */
    private static function joinGroups(Builder $query): void
    {
        $query->leftJoin('groups_users', 'groups_users.users_organizations_uuid', '=', 'users_organizations.uuid')
            ->leftJoin('groups', function (JoinClause $join): void {
                $join->on('groups.uuid', '=', 'groups_users.groups_uuid')
                    ->on('groups.organizations_uuid', '=', 'users_organizations.org_uuid');
            })
            ->leftJoin('collections_groups', function (JoinClause $join): void {
                $join->on('collections_groups.groups_uuid', '=', 'groups_users.groups_uuid')
                    ->on('collections_groups.collections_uuid', '=', 'collections.uuid');
            });
    }
}
