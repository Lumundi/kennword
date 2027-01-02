<?php

namespace App\Models;

use App\Config\Config;
use App\Database\Transaction;
use App\Http\ApiError;
use App\Http\Json;
use App\Models\Casts\NaiveDateTime;
use App\Support\Dates;
use App\Support\JsonValue;
use App\Support\Random;
use DateTimeImmutable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Database\Query\JoinClause;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use stdClass;

/**
 * A vault item (src/db/models/cipher.rs), of a user or of an organization.
 *
 * @property string $uuid
 * @property DateTimeImmutable $created_at
 * @property DateTimeImmutable $updated_at
 * @property ?string $user_uuid
 * @property ?string $organization_uuid
 * @property int $atype
 * @property string $name
 * @property ?string $notes
 * @property ?string $fields
 * @property string $data
 * @property ?string $password_history
 * @property ?DateTimeImmutable $deleted_at
 * @property ?int $reprompt
 * @property ?string $key
 */
final class Cipher extends Model
{
    /**
     * The key of the type-specific data in the API, by cipher type.
     */
    public const array TYPE_KEYS = [
        1 => 'login',
        2 => 'secureNote',
        3 => 'card',
        4 => 'identity',
        5 => 'sshKey',
        6 => 'bankAccount',
        7 => 'driversLicense',
        8 => 'passport',
    ];

    protected $table = 'ciphers';

    protected $primaryKey = 'uuid';

    protected function casts(): array
    {
        return [
            'created_at' => NaiveDateTime::class,
            'updated_at' => NaiveDateTime::class,
            'deleted_at' => NaiveDateTime::class,
            'atype' => 'integer',
            'reprompt' => 'integer',
        ];
    }

    /**
     * The name comes with the data, which a blob-encrypted cipher has it inside of.
     */
    public static function new(int $atype, string $name = ''): self
    {
        $now = Dates::now();

        return new self([
            'uuid' => Random::uuid(),
            'created_at' => $now,
            'updated_at' => $now,
            'user_uuid' => null,
            'organization_uuid' => null,
            'atype' => $atype,
            'name' => $name,
            'notes' => null,
            'fields' => null,
            'data' => '',
            'password_history' => null,
            'deleted_at' => null,
            'reprompt' => null,
            'key' => null,
        ]);
    }

    /**
     * cipher::is_data_blob_encrypted: whether `data` is the blob of a V2
     * account's cipher, known by its `format_version`.
     */
    public static function isDataBlobEncrypted(string $data): bool
    {
        [$ok, $value] = JsonValue::decode($data);

        return $ok && self::isBlobValue($value);
    }

    private static function isBlobValue(mixed $value): bool
    {
        return $value instanceof stdClass && property_exists($value, 'format_version');
    }

    /**
     * Cipher::to_json. A user's view (CipherSyncType::User) carries the folder,
     * favorite, archive and access flags; an organization's view (as admins
     * list the organization's ciphers) leaves them out.
     *
     * @param  array{folders?: array<string, string>, favorites?: list<string>, archives?: array<string, DateTimeImmutable>, members?: array<string, Membership>, collections?: array<string, list<string>>, userCollections?: array<string, CollectionUser>, groupCollections?: array<string, CollectionGroup>, groupFullAccessOrgs?: list<string>, myItemsOnly?: array<string, true>}|null  $sync
     *                                                                                                                                                                                                                                                                                                                                                                                               Data gathered once for many ciphers, as in CipherSyncData
     * @param  CipherAccessScope  $scope  OrganizationAdmin for an administrative route, telling what the member may do with the cipher there
     * @return array<string, mixed>
     *
     * @throws ApiError
     */
    public function toApi(string $host, string $userUuid, ?array $sync = null, bool $organizationView = false, CipherAccessScope $scope = CipherAccessScope::User): array
    {
        $key = self::TYPE_KEYS[$this->atype] ?? throw ApiError::message("Cipher {$this->uuid} has an invalid type {$this->atype}");

        $attachments = Attachment::findByCipher($this->uuid);
        // Parsed once, as it can be large.
        [$ok, $typeData] = JsonValue::decode($this->data);

        $json = [
            'object' => 'cipherDetails',
            'id' => $this->uuid,
            'type' => $this->atype,
            'creationDate' => Dates::format($this->created_at),
            'revisionDate' => Dates::format($this->updated_at),
            'deletedDate' => $this->deleted_at === null ? null : Dates::format($this->deleted_at),
            'reprompt' => in_array($this->reprompt, [0, 1], true) ? $this->reprompt : 0,
            'organizationId' => $this->organization_uuid,
            'key' => $this->key,
            'attachments' => $attachments->isEmpty() ? null : $attachments->map(static fn (Attachment $attachment): array => $attachment->toApi($host))->all(),
            // UseTotp is on by default for organizations; together with premium it shows the TOTP counter.
            'organizationUseTotp' => true,
            'collectionIds' => match (true) {
                $sync !== null => $sync['collections'][$this->uuid] ?? [],
                // As in the sync, the read-only ones as well.
                $scope === CipherAccessScope::User => $this->accessibleCollections($userUuid),
                default => $this->adminCollections($userUuid, $scope),
            },
            'name' => $this->name,
            'notes' => $this->notes,
            // Like upstream, what is stored as NULL is sent as null, not [].
            'fields' => $this->fields === null ? null : $this->fieldsJson(),
            'passwordHistory' => $this->password_history === null ? null : $this->passwordHistoryJson(),
            // Every type is listed as null; only the cipher's own is filled in below.
            'login' => null,
            'secureNote' => null,
            'card' => null,
            'identity' => null,
            'sshKey' => null,
            'bankAccount' => null,
            'driversLicense' => null,
            'passport' => null,
        ];

        if (! $organizationView) {
            [$readOnly, $hidePasswords, $manage] = $this->accessRestrictions($userUuid, $scope, $sync) ?? [true, true, false];
            $archivedAt = $sync === null ? Archive::archivedAt($this->uuid, $userUuid) : ($sync['archives'][$this->uuid] ?? null);

            $json['folderId'] = $sync === null ? $this->folderUuid($userUuid) : ($sync['folders'][$this->uuid] ?? null);
            $json['favorite'] = $sync === null ? Favorite::isFavorite($this->uuid, $userUuid) : in_array($this->uuid, $sync['favorites'] ?? [], true);
            $json['archivedDate'] = $archivedAt === null ? null : Dates::format($archivedAt);
            // False when an organization restricts the user's collection.
            $json['edit'] = ! $readOnly;
            $json['viewPassword'] = ! $hidePasswords;
            // The newer form, read by clients since v2025.6.0.
            $json['permissions'] = ['delete' => ! $readOnly || $manage, 'restore' => ! $readOnly || $manage];
        }
        if ($ok && self::isBlobValue($typeData)) {
            // Sent as it is, with the structured fields null.
            $json['data'] = $this->data;
            $json['name'] = null;
        } else {
            $json[$key] = $this->typeDataJson($ok ? $typeData : null);
        }

        return Json::sorted($json);
    }

    /**
     * Cipher::get_access_restrictions: [read only, hide passwords, manage], or
     * null without access. Of several assignments that give access, the highest
     * ranked one decides as a whole (AccessRank).
     *
     * @param  array{members?: array<string, Membership>, collections?: array<string, list<string>>, userCollections?: array<string, CollectionUser>, groupCollections?: array<string, CollectionGroup>, groupFullAccessOrgs?: list<string>, myItemsOnly?: array<string, true>}|null  $sync
     * @return array{bool, bool, bool}|null
     */
    public function accessRestrictions(string $userUuid, CipherAccessScope $scope = CipherAccessScope::User, ?array $sync = null): ?array
    {
        return AccessRank::highest($this->accessGrants($userUuid, $scope, $sync));
    }

    /**
     * Cipher::get_access_grants: the assignments that give the user access to
     * the cipher, per collection the user's own or else those of its groups;
     * none without access. Own ciphers and those of organizations where the
     * user has full access, also through a group, have no restrictions.
     *
     * @param  array{members?: array<string, Membership>, collections?: array<string, list<string>>, userCollections?: array<string, CollectionUser>, groupCollections?: array<string, CollectionGroup>, groupFullAccessOrgs?: list<string>, myItemsOnly?: array<string, true>}|null  $sync
     * @return list<array{bool, bool, bool}>
     */
    private function accessGrants(string $userUuid, CipherAccessScope $scope, ?array $sync = null): array
    {
        if ($this->isOwnedByUser($userUuid)) {
            return [[false, false, true]];
        }
        if ($this->organization_uuid === null) {
            return [];
        }

        $member = $sync === null
            ? Membership::findConfirmedByUserAndOrg($userUuid, $this->organization_uuid)
            : ($sync['members'][$this->organization_uuid] ?? null);
        // Accesses outlive a revoked membership, but count only with a confirmed one.
        if ($member === null) {
            return [];
        }

        // Access to the whole organization does not reach items that are only in a member's My Items. Like in
        // Bitwarden, only the administrative routes open those, for members with authority over all ciphers.
        $reachesAll = $scope->reachesAllCiphers($member);
        if ($reachesAll && $scope === CipherAccessScope::OrganizationAdmin) {
            return [[false, false, true]];
        }
        if (($reachesAll || $this->isInFullAccessGroup($userUuid, $this->organization_uuid, $sync)) && ! $this->isMyItemsOnly($sync)) {
            return [[false, false, true]];
        }

        if ($sync === null) {
            return [...$this->userCollectionsAccessFlags($userUuid), ...$this->groupCollectionsAccessFlags($userUuid)];
        }

        $grants = [];
        foreach ($sync['collections'][$this->uuid] ?? [] as $collectionUuid) {
            $access = $sync['userCollections'][$collectionUuid] ?? $sync['groupCollections'][$collectionUuid] ?? null;
            if ($access !== null) {
                $grants[] = [$access->readOnly, $access->hidePasswords, $access->manage];
            }
        }

        return $grants;
    }

    /**
     * Whether the cipher is the user's own, not an organization's.
     */
    public function isOwnedByUser(string $userUuid): bool
    {
        return $this->user_uuid !== null && $this->user_uuid === $userUuid;
    }

    /**
     * @param  array{groupFullAccessOrgs?: list<string>}|null  $sync
     */
    private function isInFullAccessGroup(string $userUuid, string $orgUuid, ?array $sync): bool
    {
        return Group::enabled() && ($sync === null
            ? Group::isInFullAccessGroup($userUuid, $orgUuid)
            : in_array($orgUuid, $sync['groupFullAccessOrgs'] ?? [], true));
    }

    /**
     * @param  array{myItemsOnly?: array<string, true>}|null  $sync
     */
    private function isMyItemsOnly(?array $sync): bool
    {
        return isset($sync['myItemsOnly']) ? isset($sync['myItemsOnly'][$this->uuid]) : CollectionCipher::findMyItemsOwnersIfOnly($this->uuid) !== null;
    }

    /**
     * The flags of the collections of the cipher the user reaches through a
     * confirmed membership.
     *
     * @return list<array{bool, bool, bool}>
     */
    private function userCollectionsAccessFlags(string $userUuid): array
    {
        $rows = DB::table('ciphers')
            ->join('ciphers_collections', 'ciphers.uuid', '=', 'ciphers_collections.cipher_uuid')
            ->join('users_organizations', function (JoinClause $join) use ($userUuid): void {
                $join->on('ciphers.organization_uuid', '=', 'users_organizations.org_uuid')
                    ->where('users_organizations.user_uuid', '=', $userUuid)
                    ->where('users_organizations.status', '=', Membership::STATUS_CONFIRMED);
            })
            ->join('users_collections', function (JoinClause $join): void {
                $join->on('ciphers_collections.collection_uuid', '=', 'users_collections.collection_uuid')
                    ->on('users_organizations.user_uuid', '=', 'users_collections.user_uuid');
            })
            ->where('ciphers.uuid', $this->uuid)
            ->select('users_collections.read_only', 'users_collections.hide_passwords', 'users_collections.manage')
            ->get();

        return self::accessFlags($rows);
    }

    /**
     * The flags of the collections of the cipher the user's groups reach,
     * without those the user has an own access to, and through a confirmed
     * membership only, as revoked members stay in groups.
     *
     * @return list<array{bool, bool, bool}>
     */
    private function groupCollectionsAccessFlags(string $userUuid): array
    {
        if (! Group::enabled()) {
            return [];
        }

        $rows = DB::table('ciphers')
            ->join('ciphers_collections', 'ciphers.uuid', '=', 'ciphers_collections.cipher_uuid')
            ->join('collections_groups', 'collections_groups.collections_uuid', '=', 'ciphers_collections.collection_uuid')
            ->join('groups_users', 'groups_users.groups_uuid', '=', 'collections_groups.groups_uuid')
            ->join('users_organizations', 'users_organizations.uuid', '=', 'groups_users.users_organizations_uuid')
            ->join('groups', function (JoinClause $join): void {
                $join->on('groups.uuid', '=', 'collections_groups.groups_uuid')
                    ->on('groups.organizations_uuid', '=', 'users_organizations.org_uuid');
            })
            ->leftJoin('users_collections', function (JoinClause $join): void {
                $join->on('users_collections.collection_uuid', '=', 'ciphers_collections.collection_uuid')
                    ->on('users_collections.user_uuid', '=', 'users_organizations.user_uuid');
            })
            ->whereNull('users_collections.user_uuid')
            ->where('ciphers.uuid', $this->uuid)
            ->where('users_organizations.user_uuid', $userUuid)
            ->where('users_organizations.status', Membership::STATUS_CONFIRMED)
            ->whereColumn('ciphers.organization_uuid', 'users_organizations.org_uuid')
            ->select('collections_groups.read_only', 'collections_groups.hide_passwords', 'collections_groups.manage')
            ->get();

        return self::accessFlags($rows);
    }

    /**
     * @param  iterable<object>  $rows
     * @return list<array{bool, bool, bool}>
     */
    private static function accessFlags(iterable $rows): array
    {
        $flags = [];
        foreach ($rows as $row) {
            // SQLite and MySQL return booleans as numbers.
            $flags[] = [(bool) ($row->read_only ?? false), (bool) ($row->hide_passwords ?? false), (bool) ($row->manage ?? false)];
        }

        return $flags;
    }

    /**
     * Cipher::get_admin_collections: the cipher's collections the user can
     * write to, or all shared ones for owners, admins, members with access to
     * all and, on the administrative routes, those who may edit any collection.
     *
     * @return list<string>
     */
    public function adminCollections(string $userUuid, CipherAccessScope $scope): array
    {
        $editAny = $scope === CipherAccessScope::OrganizationAdmin && Membership::customRolesEnabled();
        $query = DB::table('ciphers_collections')
            ->join('collections', 'collections.uuid', '=', 'ciphers_collections.collection_uuid')
            ->join('users_organizations', function (JoinClause $join) use ($userUuid): void {
                $join->on('users_organizations.org_uuid', '=', 'collections.org_uuid')
                    ->where('users_organizations.user_uuid', '=', $userUuid);
            })
            ->leftJoin('users_collections', function (JoinClause $join) use ($userUuid): void {
                $join->on('users_collections.collection_uuid', '=', 'ciphers_collections.collection_uuid')
                    ->where('users_collections.user_uuid', '=', $userUuid);
            })
            ->where('ciphers_collections.cipher_uuid', $this->uuid)
            ->where('users_organizations.status', Membership::STATUS_CONFIRMED);
        $groups = Group::enabled();
        if ($groups) {
            self::joinGroupAccess($query);
        }
        $ids = $query
            ->where(static function (QueryBuilder $query) use ($userUuid, $groups, $editAny): void {
                self::writableCollection($query, $userUuid, $groups);
                $query->orWhere(static fn (QueryBuilder $query) => $query->whereIn('users_organizations.atype', Membership::ADMIN_TYPES)->whereNull('collections.default_user_uuid'));
                if ($editAny) {
                    $query->orWhere(static fn (QueryBuilder $query) => $query->where('users_organizations.atype', Membership::TYPE_CUSTOM)
                        ->where('users_organizations.edit_any_collection', true)->whereNull('collections.default_user_uuid'));
                }
            })
            ->distinct()
            ->pluck('ciphers_collections.collection_uuid');

        return array_values(array_filter($ids->all(), is_string(...)));
    }

    /**
     * Cipher::get_collections: the cipher's collections the user can write
     * to, or all shared ones with access to all.
     *
     * @return list<string>
     */
    public function collectionsOfUser(string $userUuid): array
    {
        $query = DB::table('ciphers_collections')
            ->join('collections', 'collections.uuid', '=', 'ciphers_collections.collection_uuid')
            ->join('users_organizations', function (JoinClause $join) use ($userUuid): void {
                $join->on('users_organizations.org_uuid', '=', 'collections.org_uuid')
                    ->where('users_organizations.user_uuid', '=', $userUuid);
            })
            ->leftJoin('users_collections', function (JoinClause $join) use ($userUuid): void {
                $join->on('users_collections.collection_uuid', '=', 'ciphers_collections.collection_uuid')
                    ->where('users_collections.user_uuid', '=', $userUuid);
            })
            ->where('ciphers_collections.cipher_uuid', $this->uuid)
            ->where('users_organizations.status', Membership::STATUS_CONFIRMED);
        $groups = Group::enabled();
        if ($groups) {
            self::joinGroupAccess($query);
        }
        $ids = $query
            ->where(static fn (QueryBuilder $query) => self::writableCollection($query, $userUuid, $groups))
            ->distinct()
            ->pluck('ciphers_collections.collection_uuid');

        return array_values(array_filter($ids->all(), is_string(...)));
    }

    /**
     * Cipher::get_accessible_collections: the cipher's collections the user
     * sees it in, whatever it may do there, as in its sync.
     *
     * @return list<string>
     */
    public function accessibleCollections(string $userUuid): array
    {
        return self::collectionsWithCipherByUser($userUuid, $this->uuid)[$this->uuid] ?? [];
    }

    /**
     * Cipher::get_collections_with_cipher_by_user: for a sync, the collections
     * of every cipher the user reaches. Access to all and admin rights do not
     * reach the My Items of others.
     *
     * @param  ?string  $cipherUuid  Only those of this cipher, when given
     * @return array<string, list<string>> Collection ids by cipher
     */
    public static function collectionsWithCipherByUser(string $userUuid, ?string $cipherUuid = null): array
    {
        $groups = Group::enabled();
        $query = DB::table('ciphers_collections')
            ->join('collections', 'collections.uuid', '=', 'ciphers_collections.collection_uuid')
            ->join('users_organizations', function (JoinClause $join) use ($userUuid): void {
                $join->on('users_organizations.org_uuid', '=', 'collections.org_uuid')
                    ->where('users_organizations.user_uuid', '=', $userUuid);
            })
            ->leftJoin('users_collections', function (JoinClause $join) use ($userUuid): void {
                $join->on('users_collections.collection_uuid', '=', 'ciphers_collections.collection_uuid')
                    ->where('users_collections.user_uuid', '=', $userUuid);
            });
        if ($groups) {
            self::joinGroupAccess($query);
        }

        return self::collectionsByCipher($query
            ->where(static function (QueryBuilder $query) use ($userUuid, $groups): void {
                $query->where('users_collections.user_uuid', $userUuid)
                    ->orWhere(static function (QueryBuilder $query) use ($groups): void {
                        $query->whereNull('collections.default_user_uuid')->where(static function (QueryBuilder $query) use ($groups): void {
                            $query->where('users_organizations.access_all', true)->orWhereIn('users_organizations.atype', Membership::ADMIN_TYPES);
                            if ($groups) {
                                $query->orWhere('groups.access_all', true);
                            }
                        });
                    });
                if ($groups) {
                    $query->orWhereNotNull('collections_groups.collections_uuid');
                }
            })
            ->where('users_organizations.status', Membership::STATUS_CONFIRMED)
            ->when($cipherUuid !== null, static fn (QueryBuilder $query) => $query->where('ciphers_collections.cipher_uuid', $cipherUuid)));
    }

    /**
     * Cipher::get_collections_with_cipher_by_organization: every collection of
     * every cipher, for the members who may see them all.
     *
     * @return array<string, list<string>> Collection ids by cipher
     */
    public static function collectionsWithCipherByOrganization(string $orgUuid): array
    {
        return self::collectionsByCipher(DB::table('ciphers_collections')
            ->join('collections', 'collections.uuid', '=', 'ciphers_collections.collection_uuid')
            ->where('collections.org_uuid', $orgUuid));
    }

    /**
     * @return array<string, list<string>> Collection ids by cipher
     */
    private static function collectionsByCipher(QueryBuilder $query): array
    {
        $rows = $query->select('ciphers_collections.cipher_uuid', 'ciphers_collections.collection_uuid')->distinct()->get();

        $collections = [];
        foreach ($rows as $row) {
            if (is_string($row->cipher_uuid) && is_string($row->collection_uuid)) {
                $collections[$row->cipher_uuid][] = $row->collection_uuid;
            }
        }

        return $collections;
    }

    /**
     * The groups of the user's membership (joined as users_organizations) and
     * their access to the collection of each row, as upstream joins them.
     */
    private static function joinGroupAccess(QueryBuilder $query, string $collectionColumn = 'ciphers_collections.collection_uuid'): QueryBuilder
    {
        return $query
            ->leftJoin('groups_users', 'groups_users.users_organizations_uuid', '=', 'users_organizations.uuid')
            ->leftJoin('groups', function (JoinClause $join): void {
                $join->on('groups.uuid', '=', 'groups_users.groups_uuid')
                    ->on('groups.organizations_uuid', '=', 'users_organizations.org_uuid');
            })
            ->leftJoin('collections_groups', function (JoinClause $join) use ($collectionColumn): void {
                $join->on('collections_groups.collections_uuid', '=', $collectionColumn)
                    ->on('collections_groups.groups_uuid', '=', 'groups.uuid');
            });
    }

    /**
     * Write access to the collection: with access to all, the user's own, or
     * with groups a group's access to all, or that of a group where the user
     * has no own one. Access to all does not reach the My Items of others.
     */
    private static function writableCollection(QueryBuilder $query, string $userUuid, bool $groups): void
    {
        $query->where(static fn (QueryBuilder $query) => $query->where('users_organizations.access_all', true)->whereNull('collections.default_user_uuid'))
            ->orWhere(static fn (QueryBuilder $query) => $query->where('users_collections.user_uuid', $userUuid)->where('users_collections.read_only', false));
        if ($groups) {
            $query->orWhere(static fn (QueryBuilder $query) => $query->where('groups.access_all', true)->whereNull('collections.default_user_uuid'))
                ->orWhere(static fn (QueryBuilder $query) => $query->whereNotNull('collections_groups.collections_uuid')->where('collections_groups.read_only', false)
                    ->whereNull('users_collections.user_uuid'));
        }
    }

    public function isAccessibleToUser(string $userUuid, CipherAccessScope $scope = CipherAccessScope::User): bool
    {
        return $this->accessGrants($userUuid, $scope) !== [];
    }

    /**
     * Whether the user may edit the cipher: any assignment that writes
     * counts, not only the highest ranked one. The manage option alone does
     * not.
     */
    public function isWriteAccessibleToUser(string $userUuid, CipherAccessScope $scope = CipherAccessScope::User): bool
    {
        return self::anyWrites($this->accessGrants($userUuid, $scope));
    }

    /**
     * Whether the user may delete or restore the cipher, as the clients are
     * told: the highest ranked assignment edits or manages it.
     */
    public function isDeletableByUser(string $userUuid, CipherAccessScope $scope = CipherAccessScope::User): bool
    {
        $restrictions = $this->accessRestrictions($userUuid, $scope);

        return $restrictions !== null && (! $restrictions[0] || $restrictions[2]);
    }

    /**
     * Whether the user may change the cipher's collections: one assignment
     * writes, and the highest ranked one shows the passwords, so that nobody
     * escalates their rights.
     */
    public function isInEditableCollectionByUser(string $userUuid, CipherAccessScope $scope = CipherAccessScope::User): bool
    {
        $grants = $this->accessGrants($userUuid, $scope);
        $highest = AccessRank::highest($grants);

        return $highest !== null && ! $highest[1] && self::anyWrites($grants);
    }

    /**
     * @param  list<array{bool, bool, bool}>  $grants
     */
    private static function anyWrites(array $grants): bool
    {
        return array_any($grants, static fn (array $grant): bool => ! $grant[0]);
    }

    /**
     * Saving tells the owner's clients to sync.
     *
     * @param  array<string, mixed>  $options
     *
     * @throws ApiError
     */
    public function save(array $options = []): bool
    {
        $this->updateUsersRevision();
        $this->updated_at = Dates::now();
        $this->upsertRow(['uuid'], 'Error saving cipher');

        return true;
    }

    /**
     * Delete for good, with its folder links, attachments and favorites.
     *
     * @throws ApiError
     */
    public function deleteCipher(): void
    {
        $this->updateUsersRevision();
        FolderCipher::deleteAllByCipher($this->uuid);
        CollectionCipher::deleteAllByCipher($this->uuid);
        Attachment::deleteAllByCipher($this->uuid);
        Favorite::deleteAllByCipher($this->uuid);

        try {
            self::query()->where('uuid', $this->uuid)->delete();
        } catch (QueryException) {
            throw ApiError::message('Error deleting cipher');
        }
    }

    /**
     * Deletes what has been in the trash for TRASH_AUTO_DELETE_DAYS days;
     * failures are ignored like upstream.
     */
    public static function purgeTrash(): void
    {
        $days = app(Config::class)->optionalInt('trash_auto_delete_days');
        if ($days === null || $days === 0) {
            return;
        }

        foreach (self::findDeletedBefore(Dates::now()->modify("-{$days} days")) as $cipher) {
            try {
                $cipher->deleteCipher();
            } catch (ApiError) {
                // Tried again on the next run.
            }
        }
    }

    /**
     * @return list<string> The users whose clients must sync
     */
    public function updateUsersRevision(): array
    {
        if ($this->user_uuid !== null) {
            User::updateUuidRevision($this->user_uuid);

            return [$this->user_uuid];
        }
        if ($this->organization_uuid === null) {
            return [];
        }

        // What is only in My Items is in the vaults of their owners, not of those with access to all.
        $owners = CollectionCipher::findMyItemsOwnersIfOnly($this->uuid);
        if ($owners !== null) {
            $orgUuid = $this->organization_uuid;
            $owners = array_values(array_filter($owners, static fn (string $owner): bool => Membership::findConfirmedByUserAndOrg($owner, $orgUuid) !== null));
            User::updateUuidRevisions($owners);

            return $owners;
        }

        // Everyone in the organization who reaches the cipher, with groups also through them.
        $members = Membership::findByCipherAndOrg($this->uuid, $this->organization_uuid);
        if (Group::enabled()) {
            $members = $members->concat(Membership::findByCipherAndOrgWithGroup($this->uuid, $this->organization_uuid));
        }
        $users = [];
        foreach ($members as $member) {
            User::updateUuidRevision($member->user_uuid);
            $users[] = $member->user_uuid;
        }

        return $users;
    }

    /**
     * Cipher::purge_organization: every cipher of the organization, except
     * those in a member's My Items, which only leave the shared collections.
     *
     * @throws ApiError
     */
    public static function purgeOrganization(string $orgUuid): void
    {
        Transaction::run(static function () use ($orgUuid): void {
            $myItems = CollectionCipher::findMyItemsByOrg($orgUuid);
            foreach (self::findByOrg($orgUuid) as $cipher) {
                if (! isset($myItems[$cipher->uuid])) {
                    $cipher->deleteCipher();
                }
            }

            if ($myItems !== []) {
                CollectionCipher::deleteAllSharedByOrganization($orgUuid);
                User::updateUuidRevisions(array_values(Membership::findByOrg($orgUuid)->map(static fn (Membership $member): string => $member->user_uuid)->all()));
            }
        });
    }

    /**
     * Cipher::find_assigned_to_member: the ciphers of the organization that
     * the Admin Console lists for a member who may not edit them all: those
     * of the member's own vault, and for one who may edit any collection
     * those in no collection.
     *
     * @return array{list<self>, list<self>} Assigned and unassigned ones
     */
    public static function findAssignedToMember(Membership $member): array
    {
        $assigned = array_values(self::findByUserVisible($member->user_uuid)->filter(static fn (self $cipher): bool => $cipher->organization_uuid === $member->org_uuid)->all());
        if (! $member->canEditAnyCollection()) {
            return [$assigned, []];
        }

        $listed = self::collectionsWithCipherByOrganization($member->org_uuid) + array_fill_keys(array_map(static fn (self $cipher): string => $cipher->uuid, $assigned), []);

        return [$assigned, array_values(self::findByOrg($member->org_uuid)->filter(static fn (self $cipher): bool => ! isset($listed[$cipher->uuid]))->all())];
    }

    /**
     * Move the cipher into one of the user's folders, or out of them.
     *
     * @throws ApiError
     */
    public function moveToFolder(?string $folderUuid, string $userUuid): void
    {
        User::updateUuidRevision($userUuid);
        $this->moveToFolderWithoutRevisionUpdate($folderUuid, $userUuid);
    }

    /**
     * moveToFolder, but the caller updates the user's revision.
     *
     * @throws ApiError
     */
    public function moveToFolderWithoutRevisionUpdate(?string $folderUuid, string $userUuid): void
    {
        $current = $this->folderUuid($userUuid);

        if ($current === $folderUuid) {
            return;
        }
        if ($current !== null) {
            if (! FolderCipher::exists($current, $this->uuid)) {
                if ($folderUuid === null) {
                    throw ApiError::message("Couldn't move from previous folder");
                }
            } else {
                FolderCipher::remove($current, $this->uuid);
            }
        }
        if ($folderUuid !== null) {
            FolderCipher::add($folderUuid, $this->uuid);
        }
    }

    /**
     * @throws ApiError
     */
    public function setFavorite(?bool $favorite, string $userUuid): void
    {
        if ($favorite !== null) {
            Favorite::setFavorite($favorite, $this->uuid, $userUuid);
        }
    }

    public function folderUuid(string $userUuid): ?string
    {
        $folder = FolderCipher::query()
            ->join('folders', 'folders.uuid', '=', 'folders_ciphers.folder_uuid')
            ->where('folders.user_uuid', $userUuid)
            ->where('folders_ciphers.cipher_uuid', $this->uuid)
            ->value('folders_ciphers.folder_uuid');

        return is_string($folder) ? $folder : null;
    }

    /**
     * @return Collection<int, self>
     */
    public static function findDeletedBefore(DateTimeImmutable $date): Collection
    {
        return self::query()->where('deleted_at', '<', NaiveDateTime::format($date))->get();
    }

    public static function findByUuid(string $uuid): ?self
    {
        return self::query()->where('uuid', $uuid)->first();
    }

    /**
     * Cipher::find_by_user: own ciphers, those of organizations where the user
     * has access to all, and those of collections the user reaches through a
     * confirmed membership, with groups also through those of the membership's
     * groups. Admins and owners also get the rest of their
     * organizations' ciphers unless only visible ones are asked for.
     *
     * @param  list<string>  $uuids  Only these, when given
     * @return Collection<int, self>
     */
    public static function findByUser(string $userUuid, bool $visibleOnly, array $uuids = []): Collection
    {
        $query = self::query()
            ->select('ciphers.*')
            ->leftJoin('ciphers_collections', 'ciphers.uuid', '=', 'ciphers_collections.cipher_uuid')
            ->leftJoin('collections', 'collections.uuid', '=', 'ciphers_collections.collection_uuid')
            ->leftJoin('users_organizations', function (JoinClause $join) use ($userUuid): void {
                $join->on('ciphers.organization_uuid', '=', 'users_organizations.org_uuid')
                    ->where('users_organizations.user_uuid', '=', $userUuid)
                    ->where('users_organizations.status', '=', Membership::STATUS_CONFIRMED);
            })
            ->leftJoin('users_collections', function (JoinClause $join): void {
                $join->on('ciphers_collections.collection_uuid', '=', 'users_collections.collection_uuid')
                    // Unconfirmed members have no row above, so no access here either.
                    ->on('users_organizations.user_uuid', '=', 'users_collections.user_uuid');
            });
        $groups = Group::enabled();
        if ($groups) {
            self::joinGroupAccess($query->getQuery());
        }
        $query->where(static function ($query) use ($userUuid, $visibleOnly, $groups): void {
            $query->where('ciphers.user_uuid', $userUuid)
                ->orWhere('users_collections.user_uuid', $userUuid);
            if ($groups) {
                $query->orWhereNotNull('collections_groups.collections_uuid');
            }
            // Access to all does not reach what is only in the My Items of others.
            $query->orWhere(static function (Builder $query) use ($visibleOnly, $groups): void {
                $query->whereNull('collections.default_user_uuid')->where(static function (Builder $query) use ($visibleOnly, $groups): void {
                    $query->where('users_organizations.access_all', true);
                    if ($groups) {
                        $query->orWhere('groups.access_all', true);
                    }
                    if (! $visibleOnly) {
                        $query->orWhereIn('users_organizations.atype', Membership::ADMIN_TYPES);
                    }
                });
            });
        });
        if ($uuids !== []) {
            $query->whereIn('ciphers.uuid', $uuids);
        }

        return $query->distinct()->get();
    }

    /**
     * The ciphers a user sees.
     *
     * @param  list<string>  $uuids  Only these, when given
     * @return Collection<int, self>
     */
    public static function findByUserVisible(string $userUuid, array $uuids = []): Collection
    {
        return self::findByUser($userUuid, true, $uuids);
    }

    public static function findByUuidAndOrg(string $uuid, string $orgUuid): ?self
    {
        return self::query()->where('uuid', $uuid)->where('organization_uuid', $orgUuid)->first();
    }

    /**
     * @return Collection<int, self>
     */
    public static function findByOrg(string $orgUuid): Collection
    {
        return self::query()->where('organization_uuid', $orgUuid)->get();
    }

    public static function countByOrg(string $orgUuid): int
    {
        return self::query()->where('organization_uuid', $orgUuid)->count();
    }

    /**
     * @return array<string, int> By user, for every user who has some
     */
    public static function countOwnedByAllUsers(): array
    {
        $counts = [];
        foreach (self::query()->toBase()->whereNotNull('user_uuid')->groupBy('user_uuid')->selectRaw('user_uuid, COUNT(*) AS number')->get() as $row) {
            if (is_string($row->user_uuid) && is_numeric($row->number)) {
                $counts[$row->user_uuid] = (int) $row->number;
            }
        }

        return $counts;
    }

    /**
     * The user's own ciphers, not those of organizations.
     *
     * @throws ApiError
     */
    public static function deleteAllByUser(string $userUuid): void
    {
        foreach (self::findOwnedByUser($userUuid) as $cipher) {
            $cipher->deleteCipher();
        }
    }

    /**
     * @return Collection<int, self>
     */
    public static function findOwnedByUser(string $userUuid): Collection
    {
        return self::query()->where('user_uuid', $userUuid)->whereNull('organization_uuid')->get();
    }

    /**
     * The custom fields, keys in lower camel case, each with a numeric type
     * (hidden when unreadable, so nothing is disclosed by accident).
     *
     * @return list<mixed>
     */
    private function fieldsJson(): array
    {
        $fields = self::decodeList($this->fields);
        if ($fields === null) {
            return [];
        }

        foreach ($fields as $index => $field) {
            // Every item is an object; an empty one gets a type too.
            $field = is_array($field) ? $field : [];
            $type = $field['type'] ?? null;
            if (is_string($type)) {
                $field['type'] = preg_match('/^\+?[0-9]+$/D', $type) && (int) ltrim($type, '+') <= 255 ? (int) ltrim($type, '+') : 1;
            } elseif (! is_int($type) && ! is_float($type)) {
                $field['type'] = 1;
            }
            $fields[$index] = $field;
        }

        return $fields;
    }

    /**
     * Entries with a string password only, each with a valid lastUsedDate.
     *
     * @return list<mixed>
     */
    private function passwordHistoryJson(): array
    {
        $history = self::decodeList($this->password_history) ?? [];

        $result = [];
        foreach ($history as $entry) {
            if (! is_array($entry) || ! is_string($entry['password'] ?? null)) {
                continue;
            }
            $lastUsed = $entry['lastUsedDate'] ?? null;
            $entry['lastUsedDate'] = is_string($lastUsed) ? JsonValue::formatRfc3339($lastUsed) : '1970-01-01T00:00:00.000000Z';
            $result[] = $entry;
        }

        return $result;
    }

    /**
     * The type-specific data, repaired where clients would choke on it.
     */
    private function typeDataJson(mixed $decoded): mixed
    {
        // Anything but an object becomes an empty one.
        $data = $decoded instanceof stdClass ? JsonValue::lowercaseKeys($decoded) : new stdClass;

        if ($this->atype === 1) {
            $data = is_array($data) ? $data : [];
            // Upstream always has an uri: the first of the uris.
            $data['uri'] = null;
            // Upstream reads uris through a mutable index, which adds the key.
            $data['uris'] ??= null;
            if (is_array($data['uris']) && array_is_list($data['uris']) && $data['uris'] !== []) {
                $uris = $data['uris'];
                foreach ($uris as $index => $uri) {
                    $match = is_array($uri) ? ($uri['match'] ?? null) : null;
                    // A match is a number or null.
                    if (is_array($uri) && is_string($match)) {
                        $uri['match'] = preg_match('/^\+?[0-9]+$/D', $match) && (int) ltrim($match, '+') <= 255 ? (int) ltrim($match, '+') : null;
                        $uris[$index] = $uri;
                    }
                }
                $data['uris'] = $uris;
                $first = $uris[0] ?? null;
                $data['uri'] = is_array($first) ? ($first['uri'] ?? null) : null;
            }
            if (is_string($data['passwordRevisionDate'] ?? null)) {
                $data['passwordRevisionDate'] = JsonValue::formatRfc3339($data['passwordRevisionDate']);
            }
        }

        // A secure note needs a numeric type, or mobile clients break.
        if ($this->atype === 2 && ! (is_array($data) && ! array_is_list($data) && (is_int($data['type'] ?? null) || is_float($data['type'] ?? null)))) {
            $data = ['type' => 0];
        }

        // An SSH key without its three parts is sent as null.
        if ($this->atype === 5) {
            foreach (['keyFingerprint', 'privateKey', 'publicKey'] as $part) {
                if (! is_array($data) || ! is_string($data[$part] ?? null) || $data[$part] === '') {
                    return null;
                }
            }
        }

        return $data;
    }

    /**
     * A stored JSON list of objects; null when it is anything else.
     *
     * @return list<mixed>|null
     */
    private static function decodeList(?string $json): ?array
    {
        if ($json === null) {
            return null;
        }

        [$ok, $decoded] = JsonValue::decode($json);
        if (! $ok || ! is_array($decoded)) {
            return null;
        }
        // Vec<LowerCase<Value>>: a list of objects, or nothing.
        foreach ($decoded as $item) {
            if (! $item instanceof stdClass) {
                return null;
            }
        }

        $list = JsonValue::lowercaseKeys($decoded);

        return is_array($list) ? array_values($list) : null;
    }
}
