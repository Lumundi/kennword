<?php

namespace App\Models;

use App\Database\Rows;
use App\Http\ApiError;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;

/**
 * A cipher in a collection (CollectionCipher in src/db/models/collection.rs,
 * the ciphers_collections table).
 */
final class CollectionCipher
{
    private const string TABLE = 'ciphers_collections';

    /**
     * Inserted unless it exists.
     *
     * @throws ApiError
     */
    public static function save(string $cipherUuid, string $collectionUuid): void
    {
        self::updateUsersRevision($collectionUuid);
        try {
            Rows::insertUnlessDuplicate(self::TABLE, ['cipher_uuid' => $cipherUuid, 'collection_uuid' => $collectionUuid], ['cipher_uuid', 'collection_uuid']);
        } catch (QueryException) {
            throw ApiError::message('Error adding cipher to collection');
        }
    }

    /**
     * @throws ApiError
     */
    public static function delete(string $cipherUuid, string $collectionUuid): void
    {
        self::updateUsersRevision($collectionUuid);
        try {
            DB::table(self::TABLE)->where('cipher_uuid', $cipherUuid)->where('collection_uuid', $collectionUuid)->delete();
        } catch (QueryException) {
            throw ApiError::message('Error deleting cipher from collection');
        }
    }

    /**
     * @throws ApiError
     */
    public static function deleteAllByCipher(string $cipherUuid): void
    {
        try {
            DB::table(self::TABLE)->where('cipher_uuid', $cipherUuid)->delete();
        } catch (QueryException) {
            throw ApiError::message('Error removing cipher from collections');
        }
    }

    /**
     * @throws ApiError
     */
    public static function deleteAllByCollection(string $collectionUuid): void
    {
        try {
            DB::table(self::TABLE)->where('collection_uuid', $collectionUuid)->delete();
        } catch (QueryException) {
            throw ApiError::message('Error removing ciphers from collection');
        }
    }

    /**
     * The collections of a cipher.
     *
     * @return list<string>
     */
    public static function collectionsOfCipher(string $cipherUuid): array
    {
        $ids = [];
        foreach (DB::table(self::TABLE)->where('cipher_uuid', $cipherUuid)->pluck('collection_uuid') as $id) {
            if (is_string($id)) {
                $ids[] = $id;
            }
        }

        return $ids;
    }

    /**
     * CollectionCipher::find_my_items_only_by_orgs: the organizations'
     * ciphers that are in My Items only.
     *
     * @param  list<string>  $orgUuids
     * @return array<string, true> By cipher
     */
    public static function findMyItemsOnlyByOrgs(array $orgUuids): array
    {
        if ($orgUuids === []) {
            return [];
        }
        $ids = DB::table(self::TABLE)
            ->join('collections', 'collections.uuid', '=', 'ciphers_collections.collection_uuid')
            ->whereIn('collections.org_uuid', $orgUuids)
            ->groupBy('ciphers_collections.cipher_uuid')
            ->havingRaw('COUNT(collections.default_user_uuid) = COUNT(*)')
            ->pluck('ciphers_collections.cipher_uuid');

        return array_fill_keys(array_filter($ids->all(), is_string(...)), true);
    }

    /**
     * CollectionCipher::find_my_items_by_org: the organization's ciphers that
     * are in My Items, each with those.
     *
     * @return array<string, list<string>>
     */
    public static function findMyItemsByOrg(string $orgUuid): array
    {
        $collections = [];
        foreach (DB::table(self::TABLE)->join('collections', 'collections.uuid', '=', 'ciphers_collections.collection_uuid')
            ->where('collections.org_uuid', $orgUuid)->whereNotNull('collections.default_user_uuid')->select('ciphers_collections.*')->get() as $row) {
            if (is_string($row->cipher_uuid) && is_string($row->collection_uuid)) {
                $collections[$row->cipher_uuid][] = $row->collection_uuid;
            }
        }

        return $collections;
    }

    /**
     * CollectionCipher::find_my_items_of_cipher: the My Items the cipher is in, whoever's they are.
     *
     * @return list<string>
     */
    public static function findMyItemsOfCipher(string $cipherUuid): array
    {
        $ids = DB::table(self::TABLE)->join('collections', 'collections.uuid', '=', 'ciphers_collections.collection_uuid')
            ->where('ciphers_collections.cipher_uuid', $cipherUuid)->whereNotNull('collections.default_user_uuid')->pluck('ciphers_collections.collection_uuid');

        return array_values(array_filter($ids->all(), is_string(...)));
    }

    /**
     * CollectionCipher::find_my_items_owners_if_only: whose My Items the
     * cipher is in, if it is in nothing else; null for one that is in no
     * collection or in a shared one.
     *
     * @return non-empty-list<string>|null
     */
    public static function findMyItemsOwnersIfOnly(string $cipherUuid): ?array
    {
        $owners = [];
        foreach (DB::table(self::TABLE)->join('collections', 'collections.uuid', '=', 'ciphers_collections.collection_uuid')
            ->where('ciphers_collections.cipher_uuid', $cipherUuid)->pluck('collections.default_user_uuid') as $owner) {
            if (! is_string($owner)) {
                return null;
            }
            $owners[] = $owner;
        }

        return $owners === [] ? null : $owners;
    }

    /**
     * @throws ApiError
     */
    public static function deleteAllSharedByOrganization(string $orgUuid): void
    {
        try {
            DB::table(self::TABLE)
                ->whereIn('collection_uuid', DB::table('collections')->select('uuid')->where('org_uuid', $orgUuid)->whereNull('default_user_uuid'))
                ->delete();
        } catch (QueryException) {
            throw ApiError::message('Error removing ciphers from the shared collections');
        }
    }

    private static function updateUsersRevision(string $collectionUuid): void
    {
        OrgCollection::findByUuid($collectionUuid)?->updateUsersRevision();
    }
}
