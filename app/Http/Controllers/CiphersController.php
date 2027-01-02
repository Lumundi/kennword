<?php

namespace App\Http\Controllers;

use App\Auth\ClientVersion;
use App\Auth\Headers;
use App\Auth\OwnerHeaders;
use App\Auth\UserDecryption;
use App\Config\Config;
use App\Database\Transaction;
use App\Http\ApiError;
use App\Http\Data\Body;
use App\Http\Data\CipherData;
use App\Http\Data\Fields;
use App\Http\Data\NumberOrString;
use App\Http\Data\PasswordOrOtpData;
use App\Http\Data\Query;
use App\Http\Data\UploadData;
use App\Http\EmptyResponse;
use App\Http\HttpStatus;
use App\Http\Json;
use App\Models\AccessRank;
use App\Models\Archive;
use App\Models\Attachment;
use App\Models\Cipher;
use App\Models\CipherAccessScope;
use App\Models\CollectionCipher;
use App\Models\CollectionGroup;
use App\Models\CollectionUser;
use App\Models\CustomPermission;
use App\Models\Event;
use App\Models\Favorite;
use App\Models\Folder;
use App\Models\FolderCipher;
use App\Models\Group;
use App\Models\Membership;
use App\Models\OrgCollection;
use App\Models\OrgPolicy;
use App\Models\Send;
use App\Models\User;
use App\Notifications\Notify;
use App\Support\CheckedInt;
use App\Support\Dates;
use App\Support\EscapeDebug;
use App\Support\ItemLimits;
use App\Support\UpdateType;
use App\Support\Uuid;
use DateTimeImmutable;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

/**
 * src/api/core/ciphers.rs; so far the personal vault. Live notifications to
 * other devices are not ported yet; clients see changes at their next sync.
 */
final readonly class CiphersController
{
    /**
     * sends::SIZE_525_MB, the largest upload.
     */
    public const int SIZE_525_MB = 550_502_400;

    private const int ATTACHMENT_SIZE_LEEWAY = 1024 * 1024;

    public function __construct(
        private Config $config,
        private Notify $nt,
    ) {}

    /**
     * GET /api/sync: everything a client keeps of the vault.
     */
    public function sync(Headers $headers, Request $request): Response
    {
        $user = $headers->user;
        $clientVersion = ClientVersion::fromRequest($request);
        $excludeDomains = self::excludeDomains($request);

        $profile = $user->toApi();

        // Clients before 2024.12.0 cannot handle SSH keys.
        $showSshKeys = $clientVersion?->isAtLeast(2024, 12, 0) ?? false;
        $sync = self::syncData($user->uuid);
        $ciphers = array_values(array_filter(
            $this->ciphersJson($headers, $sync),
            static fn (array $cipher): bool => $showSshKeys || $cipher['type'] !== 5,
        ));
        $collections = OrgCollection::findByUserUuid($user->uuid)->map(static fn (OrgCollection $collection): array => $collection->toApiDetails($user->uuid, $sync))->all();
        $policies = OrgPolicy::findConfirmedByUser($user->uuid)->map(static fn (OrgPolicy $policy): array => $policy->toApi())->all();
        $policiesNew = OrgPolicy::findAcceptedAndConfirmedByUser($user->uuid)->map(static fn (OrgPolicy $policy): array => $policy->toApi())->all();

        $sends = Send::findByUser($user->uuid)->map(static fn (Send $send): array => $send->toApi())->all();
        $folders = Folder::findByUser($user->uuid)->map(static fn (Folder $folder): array => $folder->toApi())->all();

        return Json::response(Json::sorted([
            'profile' => $profile,
            'folders' => array_values($folders),
            'collections' => array_values($collections),
            'policies' => array_values($policies),
            'policiesNew' => array_values($policiesNew),
            'ciphers' => $ciphers,
            'domains' => $excludeDomains ? null : CoreController::eqDomains($user, noExcluded: true),
            'sends' => array_values($sends),
            'userDecryption' => UserDecryption::forSync($user, $headers->device, $this->config),
            'object' => 'sync',
        ]));
    }

    /**
     * GET /api/ciphers
     */
    public function getCiphers(Headers $headers): Response
    {
        return Json::response(Json::sorted([
            'data' => $this->ciphersJson($headers),
            'object' => 'list',
            'continuationToken' => null,
        ]));
    }

    /**
     * GET /api/ciphers/{cipher_id}, also as /details.
     */
    public function getCipher(Headers $headers, Request $request, string $cipherId): Response
    {
        return $this->cipherResponse($headers, Uuid::parameter($request, $cipherId), CipherAccessScope::User);
    }

    /**
     * GET /api/ciphers/{cipher_id}/admin
     */
    public function getCipherAdmin(Headers $headers, Request $request, string $cipherId): Response
    {
        return $this->cipherResponse($headers, Uuid::parameter($request, $cipherId), CipherAccessScope::OrganizationAdmin);
    }

    /**
     * ciphers::get_cipher_impl
     *
     * @throws ApiError
     */
    private function cipherResponse(Headers $headers, string $cipherId, CipherAccessScope $scope): Response
    {
        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
        if (! $cipher->isAccessibleToUser($headers->user->uuid, $scope)) {
            throw ApiError::message('Cipher is not owned by user');
        }

        return Json::response(self::cipherJson($cipher, $headers, $scope));
    }

    /**
     * ciphers::cipher_json_for_scope: the cipher as a route with this access
     * answers it. The administrative ones also list the members' My Items it
     * is in, for members with authority over all ciphers, who do not see them
     * otherwise.
     *
     * @return array<string, mixed>
     *
     * @throws ApiError
     */
    private static function cipherJson(Cipher $cipher, Headers $headers, CipherAccessScope $scope, bool $organizationView = false): array
    {
        $json = $cipher->toApi($headers->host, $headers->user->uuid, organizationView: $organizationView, scope: $scope);
        if ($scope === CipherAccessScope::OrganizationAdmin && is_array($json['collectionIds'])
            && self::scopeForMember($cipher, $headers->user->uuid) === CipherAccessScope::OrganizationAdmin) {
            $json['collectionIds'] = [...$json['collectionIds'], ...array_filter(
                CollectionCipher::findMyItemsOfCipher($cipher->uuid),
                static fn (string $collectionId): bool => ! in_array($collectionId, $json['collectionIds'], true),
            )];
        }

        return $json;
    }

    /**
     * ciphers::cipher_scope_for_member: the access for a route that does not tell which one it is.
     */
    private static function scopeForMember(Cipher $cipher, string $userUuid): CipherAccessScope
    {
        return $cipher->organization_uuid === null
            ? CipherAccessScope::User
            : CipherAccessScope::forMember(Membership::findConfirmedByUserAndOrg($userUuid, $cipher->organization_uuid));
    }

    /**
     * POST /api/ciphers
     */
    public function postCiphers(Headers $headers, Request $request): Response
    {
        $data = CipherData::fromFields(Body::json($request));

        $data->checkEncryptedBy($headers->user, $data->organizationId !== null);

        // Mobile clients send 0001-01-01T00:00:00 here; a new cipher has no revision to compare.
        $data->lastKnownRevisionDate = null;

        $cipher = Cipher::new($data->type);
        $this->updateCipherFromData($cipher, $data, $headers, UpdateType::SyncCipherCreate);

        return Json::response($cipher->toApi($headers->host, $headers->user->uuid));
    }

    /**
     * POST /api/ciphers/create: a new cipher of the user or an organization, or
     * a clone.
     */
    public function postCiphersCreate(Headers $headers, Request $request): Response
    {
        return $this->createCipher($headers, $request, CipherAccessScope::User);
    }

    /**
     * POST /api/ciphers/admin: a clone in the Admin Console, for members who
     * may edit any collection.
     */
    public function postCiphersAdmin(Headers $headers, Request $request): Response
    {
        return $this->createCipher($headers, $request, CipherAccessScope::OrganizationAdmin);
    }

    /**
     * ciphers::post_ciphers_create_impl
     *
     * @throws ApiError|HttpStatus
     */
    private function createCipher(Headers $headers, Request $request, CipherAccessScope $scope): Response
    {
        $body = Body::json($request);
        $data = CipherData::fromFields($body->object('cipher', 'Cipher'));
        $collectionIds = $body->stringList('collectionIds', 'CollectionIds');
        self::checkCollectionCount($collectionIds);

        $data->checkEncryptedBy($headers->user, $data->organizationId !== null);
        $this->enforcePersonalOwnershipPolicy($data, $headers);

        if ($scope === CipherAccessScope::OrganizationAdmin) {
            $orgId = $data->organizationId ?? throw ApiError::message('Cipher is not owned by an organization');
            if (Membership::findConfirmedByUserAndOrg($headers->user->uuid, $orgId)?->canEditAnyCollection() !== true) {
                throw ApiError::message('Cipher is not write accessible');
            }
        }

        $cipher = Cipher::new($data->type);
        $cipher->user_uuid = $headers->user->uuid;
        // Clones carry the revision of the original; a new cipher has none to compare.
        $data->lastKnownRevisionDate = null;

        return Json::response($this->shareCipher($cipher, $data, $collectionIds, $headers, $scope));
    }

    /**
     * POST /api/ciphers/import: all items or none pass the validation; the
     * folders are created first, then the ciphers one by one.
     */
    public function postCiphersImport(Headers $headers, Request $request): EmptyResponse
    {
        $body = Body::json($request);
        $ciphers = array_map(CipherData::fromFields(...), $body->objectList('ciphers'));
        $folders = array_map(
            static fn (Fields $folder): array => [$folder->string('name'), $folder->optionalNonEmptyString('id')],
            $body->objectList('folders'),
        );
        $relations = array_map(
            static fn (Fields $relation): array => [$relation->unsigned('key'), $relation->unsigned('value')],
            $body->objectList('folderRelationships'),
        );

        ItemLimits::checkImport(count($ciphers), count($folders), count($relations));
        $this->enforcePersonalOwnershipPolicy(null, $headers);
        $this->validateCipherData($ciphers);

        $folderOfCipher = self::importFolders($folders, $relations, $headers->user->uuid);

        foreach ($ciphers as $index => $data) {
            $data->folderId = $folderOfCipher[$index] ?? null;
            // A personal import always creates personal ciphers, the organization ID is ignored instead of rejected
            $data->organizationId = null;
            $cipher = Cipher::new($data->type);
            $this->updateCipherFromData($cipher, $data, $headers, UpdateType::None);
        }

        $user = $headers->user;
        $user->updateRevision();
        $this->nt->sendUserUpdate(UpdateType::SyncVault, $user, $headers->device->push_uuid);

        return new EmptyResponse;
    }

    /**
     * ciphers::import_folders: creates the imported folders the user does not
     * have yet. A cipher is in one folder at most; the last relation wins.
     *
     * @param  list<array{string, ?string}>  $folders  Name and id
     * @param  list<array{int, int}>  $relations  Index of the cipher and of the folder
     * @return array<int, string> The folder of each cipher, by its index
     *
     * @throws ApiError
     */
    public static function importFolders(array $folders, array $relations, string $userUuid): array
    {
        $existing = Folder::findByUser($userUuid)->pluck('uuid')->all();
        $folderIds = [];
        foreach ($folders as [$name, $id]) {
            if ($id !== null && in_array($id, $existing, true)) {
                $folderIds[] = $id;
            } else {
                $folder = Folder::new($userUuid, $name);
                $folder->save();
                $folderIds[] = $folder->uuid;
            }
        }

        $folderOfCipher = [];
        foreach ($relations as [$cipherIndex, $folderIndex]) {
            if (isset($folderIds[$folderIndex])) {
                $folderOfCipher[$cipherIndex] = $folderIds[$folderIndex];
            }
        }

        return $folderOfCipher;
    }

    /**
     * PUT /api/ciphers/{cipher_id}/share, also POST: an update that may move
     * the cipher into collections of an organization.
     */
    public function putCipherShare(Headers $headers, Request $request, string $cipherId): Response
    {
        $cipherId = Uuid::parameter($request, $cipherId);
        $body = Body::json($request);
        $data = CipherData::fromFields($body->object('cipher', 'Cipher'));
        $collectionIds = $body->stringList('collectionIds', 'CollectionIds');
        self::checkCollectionCount($collectionIds);

        if ($data->organizationId === null) {
            throw ApiError::message('Cipher OrganizationId is required.');
        }
        if ($collectionIds === []) {
            throw ApiError::message('You must select at least one collection.');
        }
        // Only the user's own ciphers are shared, like Bitwarden's PutShare.
        // Write access alone let a member link an organization's cipher to any collection they may write to.
        if (Cipher::findByUuid($cipherId)?->user_uuid !== $headers->user->uuid) {
            throw ApiError::message("Cipher doesn't exist", 404);
        }
        $data->checkEncryptedFor($headers->user->uuid);

        return Json::response($this->shareCipher($cipherId, $data, $collectionIds, $headers));
    }

    /**
     * PUT /api/ciphers/share: several ciphers into the same collections. The
     * answer lists the shared ciphers the user still sees, as cipherMini.
     */
    public function putCipherShareSelected(Headers $headers, Request $request): Response
    {
        $body = Body::json($request);
        $ciphers = array_map(CipherData::fromFields(...), $body->objectList('ciphers', 'Ciphers'));
        // The Android app writes these with an upper-case first letter.
        $collectionIds = $body->stringList('collectionIds', 'CollectionIds');

        if ($ciphers === []) {
            throw ApiError::message('You must select at least one cipher.');
        }
        if (array_any($ciphers, static fn (CipherData $cipher): bool => $cipher->id === null || $cipher->organizationId === null)) {
            throw ApiError::message('All Ciphers must have an Id and OrganizationId.');
        }
        if (array_any($ciphers, static fn (CipherData $cipher): bool => $cipher->organizationId !== $ciphers[0]->organizationId)) {
            throw ApiError::message('All ciphers must be for the same organization.');
        }
        if ($collectionIds === []) {
            throw ApiError::message('You must select at least one collection.');
        }
        // Bitwarden's PutShareMany has no limit; its web vault selects at most 500 items.
        ItemLimits::checkBulk(count($ciphers), 'share');
        self::checkCollectionCount($collectionIds);
        foreach ($ciphers as $cipher) {
            $cipher->validate();
        }
        foreach ($ciphers as $cipher) {
            $cipher->checkEncryptedFor($headers->user->uuid);
        }
        // Only the user's own ciphers, all checked before anything is written.
        $owned = Cipher::findOwnedByUser($headers->user->uuid)->keyBy('uuid');
        foreach ($ciphers as $cipher) {
            $saved = ($cipher->id === null ? null : $owned->get($cipher->id)) ?? throw ApiError::message('Trying to share ciphers that you do not own.');
            $this->validateCipherUpdate($saved, $cipher, $headers, UpdateType::None);
        }

        $responses = [];
        foreach ($ciphers as $data) {
            $id = $data->id ?? throw ApiError::message('Request missing ids field');
            $response = $this->shareCipher($id, $data, $collectionIds, $headers, override: UpdateType::None);
            // Like upstream's VisibleToClient: not if sharing took the user's access away.
            if (Cipher::findByUuid($id)?->isAccessibleToUser($headers->user->uuid) === true) {
                $responses[] = self::cipherMini($response);
            }
        }

        // Multi share actions do not send out a push for each cipher, we need to send a general sync here
        $this->nt->sendUserUpdate(UpdateType::SyncCiphers, $headers->user, $headers->device->push_uuid);

        return Json::response(Json::sorted(['data' => $responses, 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * PUT /api/ciphers/{cipher_id}/collections, also POST: the cipher's
     * collections, as far as the user can write to them.
     */
    public function putCollectionsUpdate(Headers $headers, Request $request, string $cipherId): Response
    {
        return Json::response($this->updateCollectionsOrFail($headers, $request, $cipherId, self::collectionIds($request)));
    }

    /**
     * PUT /api/ciphers/{cipher_id}/shared-folders: collections as Bitwarden
     * calls them now. These routes only exist as PUT; the older ones stay for
     * older clients.
     */
    public function putSharedFoldersUpdate(Headers $headers, Request $request, string $cipherId): Response
    {
        return Json::response(self::withSharedFolderIds($this->updateCollectionsOrFail($headers, $request, $cipherId, self::sharedFolderIds($request))));
    }

    /**
     * PUT /api/ciphers/{cipher_id}/collections_v2, also POST
     */
    public function putCollections2Update(Headers $headers, Request $request, string $cipherId): Response
    {
        $cipher = $this->updateCollections($headers, $request, $cipherId, self::collectionIds($request), CipherAccessScope::User);

        return Json::response(Json::sorted(['object' => 'optionalCipherDetails', 'unavailable' => $cipher === null, 'cipher' => $cipher]));
    }

    /**
     * PUT /api/ciphers/{cipher_id}/shared-folders_v2
     */
    public function putSharedFolders2Update(Headers $headers, Request $request, string $cipherId): Response
    {
        $cipher = $this->updateCollections($headers, $request, $cipherId, self::sharedFolderIds($request), CipherAccessScope::User);

        return Json::response(Json::sorted([
            'object' => 'optionalCipherDetails',
            'unavailable' => $cipher === null,
            'cipher' => $cipher === null ? null : self::withSharedFolderIds($cipher),
        ]));
    }

    /**
     * PUT /api/ciphers/{cipher_id}/collections-admin, also POST: as above,
     * starting from all of an admin's collections, answered in the
     * organization's view.
     */
    public function putCollectionsAdmin(Headers $headers, Request $request, string $cipherId): Response
    {
        return Json::response($this->updateCollections($headers, $request, $cipherId, self::collectionIds($request), CipherAccessScope::OrganizationAdmin));
    }

    /**
     * PUT /api/ciphers/{cipher_id}/shared-folders-admin
     */
    public function putSharedFoldersAdmin(Headers $headers, Request $request, string $cipherId): Response
    {
        $cipher = $this->updateCollections($headers, $request, $cipherId, self::sharedFolderIds($request), CipherAccessScope::OrganizationAdmin);

        return Json::response($cipher === null ? null : self::withSharedFolderIds($cipher));
    }

    /**
     * CollectionsAdminData
     *
     * @return list<string>
     *
     * @throws HttpStatus
     */
    private static function collectionIds(Request $request): array
    {
        return Body::json($request)->stringList('collectionIds', 'CollectionIds');
    }

    /**
     * SharedFoldersData
     *
     * @return list<string>
     *
     * @throws HttpStatus
     */
    private static function sharedFolderIds(Request $request): array
    {
        return Body::json($request)->stringList('sharedFolderIds', 'SharedFolderIds');
    }

    /**
     * ciphers::add_shared_folder_ids: Bitwarden answers sharedFolderIds
     * instead of collectionIds, but its SDK still reads the latter.
     *
     * @param  array<string, mixed>  $cipher
     * @return array<string, mixed>
     */
    private static function withSharedFolderIds(array $cipher): array
    {
        return Json::sorted([...$cipher, 'sharedFolderIds' => $cipher['collectionIds'] ?? []]);
    }

    /**
     * PUT /api/ciphers/{cipher_id}, also POST.
     */
    public function putCipher(Headers $headers, Request $request, string $cipherId): Response
    {
        $cipherId = Uuid::parameter($request, $cipherId);

        return $this->updateCipher($headers, $cipherId, CipherData::fromFields(Body::json($request)), CipherAccessScope::User);
    }

    /**
     * PUT /api/ciphers/{cipher_id}/admin, also POST: only organization ciphers.
     */
    public function putCipherAdmin(Headers $headers, Request $request, string $cipherId): Response
    {
        $cipherId = Uuid::parameter($request, $cipherId);
        $data = CipherData::fromFields(Body::json($request));

        // Only organization ciphers can be edited here, updateCipher() rejects an organization ID that isn't the cipher's
        if ($data->organizationId === null) {
            throw ApiError::message('Resource not found.', 404, 'Cipher is not an organization cipher');
        }

        return $this->updateCipher($headers, $cipherId, $data, CipherAccessScope::OrganizationAdmin);
    }

    /**
     * ciphers::put_cipher_impl
     *
     * @throws ApiError
     */
    private function updateCipher(Headers $headers, string $cipherId, CipherData $data, CipherAccessScope $scope): Response
    {
        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
        if (! $cipher->isWriteAccessibleToUser($headers->user->uuid, $scope)) {
            throw ApiError::message('Cipher is not write accessible');
        }
        // Against the cipher as it is rather than the organization the client claims.
        $data->checkEncryptedBy($headers->user, $cipher->organization_uuid !== null);

        // Moving a cipher into an organization is only possible through the share endpoints
        if ($cipher->organization_uuid !== $data->organizationId) {
            throw ApiError::message('Organization mismatch. Please resync the client before updating the cipher');
        }

        $this->updateCipherFromData($cipher, $data, $headers, UpdateType::SyncCipherUpdate);

        return Json::response(self::cipherJson($cipher, $headers, $scope));
    }

    /**
     * PUT /api/ciphers/{cipher_id}/partial, also POST: only the user's folder and
     * favorite, which also works for read-only ciphers.
     */
    public function putCipherPartial(Headers $headers, Request $request, string $cipherId): Response
    {
        $cipherId = Uuid::parameter($request, $cipherId);
        $body = Body::json($request);
        $folderId = $body->optionalNonEmptyString('folderId');
        $favorite = $body->bool('favorite');

        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message('Cipher does not exist');
        if (! $cipher->isAccessibleToUser($headers->user->uuid)) {
            throw ApiError::message('Cipher does not exist', logMessage: 'Cipher is not accessible for the current user');
        }
        if ($folderId !== null && Folder::findByUuidAndUser($folderId, $headers->user->uuid) === null) {
            throw ApiError::message('Invalid folder', logMessage: 'Folder does not exist or belongs to another user');
        }

        $cipher->moveToFolder($folderId, $headers->user->uuid);
        $cipher->setFavorite($favorite, $headers->user->uuid);

        return Json::response($cipher->toApi($headers->host, $headers->user->uuid));
    }

    /**
     * GET /api/ciphers/{cipher_id}/attachment/{attachment_id}: the attachment
     * with a fresh download URL.
     */
    public function getAttachment(Headers $headers, Request $request, string $cipherId, string $attachmentId): Response
    {
        $cipherId = Uuid::parameter($request, $cipherId);
        $attachmentId = Uuid::idParameter($request, $attachmentId);

        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
        if (! $cipher->isAccessibleToUser($headers->user->uuid)) {
            throw ApiError::message('Cipher is not accessible');
        }

        return Json::response(self::attachmentOfCipher($cipherId, $attachmentId)->toApiForDownload($headers->host));
    }

    /**
     * GET /api/ciphers/{cipher_id}/attachment/{attachment_id}/admin: for
     * members who may edit every cipher of the organization, or open this one
     * themselves.
     */
    public function getAttachmentAdmin(Headers $headers, Request $request, string $cipherId, string $attachmentId): Response
    {
        $cipherId = Uuid::parameter($request, $cipherId);
        $attachmentId = Uuid::idParameter($request, $attachmentId);

        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
        if ($cipher->organization_uuid === null) {
            throw ApiError::message('Cipher is not owned by an organization', 404);
        }
        $isAdmin = self::scopeForMember($cipher, $headers->user->uuid) === CipherAccessScope::OrganizationAdmin
            && $cipher->isWriteAccessibleToUser($headers->user->uuid, CipherAccessScope::OrganizationAdmin);
        if (! $isAdmin && ! $cipher->isAccessibleToUser($headers->user->uuid)) {
            throw ApiError::message('Cipher is not accessible', 404);
        }

        return Json::response(self::attachmentOfCipher($cipherId, $attachmentId)->toApiForDownload($headers->host));
    }

    /**
     * @throws ApiError
     */
    public static function attachmentOfCipher(string $cipherId, string $attachmentId): Attachment
    {
        $attachment = Attachment::findById($attachmentId) ?? throw ApiError::message("Attachment doesn't exist");

        return $attachment->cipher_uuid === $cipherId ? $attachment : throw ApiError::message("Attachment doesn't belong to cipher");
    }

    /**
     * POST /api/ciphers/{cipher_id}/attachment/v2: the record of a new
     * attachment, and where to upload its data.
     */
    public function postAttachmentV2(Headers $headers, Request $request, string $cipherId): Response
    {
        $cipherId = Uuid::parameter($request, $cipherId);
        $body = Body::json($request);
        $key = $body->string('key');
        $fileName = $body->string('fileName');
        $fileSize = NumberOrString::optional($body, 'fileSize') ?? throw new HttpStatus(422, 'Missing field `fileSize`.');
        $scope = CipherAccessScope::requested($body->optionalBool('adminRequest'));

        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
        if (! $cipher->isWriteAccessibleToUser($headers->user->uuid, $scope)) {
            throw ApiError::message('Cipher is not write accessible');
        }

        $size = NumberOrString::intoI64($fileSize);
        if ($size < 0) {
            throw ApiError::message("Attachment size can't be negative");
        }
        // The upload limit; nothing larger arrives.
        if ($size > self::SIZE_525_MB) {
            throw ApiError::message('Max file size is 525 MB.');
        }

        $sizeLimit = $this->attachmentSizeLimit($cipher, 0);
        if ($sizeLimit !== null && $size > $sizeLimit) {
            throw ApiError::message('Attachment storage limit exceeded with this file');
        }

        $attachmentId = Attachment::generateId();
        Attachment::new($attachmentId, $cipher->uuid, $fileName, $size, $key)->save();
        $this->notifyAttachmentCreated($cipher, $headers);

        return Json::response(Json::sorted([
            'object' => 'attachment-fileUpload',
            'attachmentId' => $attachmentId,
            'url' => "/ciphers/{$cipher->uuid}/attachment/{$attachmentId}",
            // FileUploadType::Direct: to this server, not to Azure.
            'fileUploadType' => 0,
            ($scope === CipherAccessScope::OrganizationAdmin ? 'cipherMiniResponse' : 'cipherResponse') => self::cipherJson($cipher, $headers, $scope),
        ]));
    }

    /**
     * POST /api/ciphers/{cipher_id}/attachment/{attachment_id}: the data of
     * an attachment created through the v2 API.
     */
    public function postAttachmentV2Data(Request $request, string $cipherId, string $attachmentId): EmptyResponse
    {
        UploadData::requireMultipart($request);
        $headers = app(Headers::class);
        $cipherId = Uuid::parameter($request, $cipherId);
        $attachmentId = Uuid::idParameter($request, $attachmentId);
        $data = UploadData::fromRequest($request);

        $attachment = Attachment::findById($attachmentId) ?? throw ApiError::message("Attachment doesn't exist");
        if ($attachment->cipher_uuid !== $cipherId) {
            throw ApiError::message("Attachment doesn't belong to cipher");
        }

        // The request does not tell whether it is an administrative one.
        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
        $this->saveAttachment($attachment, $cipherId, $data, $headers, self::scopeForMember($cipher, $headers->user->uuid));

        return new EmptyResponse;
    }

    /**
     * POST /api/ciphers/{cipher_id}/attachment: the legacy upload, record and
     * data at once.
     */
    public function postAttachment(Request $request, string $cipherId): Response
    {
        return $this->uploadAttachment($request, $cipherId, CipherAccessScope::User);
    }

    /**
     * POST /api/ciphers/{cipher_id}/attachment-admin
     */
    public function postAttachmentAdmin(Request $request, string $cipherId): Response
    {
        return $this->uploadAttachment($request, $cipherId, CipherAccessScope::OrganizationAdmin);
    }

    /**
     * ciphers::post_attachment_impl
     *
     * @throws ApiError|HttpStatus
     */
    private function uploadAttachment(Request $request, string $cipherId, CipherAccessScope $scope): Response
    {
        UploadData::requireMultipart($request);
        $headers = app(Headers::class);
        $cipherId = Uuid::parameter($request, $cipherId);
        $data = UploadData::fromRequest($request);

        $cipher = $this->saveAttachment(null, $cipherId, $data, $headers, $scope);

        return Json::response(self::cipherJson($cipher, $headers, $scope));
    }

    /**
     * POST /api/ciphers/{cipher_id}/attachment/{attachment_id}/share: replace
     * an attachment by a new upload.
     */
    public function postAttachmentShare(Request $request, string $cipherId, string $attachmentId): Response
    {
        UploadData::requireMultipart($request);
        $headers = app(Headers::class);
        $cipherId = Uuid::parameter($request, $cipherId);
        $attachmentId = Uuid::idParameter($request, $attachmentId);
        $data = UploadData::fromRequest($request);

        $this->deleteAttachmentById($cipherId, $attachmentId, $headers, CipherAccessScope::User);
        $cipher = $this->saveAttachment(null, $cipherId, $data, $headers, CipherAccessScope::User);

        return Json::response($cipher->toApi($headers->host, $headers->user->uuid));
    }

    /**
     * DELETE /api/ciphers/{cipher_id}/attachment/{attachment_id}, also POST .../delete
     */
    public function deleteAttachment(Headers $headers, Request $request, string $cipherId, string $attachmentId): Response
    {
        $cipherId = Uuid::parameter($request, $cipherId);
        $attachmentId = Uuid::idParameter($request, $attachmentId);

        return Json::response($this->deleteAttachmentById($cipherId, $attachmentId, $headers, CipherAccessScope::User));
    }

    /**
     * DELETE /api/ciphers/{cipher_id}/attachment/{attachment_id}/admin, also POST .../delete-admin
     */
    public function deleteAttachmentAdmin(Headers $headers, Request $request, string $cipherId, string $attachmentId): Response
    {
        $cipherId = Uuid::parameter($request, $cipherId);
        $attachmentId = Uuid::idParameter($request, $attachmentId);

        return Json::response($this->deleteAttachmentById($cipherId, $attachmentId, $headers, CipherAccessScope::OrganizationAdmin));
    }

    /**
     * PUT /api/ciphers/{cipher_id}/delete: into the trash.
     */
    public function softDeleteCipher(Headers $headers, Request $request, string $cipherId): EmptyResponse
    {
        $this->deleteCipherByUuid(Uuid::parameter($request, $cipherId), $headers, CipherAccessScope::User, soft: true, multi: false);

        return new EmptyResponse;
    }

    /**
     * PUT /api/ciphers/{cipher_id}/delete-admin
     */
    public function softDeleteCipherAdmin(Headers $headers, Request $request, string $cipherId): EmptyResponse
    {
        $this->deleteCipherByUuid(Uuid::parameter($request, $cipherId), $headers, CipherAccessScope::OrganizationAdmin, soft: true, multi: false);

        return new EmptyResponse;
    }

    /**
     * DELETE /api/ciphers/{cipher_id}, also POST .../delete: for good.
     */
    public function deleteCipher(Headers $headers, Request $request, string $cipherId): EmptyResponse
    {
        $this->deleteCipherByUuid(Uuid::parameter($request, $cipherId), $headers, CipherAccessScope::User, soft: false, multi: false);

        return new EmptyResponse;
    }

    /**
     * DELETE /api/ciphers/{cipher_id}/admin, also POST .../delete-admin
     */
    public function deleteCipherAdmin(Headers $headers, Request $request, string $cipherId): EmptyResponse
    {
        $this->deleteCipherByUuid(Uuid::parameter($request, $cipherId), $headers, CipherAccessScope::OrganizationAdmin, soft: false, multi: false);

        return new EmptyResponse;
    }

    /**
     * PUT /api/ciphers/delete: several into the trash.
     */
    public function softDeleteCiphers(Headers $headers, Request $request): EmptyResponse
    {
        return $this->deleteMultiple($headers, $request, CipherAccessScope::User, soft: true);
    }

    /**
     * PUT /api/ciphers/delete-admin
     */
    public function softDeleteCiphersAdmin(Headers $headers, Request $request): EmptyResponse
    {
        return $this->deleteMultiple($headers, $request, CipherAccessScope::OrganizationAdmin, soft: true);
    }

    /**
     * DELETE /api/ciphers, also POST /api/ciphers/delete: several for good.
     */
    public function deleteCiphers(Headers $headers, Request $request): EmptyResponse
    {
        return $this->deleteMultiple($headers, $request, CipherAccessScope::User, soft: false);
    }

    /**
     * DELETE /api/ciphers/admin, also POST /api/ciphers/delete-admin
     */
    public function deleteCiphersAdmin(Headers $headers, Request $request): EmptyResponse
    {
        return $this->deleteMultiple($headers, $request, CipherAccessScope::OrganizationAdmin, soft: false);
    }

    /**
     * ciphers::delete_multiple_ciphers
     *
     * @throws ApiError|HttpStatus
     */
    private function deleteMultiple(Headers $headers, Request $request, CipherAccessScope $scope, bool $soft): EmptyResponse
    {
        foreach (self::cipherIds($request, 'delete', $soft ? '' : ' Consider using the "Purge Vault" option instead.') as $cipherId) {
            $this->deleteCipherByUuid($cipherId, $headers, $scope, $soft, multi: true);
        }

        // Multi delete actions do not send out a push for each cipher, we need to send a general sync here
        $this->nt->sendUserUpdate(UpdateType::SyncCiphers, $headers->user, $headers->device->push_uuid);

        return new EmptyResponse;
    }

    /**
     * PUT /api/ciphers/{cipher_id}/restore: out of the trash.
     */
    public function restoreCipher(Headers $headers, Request $request, string $cipherId): Response
    {
        return Json::response($this->restoreCipherByUuid(Uuid::parameter($request, $cipherId), $headers, CipherAccessScope::User, multi: false));
    }

    /**
     * PUT /api/ciphers/{cipher_id}/restore-admin
     */
    public function restoreCipherAdmin(Headers $headers, Request $request, string $cipherId): Response
    {
        return Json::response($this->restoreCipherByUuid(Uuid::parameter($request, $cipherId), $headers, CipherAccessScope::OrganizationAdmin, multi: false));
    }

    /**
     * PUT /api/ciphers/restore
     */
    public function restoreCiphers(Headers $headers, Request $request): Response
    {
        return $this->restoreMultiple($headers, $request, CipherAccessScope::User);
    }

    /**
     * PUT /api/ciphers/restore-admin
     */
    public function restoreCiphersAdmin(Headers $headers, Request $request): Response
    {
        return $this->restoreMultiple($headers, $request, CipherAccessScope::OrganizationAdmin);
    }

    /**
     * ciphers::restore_multiple_ciphers
     *
     * @throws ApiError|HttpStatus
     */
    private function restoreMultiple(Headers $headers, Request $request, CipherAccessScope $scope): Response
    {
        $ciphers = [];
        foreach (self::cipherIds($request, 'restore') as $cipherId) {
            $ciphers[] = $this->restoreCipherByUuid($cipherId, $headers, $scope, multi: true);
        }

        // Multi move actions do not send out a push for each cipher, we need to send a general sync here
        $this->nt->sendUserUpdate(UpdateType::SyncCiphers, $headers->user, $headers->device->push_uuid);

        return Json::response(Json::sorted(['data' => $ciphers, 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * POST /api/ciphers/move, also PUT
     */
    public function moveCiphers(Headers $headers, Request $request): EmptyResponse
    {
        $body = Body::json($request);
        $folderId = $body->optionalNonEmptyString('folderId');
        $ids = $body->stringList('ids');
        $userUuid = $headers->user->uuid;
        ItemLimits::checkBulk(count($ids), 'move');

        // Unlike path parameters, ids in the body are not checked before they reach the query.
        if (! array_all($ids, Uuid::isValid(...))) {
            throw ApiError::message('Invalid cipher ID provided');
        }

        if ($folderId !== null && Folder::findByUuidAndUser($folderId, $userUuid) === null) {
            throw ApiError::message('Invalid folder', logMessage: 'Folder does not exist or belongs to another user');
        }

        // Ciphers the user cannot access are left out. Upstream's query takes
        // no ids as no filter, so an empty list moves every cipher.
        $accessible = Cipher::findByUserVisible($userUuid, $ids);
        $singleCipher = null;
        $failure = null;
        foreach ($accessible as $cipher) {
            try {
                $cipher->moveToFolderWithoutRevisionUpdate($folderId, $userUuid);
            } catch (ApiError $error) {
                $failure = $error;
                break;
            }
            if (count($ids) === 1) {
                $singleCipher = $cipher;
            }
        }
        // Update the revision once for the whole batch. Also when a move failed halfway,
        // since the ciphers moved before it are already changed.
        if ($accessible->isNotEmpty()) {
            User::updateUuidRevision($userUuid);
        }
        if ($failure !== null) {
            throw $failure;
        }

        if ($singleCipher !== null) {
            $this->nt->sendCipherUpdate(UpdateType::SyncCipherUpdate, $singleCipher, [$userUuid], $headers->device);
        } else {
            // Multi move actions do not send out a push for each cipher, we need to send a general sync here
            $this->nt->sendUserUpdate(UpdateType::SyncCiphers, $headers->user, $headers->device->push_uuid);
        }

        if (count($ids) !== $accessible->count()) {
            throw ApiError::message("Not all ciphers are moved! {$accessible->count()} of the selected ".count($ids).' were moved.');
        }

        return new EmptyResponse;
    }

    /**
     * POST /api/ciphers/purge: empty the personal vault. With an
     * organizationId it is the organization's vault (purge_org_vault).
     */
    public function purgeVault(Headers $headers, Request $request): EmptyResponse
    {
        $organizationId = Query::first($request, 'organizationId');
        if ($organizationId !== null) {
            // purge_org_vault, which only owners reach.
            $owner = app(OwnerHeaders::class);
            if ($organizationId !== $owner->membership->org_uuid) {
                throw ApiError::message('Organization not found', logMessage: "Organization id's do not match");
            }
            $data = PasswordOrOtpData::fromFields(Body::json($request));
            $data->validate($owner->user, $this->config);

            $member = Membership::findConfirmedByUserAndOrg($owner->user->uuid, $organizationId);
            if ($member === null || $member->atype !== Membership::TYPE_OWNER) {
                throw ApiError::message("You don't have permission to purge the organization vault");
            }
            Cipher::purgeOrganization($organizationId);
            $this->nt->sendUserUpdate(UpdateType::SyncVault, $owner->user, $owner->device->push_uuid);

            Event::log(Event::ORGANIZATION_PURGED_VAULT, $organizationId, $organizationId, $owner->user->uuid, $owner->device->atype, $owner->ip);

            return new EmptyResponse;
        }

        $data = PasswordOrOtpData::fromFields(Body::json($request));
        $user = $headers->user;
        $data->validate($user, $this->config);

        foreach (Cipher::findOwnedByUser($user->uuid) as $cipher) {
            $cipher->deleteCipher();
        }
        Folder::deleteAllByUser($user->uuid);
        $user->updateRevision();
        $this->nt->sendUserUpdate(UpdateType::SyncVault, $user, $headers->device->push_uuid);

        return new EmptyResponse;
    }

    /**
     * PUT /api/ciphers/{cipher_id}/archive
     */
    public function archiveCipher(Headers $headers, Request $request, string $cipherId): Response
    {
        return Json::response($this->archiveCipherByUuid(Uuid::parameter($request, $cipherId), $headers, archive: true, multi: false));
    }

    /**
     * PUT /api/ciphers/archive
     */
    public function archiveCiphers(Headers $headers, Request $request): Response
    {
        return $this->archiveMultiple($headers, $request, archive: true);
    }

    /**
     * PUT /api/ciphers/{cipher_id}/unarchive
     */
    public function unarchiveCipher(Headers $headers, Request $request, string $cipherId): Response
    {
        return Json::response($this->archiveCipherByUuid(Uuid::parameter($request, $cipherId), $headers, archive: false, multi: false));
    }

    /**
     * PUT /api/ciphers/unarchive
     */
    public function unarchiveCiphers(Headers $headers, Request $request): Response
    {
        return $this->archiveMultiple($headers, $request, archive: false);
    }

    /**
     * The visible ciphers of the user, with the per-user data gathered once.
     *
     * @param  array{folders: array<string, string>, favorites: list<string>, archives: array<string, DateTimeImmutable>, members: array<string, Membership>, collections: array<string, list<string>>, userCollections: array<string, CollectionUser>, groupCollections: array<string, CollectionGroup>, groupFullAccessOrgs: list<string>, myItemsOnly: array<string, true>}|null  $sync
     * @return list<array<string, mixed>>
     */
    public function ciphersJson(Headers $headers, ?array $sync = null): array
    {
        $userUuid = $headers->user->uuid;
        $sync ??= self::syncData($userUuid);

        return array_values(Cipher::findByUserVisible($userUuid)->map(static fn (Cipher $cipher): array => $cipher->toApi($headers->host, $userUuid, $sync))->all());
    }

    /**
     * CipherSyncData: what many ciphers and collections need, gathered once.
     * An organization's view has no folders, favorites or archives.
     *
     * @return array{folders: array<string, string>, favorites: list<string>, archives: array<string, DateTimeImmutable>, members: array<string, Membership>, collections: array<string, list<string>>, userCollections: array<string, CollectionUser>, groupCollections: array<string, CollectionGroup>, groupFullAccessOrgs: list<string>, myItemsOnly: array<string, true>}
     */
    public static function syncData(string $userUuid, bool $organizationView = false): array
    {
        $members = [];
        foreach (Membership::findConfirmedByUser($userUuid) as $member) {
            $members[$member->org_uuid] = $member;
        }
        $userCollections = [];
        foreach (CollectionUser::findByUser($userUuid) as $access) {
            $userCollections[$access->collectionUuid] = $access;
        }
        $groups = Group::enabled();
        // Per collection the highest ranked access of the user's groups.
        $groupCollections = [];
        foreach ($groups ? CollectionGroup::findByUser($userUuid) : [] as $access) {
            $existing = $groupCollections[$access->collectionUuid] ?? null;
            if ($existing === null || AccessRank::of([$access->readOnly, $access->hidePasswords, $access->manage])
                > AccessRank::of([$existing->readOnly, $existing->hidePasswords, $existing->manage])) {
                $groupCollections[$access->collectionUuid] = $access;
            }
        }
        $groupFullAccessOrgs = $groups ? Group::orgsByUserWithFullAccess($userUuid) : [];
        // Only access to a whole organization has to leave out what is only in My Items.
        $fullAccessOrgs = array_filter($members, static fn (Membership $member): bool => $member->hasFullAccess() || in_array($member->org_uuid, $groupFullAccessOrgs, true));

        return [
            'folders' => $organizationView ? [] : FolderCipher::folderByCipherForUser($userUuid),
            'favorites' => $organizationView ? [] : Favorite::cipherUuidsOfUser($userUuid),
            'archives' => $organizationView ? [] : Archive::archivedAtByCipherForUser($userUuid),
            'members' => $members,
            // The organization's view lists every collection of its ciphers and fills this in itself.
            'collections' => $organizationView ? [] : Cipher::collectionsWithCipherByUser($userUuid),
            'userCollections' => $userCollections,
            'groupCollections' => $groupCollections,
            'groupFullAccessOrgs' => $groupFullAccessOrgs,
            'myItemsOnly' => $organizationView ? [] : CollectionCipher::findMyItemsOnlyByOrgs(array_map(strval(...), array_keys($fullAccessOrgs))),
        ];
    }

    /**
     * ciphers::update_cipher_from_data
     *
     * @param  UpdateType  $updateType  None for imports: no revision check, no event
     * @param  list<string>|null  $sharedToCollections  The collections a share put the cipher in
     * @param  bool  $sideEffects  False when the caller sends notifications and logs events itself, after its transaction
     * @param  bool  $unassignedOrgImport  Whether Access import/export allows an item in no collection
     *
     * @throws ApiError
     */
    public function updateCipherFromData(Cipher $cipher, CipherData $data, Headers $headers, UpdateType $updateType, ?array $sharedToCollections = null,
        bool $sideEffects = true, bool $unassignedOrgImport = false): void
    {
        $this->enforcePersonalOwnershipPolicy($data, $headers);
        $this->saveCipherData($cipher, $data, $headers, $updateType, $sharedToCollections, $sideEffects, $unassignedOrgImport);
    }

    /**
     * ciphers::rotate_cipher_data: like upstream, the personal ownership
     * policy does not stop a key rotation. No sync notifications either, as
     * the other sessions still hold the old user key.
     *
     * @throws ApiError
     */
    public function rotateCipherData(Cipher $cipher, CipherData $data, Headers $headers): void
    {
        $this->saveCipherData($cipher, $data, $headers, UpdateType::None, null);
    }

    /**
     * ciphers::validate_cipher_update: the checks of saving a cipher, also
     * for callers that make them before anything is written.
     *
     * @throws ApiError
     */
    public function validateCipherUpdate(Cipher $cipher, CipherData $data, Headers $headers, UpdateType $updateType): void
    {
        // A client must not overwrite a newer version with its stale copy.
        if ($updateType !== UpdateType::None && $data->lastKnownRevisionDate !== null) {
            $known = Dates::parseNaive($data->lastKnownRevisionDate);
            if ($known === null) {
                logger()->warning("Error parsing LastKnownRevisionDate '".EscapeDebug::of($data->lastKnownRevisionDate)."'");
            } else {
                $difference = ((int) $cipher->updated_at->format('Uu')) - ((int) $known->format('Uu'));
                if (intdiv($difference, 1_000_000) > 1) {
                    throw ApiError::message('The client copy of this cipher is out of date. Resync the client and try again.');
                }
            }
        }

        $maxNoteSize = $this->config->int('_max_note_size');
        if ($data->notes !== null && strlen($data->notes) > $maxNoteSize) {
            throw ApiError::message("The field Notes exceeds the maximum encrypted value length of {$maxNoteSize} characters.");
        }

        if ($data->folderId !== null && Folder::findByUuidAndUser($data->folderId, $headers->user->uuid) === null) {
            throw ApiError::message('Invalid folder', logMessage: 'Folder does not exist or belongs to another user');
        }
    }

    /**
     * ciphers::save_cipher_data
     *
     * @param  list<string>|null  $sharedToCollections
     *
     * @throws ApiError
     */
    private function saveCipherData(Cipher $cipher, CipherData $data, Headers $headers, UpdateType $updateType, ?array $sharedToCollections,
        bool $sideEffects = true, bool $unassignedOrgImport = false): void
    {
        $data->validate();
        $this->validateCipherUpdate($cipher, $data, $headers, $updateType);

        if ($cipher->organization_uuid !== null && $cipher->organization_uuid !== $data->organizationId) {
            throw ApiError::message('Organization mismatch. Please resync the client before updating the cipher');
        }

        // A personal cipher moving into an organization.
        $transfer = $cipher->organization_uuid === null && $data->organizationId !== null;
        if ($data->organizationId !== null) {
            $member = Membership::findConfirmedByUserAndOrg($headers->user->uuid, $data->organizationId)
                ?? throw ApiError::message("You don't have permission to add item to organization");
            // Collections that were shared to were checked for write access by the caller;
            // write access to the cipher counts only once it belongs to the organization.
            if (($sharedToCollections ?? []) !== [] || $member->canEditAnyCollection()
                || ($unassignedOrgImport && $member->hasCustomPermission(CustomPermission::AccessImportExport))
                || (! $transfer && $cipher->isWriteAccessibleToUser($headers->user->uuid))) {
                $cipher->organization_uuid = $data->organizationId;
                $cipher->user_uuid = null;
            } else {
                throw ApiError::message("You don't have permission to add cipher directly to organization");
            }
        } else {
            $cipher->user_uuid = $headers->user->uuid;
        }

        // Rotating keys renames attachments and gives them new keys.
        foreach ($data->attachments2 ?? [] as $id => $attachment) {
            $saved = Attachment::query()->where('id', $id)->first();
            if ($saved === null) {
                // Removed by another client; upstream ignores it too.
                logger()->warning('Attachment '.EscapeDebug::of($id)." doesn't exist");

                continue;
            }
            if ($saved->cipher_uuid !== $cipher->uuid) {
                // Clones carry the attachment data without the files.
                logger()->warning('Attachment is not owned by the cipher');

                break;
            }
            $saved->akey = $attachment['key'];
            $saved->file_name = $attachment['fileName'];
            $saved->save();
        }

        self::setCipherContent($cipher, $data);

        $cipher->save();
        $cipher->moveToFolder($data->folderId, $headers->user->uuid);
        $cipher->setFavorite($data->favorite, $headers->user->uuid);

        if ($data->archivedDate === null) {
            Archive::deleteByCipher($headers->user->uuid, $cipher->uuid);
        } else {
            $archivedAt = Dates::parseNaive($data->archivedDate);
            if ($archivedAt === null) {
                logger()->warning("Error parsing ArchivedDate '".EscapeDebug::of($data->archivedDate)."'");
            } else {
                Archive::store($headers->user->uuid, $cipher->uuid, $archivedAt);
            }
        }

        if ($updateType !== UpdateType::None && $sideEffects) {
            self::logCipherSaved($cipher, $updateType, $transfer, $headers);
            $this->nt->sendCipherUpdate($updateType, $cipher, $cipher->updateUsersRevision(), $headers->device, $sharedToCollections);
        }
    }

    /**
     * ciphers::set_cipher_content: the cipher's own content, which has passed
     * CipherData::validate().
     *
     * @throws ApiError
     */
    private static function setCipherContent(Cipher $cipher, CipherData $data): void
    {
        $typeKey = Cipher::TYPE_KEYS[$data->type] ?? throw ApiError::message('Invalid type');

        if ($data->data !== null && $data->isBlob()) {
            // A blob holds everything, the name included; that column cannot be null.
            $cipher->name = '';
            $cipher->notes = null;
            $cipher->fields = null;
            $cipher->password_history = null;
            $cipher->data = $data->data;
        } else {
            $typeData = $data->typeData[$typeKey] ?? throw ApiError::message('Data missing');
            // Javascript clients add a 'response' key that has no place in the stored data.
            if (is_array($typeData) && ! array_is_list($typeData)) {
                unset($typeData['response']);
                if (is_array($typeData['uris'] ?? null) && array_is_list($typeData['uris'])) {
                    $typeData['uris'] = self::withoutResponse($typeData['uris']);
                }
            }

            $cipher->name = (string) $data->name;
            $cipher->notes = $data->notes;
            $cipher->fields = $data->fields === null ? null : self::storedJson(self::withoutResponse($data->fields));
            $cipher->password_history = $data->passwordHistory === null ? null : self::storedJson($data->passwordHistory);
            $cipher->data = self::storedJson($typeData);
        }

        $cipher->key = $data->key;
        $cipher->reprompt = in_array($data->reprompt, [0, 1], true) ? $data->reprompt : null;
    }

    /**
     * Only ciphers of organizations have events.
     */
    private static function logCipherSaved(Cipher $cipher, UpdateType $updateType, bool $transfer, Headers $headers): void
    {
        if ($cipher->organization_uuid === null) {
            return;
        }
        $type = match (true) {
            $updateType === UpdateType::SyncCipherCreate && $transfer => Event::CIPHER_CREATED,
            $updateType === UpdateType::SyncCipherUpdate && $transfer => Event::CIPHER_SHARED,
            default => Event::CIPHER_UPDATED,
        };
        self::logEvent($type, $cipher->uuid, $cipher->organization_uuid, $headers);
    }

    /**
     * api::core::events::log_event by the user of the request.
     */
    public static function logEvent(int $type, string $sourceUuid, string $orgUuid, Headers $headers): void
    {
        Event::log($type, $sourceUuid, $orgUuid, $headers->user->uuid, $headers->device->atype, $headers->ip);
    }

    /**
     * The personal route that cannot tell that the change made the cipher
     * unavailable; Bitwarden fails here as well.
     *
     * @param  list<string>  $posted
     * @return array<string, mixed>
     *
     * @throws ApiError
     */
    private function updateCollectionsOrFail(Headers $headers, Request $request, string $cipherId, array $posted): array
    {
        return $this->updateCollections($headers, $request, $cipherId, $posted, CipherAccessScope::User)
            ?? throw ApiError::message('The cipher is no longer accessible after changing its collections');
    }

    /**
     * ciphers::update_collections_by_scope: adds and removes what differs
     * between the posted collections and the current ones. Everything is
     * checked before anything changes.
     *
     * @param  list<string>  $posted
     * @return array<string, mixed>|null Null when the change took the user's last access to the cipher
     *
     * @throws ApiError
     */
    private function updateCollections(Headers $headers, Request $request, string $cipherId, array $posted, CipherAccessScope $scope): ?array
    {
        $cipherId = Uuid::parameter($request, $cipherId);
        $posted = array_values(array_unique($posted));
        $userUuid = $headers->user->uuid;

        [$cipher, $orgUuid, $affectedUsers] = Transaction::run(static function () use ($cipherId, $posted, $userUuid, $scope): array {
            $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
            if (! $cipher->isInEditableCollectionByUser($userUuid, $scope)) {
                throw ApiError::message('Collection cannot be changed');
            }
            $orgUuid = $cipher->organization_uuid ?? throw ApiError::message('Cipher is not owned by an organization');
            self::checkNotOnlyInMyItemsOfOthers($cipher, $userUuid);

            $changes = self::collectionChanges($cipher, $orgUuid, $posted, $userUuid, $scope);
            // Moved into My Items, an unassigned cipher is taken from the members with access to the whole
            // organization, whom the revisions of the changed collections do not cover.
            if (array_any($changes, static fn (array $change): bool => $change[1] && $change[0]->isDefaultUserCollection())) {
                $cipher->updateUsersRevision();
            }
            foreach ($changes as [$collection, $add]) {
                if ($add) {
                    CollectionCipher::save($cipher->uuid, $collection->uuid);
                } else {
                    CollectionCipher::delete($cipher->uuid, $collection->uuid);
                }
            }

            return [$cipher, $orgUuid, $cipher->updateUsersRevision()];
        });

        $this->nt->sendCipherUpdate(UpdateType::SyncCipherUpdate, $cipher, $affectedUsers, $headers->device, $posted);
        self::logEvent(Event::CIPHER_UPDATED_COLLECTIONS, $cipher->uuid, $orgUuid, $headers);

        if (! $cipher->isAccessibleToUser($userUuid, $scope)) {
            return $scope === CipherAccessScope::User ? null : throw ApiError::message('The cipher is no longer accessible after changing its collections');
        }

        return self::cipherJson($cipher, $headers, $scope, organizationView: $scope === CipherAccessScope::OrganizationAdmin);
    }

    /**
     * Like Bitwarden, another member's item that is only in their My Items
     * may not be shared, not even by an admin.
     *
     * @throws ApiError
     */
    public static function checkNotOnlyInMyItemsOfOthers(Cipher $cipher, string $userUuid): void
    {
        if (array_diff(CollectionCipher::findMyItemsOwnersIfOnly($cipher->uuid) ?? [], [$userUuid]) !== []) {
            throw ApiError::message('Resource not found', 404, "Cannot share another member's My Items");
        }
    }

    /**
     * The collections to add the cipher to (true) or to remove it from.
     *
     * @param  list<string>  $posted
     * @return list<array{OrgCollection, bool}>
     *
     * @throws ApiError
     */
    private static function collectionChanges(Cipher $cipher, string $orgUuid, array $posted, string $userUuid, CipherAccessScope $scope): array
    {
        $current = $scope === CipherAccessScope::User ? $cipher->collectionsOfUser($userUuid) : $cipher->adminCollections($userUuid, $scope);
        // The administrative route takes the authority over all collections; the personal one asks for write access
        // to each collection even from a member who has it.
        $editAny = $scope === CipherAccessScope::OrganizationAdmin && self::scopeForMember($cipher, $userUuid) === CipherAccessScope::OrganizationAdmin;

        $collections = [];
        foreach ([...$posted, ...$current] as $collectionId) {
            $collections[$collectionId] = OrgCollection::findByUuidAndOrg($collectionId, $orgUuid) ?? throw ApiError::message('Invalid collection ID provided');
        }

        $changes = [];
        foreach ([...array_diff($posted, $current), ...array_diff($current, $posted)] as $collectionId) {
            $collection = $collections[$collectionId];
            // Like Bitwarden, the administrative route leaves My Items alone. The Admin Console does not list them, so
            // it never sends those of the acting member either.
            if ($scope === CipherAccessScope::OrganizationAdmin && $collection->isDefaultUserCollection()) {
                continue;
            }
            $add = in_array($collectionId, $posted, true);
            if ($add && $collection->isDefaultUserCollection()) {
                $collection->checkCipherAssignment($cipher->accessibleCollections($userUuid), CollectionCipher::findMyItemsOfCipher($cipher->uuid));
            }
            if (! $editAny && ! $collection->isWritableByUser($userUuid)) {
                // Like Bitwarden, the personal route leaves collections as they are that the user may not change.
                if ($scope === CipherAccessScope::User) {
                    continue;
                }

                throw ApiError::message('No rights to modify the collection');
            }
            $changes[] = [$collection, $add];
        }

        return $changes;
    }

    /**
     * ciphers::cipher_mini_from_json: what a bulk share returns of a cipher.
     *
     * @param  array<string, mixed>  $cipher
     * @return array<string, mixed>
     */
    private static function cipherMini(array $cipher): array
    {
        $fields = ['id', 'organizationId', 'type', 'data', 'partialData', 'name', 'notes', 'login', 'card', 'identity', 'secureNote', 'sshKey',
            'bankAccount', 'driversLicense', 'passport', 'fields', 'passwordHistory', 'attachments', 'organizationUseTotp', 'revisionDate',
            'creationDate', 'deletedDate', 'reprompt', 'key'];

        return Json::sorted([...array_intersect_key($cipher, array_flip($fields)), 'object' => 'cipherMini']);
    }

    /**
     * ciphers::share_cipher_by_uuid: saves a new or existing cipher, which may
     * move into collections of an organization, all of it or nothing.
     *
     * @param  Cipher|string  $cipher  A new cipher, or the id of an existing one
     * @param  list<string>  $collectionIds
     * @param  CipherAccessScope  $scope  Only the administrative creation takes the authority over all collections
     * @return array<string, mixed>
     *
     * @throws ApiError
     */
    private function shareCipher(Cipher|string $cipher, CipherData $data, array $collectionIds, Headers $headers,
        CipherAccessScope $scope = CipherAccessScope::User, ?UpdateType $override = null): array
    {
        // Without a known revision date it is a new cipher.
        $updateType = $override ?? ($data->lastKnownRevisionDate !== null ? UpdateType::SyncCipherUpdate : UpdateType::SyncCipherCreate);

        [$cipher, $shared, $transfer, $affectedUsers] = Transaction::run(function () use ($cipher, $data, $collectionIds, $headers, $scope, $updateType): array {
            $isNew = $cipher instanceof Cipher;
            $cipher = $isNew ? $cipher : Cipher::findByUuid($cipher) ?? throw ApiError::message("Cipher doesn't exist");
            if (! $cipher->isWriteAccessibleToUser($headers->user->uuid)) {
                throw ApiError::message('Cipher is not write accessible');
            }
            if ($cipher->organization_uuid !== null && $cipher->organization_uuid !== $data->organizationId) {
                throw ApiError::message('Organization mismatch. Please resync the client before updating the cipher');
            }

            $transfer = $cipher->organization_uuid === null && $data->organizationId !== null;
            $shared = $data->organizationId === null ? [] : self::shareableCollections($cipher, $data->organizationId, $collectionIds, $headers->user->uuid, $scope);
            if ($isNew) {
                $cipher->save();
            }
            $this->updateCipherFromData($cipher, $data, $headers, $updateType, $shared, sideEffects: false);

            // The attachments that moved along now count against the organization's limit.
            $moved = $transfer ? Attachment::findByCipher($cipher->uuid)->sum(static fn (Attachment $attachment): int => $attachment->file_size) : 0;
            if ($moved > 0) {
                $limit = $this->attachmentSizeLimit($cipher, $moved);
                if ($limit !== null && $moved > $limit) {
                    throw ApiError::message('Attachment storage limit exceeded with this file');
                }
            }
            foreach ($shared as $collectionId) {
                CollectionCipher::save($cipher->uuid, $collectionId);
            }

            return [$cipher, $shared, $transfer, $cipher->updateUsersRevision()];
        });

        if ($updateType !== UpdateType::None) {
            self::logCipherSaved($cipher, $updateType, $transfer, $headers);
            $this->nt->sendCipherUpdate($updateType, $cipher, $affectedUsers, $headers->device, $shared);
        }

        return self::cipherJson($cipher, $headers, $scope);
    }

    /**
     * The collections to share the cipher into, each once, if the user may put it there.
     *
     * @param  list<string>  $collectionIds
     * @return list<string>
     *
     * @throws ApiError
     */
    private static function shareableCollections(Cipher $cipher, string $orgUuid, array $collectionIds, string $userUuid, CipherAccessScope $scope): array
    {
        $editAny = $scope === CipherAccessScope::OrganizationAdmin && Membership::findConfirmedByUserAndOrg($userUuid, $orgUuid)?->canEditAnyCollection() === true;
        if ($scope === CipherAccessScope::OrganizationAdmin && ! $editAny) {
            throw ApiError::message('Cipher is not write accessible');
        }
        [$current, $myItems] = $cipher->organization_uuid === null
            ? [[], []]
            : [$cipher->accessibleCollections($userUuid), CollectionCipher::findMyItemsOfCipher($cipher->uuid)];

        $shared = [];
        foreach (array_unique($collectionIds) as $collectionId) {
            $collection = OrgCollection::findByUuidAndOrg($collectionId, $orgUuid) ?? throw ApiError::message('Invalid collection ID provided');
            if (! $editAny && ! $collection->isWritableByUser($userUuid)) {
                throw ApiError::message('No rights to modify the collection');
            }
            // The authority over all collections does not reach into the My Items of others.
            if ($collection->default_user_uuid !== null && $collection->default_user_uuid !== $userUuid) {
                throw ApiError::message('You do not have permissions to edit this.');
            }
            $collection->checkCipherAssignment($current, $myItems);
            $shared[] = $collection->uuid;
        }

        return $shared;
    }

    /**
     * Cipher::validate_cipher_data: every item of an import or a key rotation.
     *
     * @param  list<CipherData>  $ciphers
     *
     * @throws ApiError
     */
    public function validateCipherData(array $ciphers): void
    {
        $maxNoteSize = $this->config->int('_max_note_size');
        $errors = [];
        foreach ($ciphers as $index => $cipher) {
            if ($cipher->notes !== null && strlen($cipher->notes) > $maxNoteSize) {
                $errors["Ciphers[{$index}].Notes"] = ["The field Notes exceeds the maximum encrypted value length of {$maxNoteSize} characters."];
            }

            $isBlob = $cipher->isBlob();
            $contentError = $cipher->contentError($isBlob);
            if ($contentError !== null) {
                $errors["Ciphers[{$index}].{$contentError[0]}"] = [$contentError[1]];
            }
            $typeError = $cipher->typeDataError($isBlob);
            if ($typeError !== null) {
                $errors["Ciphers[{$index}].Type"] = [$typeError];
            }

            // Upstream files this one under Notes too.
            if (is_array($cipher->passwordHistory) && array_is_list($cipher->passwordHistory)) {
                foreach ($cipher->passwordHistory as $entry) {
                    if (is_array($entry) && ! array_is_list($entry) && array_key_exists('password', $entry) && ! is_string($entry['password'])) {
                        $errors["Ciphers[{$index}].Notes"] = ['The password history contains a `null` value. Only strings are allowed.'];

                        break;
                    }
                }
            }
        }

        if ($errors !== []) {
            throw ApiError::json(Json::sorted([
                'message' => 'The model state is invalid.',
                'validationErrors' => $errors,
                'object' => 'error',
            ]), 'Import validation errors');
        }
    }

    /**
     * ciphers::save_attachment: checks the storage limit and stores the data.
     * The v2 API passes the record it created; the legacy API creates it here.
     *
     * @throws ApiError
     */
    private function saveAttachment(?Attachment $attachment, string $cipherId, UploadData $data, Headers $headers, CipherAccessScope $scope): Cipher
    {
        $size = $data->size();

        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
        if (! $cipher->isWriteAccessibleToUser($headers->user->uuid, $scope)) {
            throw ApiError::message('Cipher is not write accessible');
        }

        // The v2 record already counts towards the limit.
        $sizeLimit = $this->attachmentSizeLimit($cipher, $attachment === null ? 0 : $attachment->file_size);
        if ($sizeLimit !== null && $size > $sizeLimit) {
            throw ApiError::message('Attachment storage limit exceeded with this file');
        }

        $fileId = $attachment === null ? Attachment::generateId() : $attachment->id;

        if ($attachment !== null) {
            // The data may differ from the announced size by 1 MiB, like upstream allows.
            $maxSize = CheckedInt::add($attachment->file_size, self::ATTACHMENT_SIZE_LEEWAY) ?? throw ApiError::message('Invalid attachment size max');
            $minSize = CheckedInt::sub($attachment->file_size, self::ATTACHMENT_SIZE_LEEWAY) ?? throw ApiError::message('Invalid attachment size min');

            if ($minSize <= $size && $size <= $maxSize) {
                if ($size !== $attachment->file_size) {
                    $attachment->file_size = $size;
                    $attachment->save();
                }
            } else {
                try {
                    $attachment->deleteAttachment();
                } catch (ApiError) {
                    // Upstream ignores this too.
                }

                throw ApiError::message("Attachment size mismatch (expected within [{$minSize}, {$maxSize}], got {$size})");
            }
        } else {
            $fileName = $data->rawName() ?? throw ApiError::message('No filename provided');
            $key = $data->key ?? throw ApiError::message('No attachment key provided');
            Attachment::new($fileId, $cipherId, $fileName, $size, $key)->save();
        }

        $data->store(Attachment::path($cipherId, $fileId));

        // With the v2 API, postAttachmentV2() already did this when it created the attachment record
        if ($attachment === null) {
            $this->notifyAttachmentCreated($cipher, $headers);
        }

        return $cipher;
    }

    /**
     * ciphers::notify_attachment_created: sends the cipher update to the clients and logs the attachment event.
     */
    private function notifyAttachmentCreated(Cipher $cipher, Headers $headers): void
    {
        $this->nt->sendCipherUpdate(UpdateType::SyncCipherUpdate, $cipher, $cipher->updateUsersRevision(), $headers->device);

        if ($cipher->organization_uuid !== null) {
            self::logEvent(Event::CIPHER_ATTACHMENT_CREATED, $cipher->uuid, $cipher->organization_uuid, $headers);
        }
    }

    /**
     * ciphers::attachment_size_limit: the bytes left for the cipher's owner, null when unlimited.
     * $sizeAdjust credits a v2 attachment whose record already counts as used.
     *
     * @throws ApiError
     */
    private function attachmentSizeLimit(Cipher $cipher, int $sizeAdjust): ?int
    {
        return match (true) {
            $cipher->user_uuid !== null => $this->attachmentSpaceLeft('user_attachment_limit', Attachment::sizeByUser($cipher->user_uuid), $sizeAdjust),
            $cipher->organization_uuid !== null => $this->attachmentSpaceLeft('org_attachment_limit', Attachment::sizeByOrg($cipher->organization_uuid), $sizeAdjust),
            default => throw ApiError::message('Cipher is neither owned by a user nor an organization'),
        };
    }

    /**
     * The bytes left under a limit in kB; null without a limit.
     *
     * @throws ApiError
     */
    private function attachmentSpaceLeft(string $setting, int $used, int $sizeAdjust): ?int
    {
        $limit = $this->config->optionalInt($setting);
        if ($limit === 0) {
            throw ApiError::message('Attachments are disabled');
        }
        if ($limit === null) {
            return null;
        }

        $left = CheckedInt::mul($limit, 1024);
        $left = $left === null ? null : CheckedInt::sub($left, $used);
        $left = ($left === null ? null : CheckedInt::add($left, $sizeAdjust)) ?? throw ApiError::message('Attachment size overflow');
        if ($left <= 0) {
            throw ApiError::message('Attachment storage limit reached! Delete some attachments to free up space');
        }

        return $left;
    }

    /**
     * ciphers::delete_cipher_attachment_by_id
     *
     * @return array<string, mixed>
     *
     * @throws ApiError
     */
    private function deleteAttachmentById(string $cipherId, string $attachmentId, Headers $headers, CipherAccessScope $scope): array
    {
        $attachment = Attachment::findById($attachmentId) ?? throw ApiError::message("Attachment doesn't exist");
        if ($attachment->cipher_uuid !== $cipherId) {
            throw ApiError::message('Attachment from other cipher');
        }

        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
        if (! $cipher->isDeletableByUser($headers->user->uuid, $scope)) {
            throw ApiError::message('Cipher cannot be deleted by user');
        }

        // Delete attachment
        $attachment->deleteAttachment();
        $this->nt->sendCipherUpdate(UpdateType::SyncCipherUpdate, $cipher, $cipher->updateUsersRevision(), $headers->device);

        if ($cipher->organization_uuid !== null) {
            self::logEvent(Event::CIPHER_ATTACHMENT_DELETED, $cipher->uuid, $cipher->organization_uuid, $headers);
        }

        return ['cipher' => self::cipherJson($cipher, $headers, $scope)];
    }

    /**
     * ciphers::delete_cipher_by_uuid
     *
     * @throws ApiError
     */
    private function deleteCipherByUuid(string $cipherId, Headers $headers, CipherAccessScope $scope, bool $soft, bool $multi): void
    {
        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
        if (! $cipher->isDeletableByUser($headers->user->uuid, $scope)) {
            throw ApiError::message("Cipher can't be deleted by user");
        }

        if ($soft) {
            $cipher->deleted_at = Dates::now();
            $cipher->save();
            if (! $multi) {
                $this->nt->sendCipherUpdate(UpdateType::SyncCipherUpdate, $cipher, $cipher->updateUsersRevision(), $headers->device);
            }
        } else {
            // Who has to sync depends on the collections, which go with the cipher: without them it would count as
            // unassigned and reach everybody with access to the whole organization, also what was in My Items.
            $affectedUsers = $multi ? [] : $cipher->updateUsersRevision();
            $cipher->deleteCipher();
            if (! $multi) {
                $this->nt->sendCipherUpdate(UpdateType::SyncLoginDelete, $cipher, $affectedUsers, $headers->device);
            }
        }
        if ($cipher->organization_uuid !== null) {
            self::logEvent($soft ? Event::CIPHER_SOFT_DELETED : Event::CIPHER_DELETED, $cipher->uuid, $cipher->organization_uuid, $headers);
        }
    }

    /**
     * ciphers::restore_cipher_by_uuid
     *
     * @return array<string, mixed>
     *
     * @throws ApiError
     */
    private function restoreCipherByUuid(string $cipherId, Headers $headers, CipherAccessScope $scope, bool $multi): array
    {
        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
        if (! $cipher->isDeletableByUser($headers->user->uuid, $scope)) {
            throw ApiError::message("Cipher can't be restored by user");
        }

        $cipher->deleted_at = null;
        $cipher->save();
        if (! $multi) {
            $this->nt->sendCipherUpdate(UpdateType::SyncCipherUpdate, $cipher, $cipher->updateUsersRevision(), $headers->device);
        }
        if ($cipher->organization_uuid !== null) {
            self::logEvent(Event::CIPHER_RESTORED, $cipher->uuid, $cipher->organization_uuid, $headers);
        }

        return self::cipherJson($cipher, $headers, $scope);
    }

    /**
     * ciphers::archive_cipher and unarchive_cipher: archiving is per user.
     *
     * @return array<string, mixed>
     *
     * @throws ApiError
     */
    private function archiveCipherByUuid(string $cipherId, Headers $headers, bool $archive, bool $multi): array
    {
        $cipher = Cipher::findByUuid($cipherId) ?? throw ApiError::message("Cipher doesn't exist");
        if (! $cipher->isAccessibleToUser($headers->user->uuid)) {
            throw ApiError::message('Cipher is not accessible for the current user');
        }

        if ($archive) {
            Archive::store($headers->user->uuid, $cipher->uuid, Dates::now());
        } else {
            Archive::deleteByCipher($headers->user->uuid, $cipher->uuid);
        }
        if (! $multi) {
            $this->nt->sendCipherUpdate(UpdateType::SyncCipherUpdate, $cipher, $cipher->updateUsersRevision(), $headers->device);
        }

        return $cipher->toApi($headers->host, $headers->user->uuid);
    }

    /**
     * @throws ApiError
     */
    private function archiveMultiple(Headers $headers, Request $request, bool $archive): Response
    {
        $ciphers = [];
        foreach (self::cipherIds($request, $archive ? 'archive' : 'unarchive') as $cipherId) {
            $ciphers[] = $this->archiveCipherByUuid($cipherId, $headers, $archive, multi: true);
        }

        // Multi archive does not send out a push for each cipher, we need to send a general sync here
        $this->nt->sendUserUpdate(UpdateType::SyncCiphers, $headers->user, $headers->device->push_uuid);

        return Json::response(Json::sorted(['data' => $ciphers, 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * SyncData: the `excludeDomains` query field, a bool that defaults to
     * false; of repeated values the first counts. Rocket parses it after the
     * request guards; a bad value forwards the request to the web vault's
     * catch-all, which finds no such file.
     *
     * @throws HttpStatus
     */
    private static function excludeDomains(Request $request): bool
    {
        $value = Query::first($request, 'excludeDomains');

        return match ($value === null ? null : strtolower($value)) {
            null, 'off', 'false', 'no' => false,
            '', 'on', 'true', 'yes' => true,
            default => throw new HttpStatus(404, 'Query field is not a bool.'),
        };
    }

    /**
     * Kennword: the collections a cipher is shared into, as many as a bulk
     * action takes. Upstream links each id as often as it is sent.
     *
     * @param  list<string>  $collectionIds
     *
     * @throws ApiError
     */
    private static function checkCollectionCount(array $collectionIds): void
    {
        ItemLimits::checkBulk(count($collectionIds), 'select', noun: 'collections');
    }

    /**
     * CipherIdsData: a HashSet, so each id once. Upstream's order is random.
     * Bitwarden counts the ids as sent against the limit of the action.
     *
     * @param  string  $action  Named in the error when there are too many
     * @return list<string>
     *
     * @throws ApiError
     * @throws HttpStatus
     */
    private static function cipherIds(Request $request, string $action, string $advice = ''): array
    {
        $ids = Body::json($request)->stringList('ids');
        ItemLimits::checkBulk(count($ids), $action, $advice);

        return array_values(array_unique($ids));
    }

    /**
     * Members of an organization with the personal ownership policy may not
     * save items to their personal vault.
     *
     * @throws ApiError
     */
    private function enforcePersonalOwnershipPolicy(?CipherData $data, Headers $headers): void
    {
        if (($data === null || $data->organizationId === null)
            && OrgPolicy::isApplicableToUser($headers->user->uuid, OrgPolicy::TYPE_PERSONAL_OWNERSHIP)) {
            throw ApiError::message('Due to an Enterprise Policy, you are restricted from saving items to your personal vault.');
        }
    }

    /**
     * Drop the 'response' key of every object in a list.
     */
    private static function withoutResponse(mixed $value): mixed
    {
        if (! is_array($value) || ! array_is_list($value)) {
            return $value;
        }

        return array_map(static function (mixed $item): mixed {
            if (is_array($item) && ! array_is_list($item)) {
                unset($item['response']);
            }

            return $item;
        }, $value);
    }

    /**
     * serde_json's to_string of a Value: compact, keys sorted.
     */
    private static function storedJson(mixed $value): string
    {
        return Json::encode(Json::sorted($value));
    }
}
