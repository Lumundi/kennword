<?php

namespace App\Http\Controllers;

use App\Auth\AccessImportExportHeaders;
use App\Auth\AdminHeaders;
use App\Auth\CollectionAction;
use App\Auth\CollectionDeleteHeaders;
use App\Auth\CollectionReadHeaders;
use App\Auth\CollectionUsersReadHeaders;
use App\Auth\Headers;
use App\Auth\Jwt;
use App\Auth\JwtIssuer;
use App\Auth\KeyRotation;
use App\Auth\ManageGroupsHeaders;
use App\Auth\ManagePoliciesHeaders;
use App\Auth\ManageResetPasswordHeaders;
use App\Auth\ManagerHeaders;
use App\Auth\ManagerHeadersLoose;
use App\Auth\ManageUsersHeaders;
use App\Auth\OrgHeaders;
use App\Auth\OrgMemberHeaders;
use App\Auth\OwnerHeaders;
use App\Config\Config;
use App\Database\Transaction;
use App\Http\ApiError;
use App\Http\Controllers\TwoFactor\EmailController;
use App\Http\Data\AuthenticationData;
use App\Http\Data\Body;
use App\Http\Data\CipherData;
use App\Http\Data\Fields;
use App\Http\Data\KeyId;
use App\Http\Data\NumberOrString;
use App\Http\Data\PasswordOrOtpData;
use App\Http\Data\PolicyData;
use App\Http\Data\Query;
use App\Http\Data\UnlockData;
use App\Http\EmptyResponse;
use App\Http\HttpStatus;
use App\Http\Json;
use App\Mail\Mail;
use App\Models\Cipher;
use App\Models\CipherAccessScope;
use App\Models\CollectionCipher;
use App\Models\CollectionGroup;
use App\Models\CollectionUser;
use App\Models\CustomPermission;
use App\Models\Device;
use App\Models\Event;
use App\Models\Group;
use App\Models\GroupUser;
use App\Models\Invitation;
use App\Models\Membership;
use App\Models\Organization;
use App\Models\OrganizationApiKey;
use App\Models\OrgCollection;
use App\Models\OrgPolicy;
use App\Models\SendControls;
use App\Models\TwoFactor;
use App\Models\User;
use App\Notifications\Notify;
use App\Support\CheckedInt;
use App\Support\Dates;
use App\Support\EncString;
use App\Support\EscapeDebug;
use App\Support\ItemLimits;
use App\Support\JsonValue;
use App\Support\UpdateType;
use App\Support\Uuid;
use Closure;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use stdClass;
use Uri\WhatWg\Url;

/**
 * src/api/core/organizations.rs: organizations, their members, collections,
 * groups, policies, account recovery, API keys, import and export. The
 * mails are not ported yet (account recovery needs them), so the accept
 * route that the invitation links lead to is missing too.
 */
final readonly class OrganizationsController
{
    /**
     * admin::FAKE_ADMIN_UUID: the organization of invitations from the admin panel.
     */
    private const string FAKE_ADMIN_UUID = '00000000-0000-0000-0000-000000000000';

    /**
     * sso::FAKE_SSO_IDENTIFIER
     */
    private const string FAKE_SSO_IDENTIFIER = '00000000-01DC-01DC-01DC-000000000000';

    private const string FAKE_SSO_KEY_CACHE = 'vaultwarden:fake_sso_org_public_key';

    public function __construct(
        private Config $config,
        private Jwt $jwt,
        private Notify $nt,
    ) {}

    /**
     * POST /api/organizations: the creator becomes its confirmed owner, with
     * a first collection.
     */
    public function createOrganization(Headers $headers, Request $request): Response
    {
        $body = Body::json($request);
        $billingEmail = $body->string('billingEmail');
        $collectionName = $body->string('collectionName');
        $key = $body->string('key');
        $name = $body->string('name');
        $keys = $body->optionalObject('keys');
        [$privateKey, $publicKey] = $keys === null ? [null, null] : [$keys->string('encryptedPrivateKey'), $keys->string('publicKey')];
        // The plan is ignored, always the same.
        NumberOrString::optional($body, 'planType') ?? throw new HttpStatus(422, 'Missing field `planType`.');

        if (! $this->config->isOrgCreationAllowed($headers->user->email)) {
            throw ApiError::message('User not allowed to create organizations');
        }
        if (OrgPolicy::isApplicableToUser($headers->user->uuid, OrgPolicy::TYPE_SINGLE_ORG)) {
            throw ApiError::message('You may not create an organization. You belong to an organization which has a policy that prohibits you from being a member of any other organization.');
        }

        $org = Organization::new($name, $billingEmail, $privateKey, $publicKey);
        $member = Membership::new($headers->user->uuid, $org->uuid, null);
        $collection = OrgCollection::new($org->uuid, $collectionName, null);
        $member->akey = $key;
        $member->access_all = true;
        $member->atype = Membership::TYPE_OWNER;
        $member->status = Membership::STATUS_CONFIRMED;

        $org->save();
        $member->save();
        $collection->save();

        return Json::response($org->toApi());
    }

    /**
     * DELETE /api/organizations/{org_id}: with everything in it.
     */
    public function deleteOrganization(OwnerHeaders $headers, Request $request, string $orgId): EmptyResponse
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $data = PasswordOrOtpData::fromFields(Body::json($request));
        $data->validate($headers->user, $this->config);

        $org = Organization::findByUuid($orgId) ?? throw ApiError::message('Organization not found');
        $org->deleteOrganization();

        return new EmptyResponse;
    }

    /**
     * POST /api/organizations/{org_id}/leave
     */
    public function leaveOrganization(OrgMemberHeaders $headers, Request $request, string $orgId): EmptyResponse
    {
        $orgId = Uuid::parameter($request, $orgId);
        $membership = $headers->membership;
        if ($membership->status !== Membership::STATUS_CONFIRMED) {
            throw ApiError::message('You need to be a Member of the Organization to call this endpoint');
        }
        if ($membership->atype === Membership::TYPE_OWNER && Membership::countConfirmedByOrgAndType($orgId, Membership::TYPE_OWNER) <= 1) {
            throw ApiError::message("The last owner can't leave");
        }

        self::logEvent(Event::ORGANIZATION_USER_LEFT, $membership->uuid, $orgId, $headers);
        $membership->deleteMembership();

        return new EmptyResponse;
    }

    /**
     * GET /api/organizations/{org_id}
     */
    public function getOrganization(OwnerHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $org = Organization::findByUuid($orgId) ?? throw ApiError::message("Can't find organization details");

        return Json::response($org->toApi());
    }

    /**
     * PUT /api/organizations/{org_id}
     */
    public function putOrganization(OwnerHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $body = Body::json($request);
        $billingEmail = $body->string('billingEmail');
        $name = $body->string('name');
        $keys = $body->optionalObject('keys');
        [$publicKey, $privateKey] = $keys === null ? ['', ''] : [$keys->string('publicKey'), $keys->string('encryptedPrivateKey')];

        $org = Organization::findByUuid($orgId) ?? throw ApiError::message('Organization not found');
        $org->name = $name;
        $org->billing_email = mb_strtolower($billingEmail);
        // An old organization without a key pair gets one; an existing one is never replaced.
        if (trim($publicKey) !== '' && trim($privateKey) !== '' && trim((string) $org->public_key) === '' && trim((string) $org->private_key) === '') {
            $org->public_key = $publicKey;
            $org->private_key = $privateKey;
        }
        $org->save();
        self::logEvent(Event::ORGANIZATION_UPDATED, $orgId, $orgId, $headers);

        return Json::response($org->toApi());
    }

    /**
     * POST /api/organizations/{org_id}/keys: the organization's key pair, once.
     */
    public function postOrgKeys(ManageResetPasswordHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $body = Body::json($request);
        $privateKey = $body->string('encryptedPrivateKey');
        $publicKey = $body->string('publicKey');

        $org = Organization::findByUuid($orgId) ?? throw ApiError::message("Can't find organization details");
        if ($org->private_key !== null && $org->public_key !== null) {
            throw ApiError::message('Organization Keys already exist');
        }
        $org->private_key = $privateKey;
        $org->public_key = $publicKey;
        $org->save();

        return Json::response(Json::sorted(['object' => 'organizationKeys', 'publicKey' => $org->public_key, 'privateKey' => $org->private_key]));
    }

    /**
     * GET /api/organizations/{org_id}/public-key, also the older /keys. The
     * membership is checked here rather than by OrgMemberHeaders, by the same
     * rule, as SSO users without an organization ask for the fake one.
     */
    public function getOrganizationPublicKey(Headers $headers, Request $request, string $orgId): Response
    {
        $orgId = Uuid::parameter($request, $orgId);
        if (strcasecmp($orgId, self::FAKE_SSO_IDENTIFIER) === 0 && $headers->user->private_key === null) {
            return Json::response(Json::sorted(['object' => 'organizationPublicKey', 'publicKey' => self::fakeSsoOrgPublicKey()]));
        }

        $member = Membership::findByUserAndOrg($headers->user->uuid, $orgId);
        if ($member === null
            || ! in_array($member->atype, Membership::TYPES, true)
            || ! in_array($member->status, [Membership::STATUS_INVITED, Membership::STATUS_ACCEPTED, Membership::STATUS_CONFIRMED], true)) {
            throw ApiError::message('You need to be a Member of the Organization to call this endpoint', 401);
        }
        $org = Organization::findByUuid($orgId) ?? throw ApiError::message('Organization not found');

        return Json::response(Json::sorted(['object' => 'organizationPublicKey', 'publicKey' => $org->public_key]));
    }

    /**
     * fake_sso_org_public_key: the clients wrap an account recovery key with
     * it that they never send, so it is made once and its private half dropped.
     *
     * @throws ApiError
     */
    private static function fakeSsoOrgPublicKey(): string
    {
        $cache = app(Repository::class);
        $cached = $cache->get(self::FAKE_SSO_KEY_CACHE);
        if (is_string($cached)) {
            return $cached;
        }

        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $pem = $key === false ? null : (openssl_pkey_get_details($key)['key'] ?? null);
        if (! is_string($pem)) {
            throw ApiError::message('Failed to generate the organization key');
        }
        // The body of the PEM is the base64 of the SPKI.
        $publicKey = (string) preg_replace('/-----[A-Z ]+-----|\\s/', '', $pem);
        $cache->forever(self::FAKE_SSO_KEY_CACHE, $publicKey);

        return $publicKey;
    }

    /**
     * GET /api/organizations/{org_id}/private-key: wrapped with the
     * organization key; the account recovery V2 upgrade unwraps the members'
     * V1 user keys with it. As in Bitwarden, for everyone who manages the members.
     */
    public function getOrganizationPrivateKey(ManageUsersHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $org = Organization::findByUuid($orgId) ?? throw ApiError::message('Resource not found.', 404);

        return Json::response(Json::sorted(['object' => 'organizationPrivateKey', 'privateKey' => $org->private_key]));
    }

    /**
     * POST /api/organizations/{org_id}/keys/organization-key-id: organizations
     * are made without the id of their key, so the client of an owner or
     * admin reports it. The same id again succeeds, another one is a conflict.
     */
    public function postOrganizationKeyId(AdminHeaders $headers, Request $request, string $orgId): EmptyResponse
    {
        $orgId = Uuid::parameter($request, $orgId);
        $keyId = KeyId::required(Body::json($request), 'organizationKeyId');
        $orgId = $this->orgId($request, $orgId, $headers);

        if (! Organization::setKeyIdIfAbsent($orgId, $keyId)) {
            $org = Organization::findByUuid($orgId) ?? throw ApiError::message('Resource not found.', 404);
            if ($org->key_id !== $keyId) {
                throw ApiError::message('Organization key id is already set.', 409);
            }
        }

        return new EmptyResponse;
    }

    /**
     * GET /api/organizations/{org_id}/users/keys/pending-v2-upgrades: the
     * members whose account recovery key an owner or admin still has to
     * re-wrap with their V2 user key, a page at a time. An admin does not get
     * the owners.
     */
    public function getPendingV2Upgrades(AdminHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = Uuid::parameter($request, $orgId);
        $after = Query::first($request, 'continuationToken');
        $orgId = $this->orgId($request, $orgId, $headers);
        $pending = Membership::findPendingV2Upgrades($orgId, $headers->membership->atype === Membership::TYPE_OWNER, $after);

        return Json::response(Json::sorted([
            'object' => 'list',
            'data' => array_map(static fn (array $upgrade): array => [
                'object' => 'organizationUserPendingV2Upgrade',
                'organizationUserId' => $upgrade['memberId'],
                'userKeyId' => $upgrade['userKeyId'],
                'accountRecoveryKey' => $upgrade['accountRecoveryKey'],
                // Null when it cannot be read: the admin then unenrolls the member.
                'v2UpgradeToken' => KeyRotation::readUpgradeToken($upgrade['v2UpgradeToken']),
            ], $pending),
            'continuationToken' => count($pending) === Membership::MAX_V2_UPGRADES ? $pending[count($pending) - 1]['memberId'] : null,
        ]));
    }

    /**
     * POST /api/organizations/{org_id}/users/keys/v2-upgrades: the re-wrapped
     * account recovery keys; an entry without one unenrolls the member. A
     * membership that changed since the read is skipped and stays pending.
     */
    public function postV2Upgrades(AdminHeaders $headers, Request $request, string $orgId): EmptyResponse
    {
        $orgId = Uuid::parameter($request, $orgId);
        $upgrades = array_map(static fn (Fields $upgrade): array => [
            'memberId' => $upgrade->string('organizationUserId'),
            'userKeyId' => KeyId::required($upgrade, 'userKeyId'),
            'key' => $upgrade->optionalString('accountRecoveryKey'),
        ], Body::json($request)->objectList('upgrades'));
        $orgId = $this->orgId($request, $orgId, $headers);

        if ($upgrades === [] || count($upgrades) > Membership::MAX_V2_UPGRADES) {
            throw ApiError::message('The field Upgrades must contain between 1 and '.Membership::MAX_V2_UPGRADES.' entries.');
        }
        $memberIds = array_column($upgrades, 'memberId');
        if (count(array_unique($memberIds)) !== count($memberIds)) {
            throw ApiError::message('An organization user can only be upgraded once per request.');
        }
        // The token the key could be made from again is used up with the write.
        if (array_any($upgrades, static fn (array $upgrade): bool => $upgrade['key'] !== null && ! EncString::isValidRsa($upgrade['key']))) {
            throw ApiError::message('The field AccountRecoveryKey is not a valid encrypted string.');
        }

        $includeOwners = $headers->membership->atype === Membership::TYPE_OWNER;
        $members = [];
        foreach ($memberIds as $memberId) {
            $member = Membership::findByUuidAndOrg($memberId, $orgId);
            if ($member === null || (! $includeOwners && $member->atype === Membership::TYPE_OWNER)) {
                throw ApiError::message('Resource not found.', 404);
            }
            $members[] = $member;
        }

        // All or none, so that a failure leaves the whole batch pending.
        $applied = Transaction::run(static function () use ($upgrades, $members, $includeOwners): array {
            $applied = [];
            foreach ($upgrades as $index => $upgrade) {
                if ($members[$index]->applyV2Upgrade($includeOwners, $upgrade['userKeyId'], $upgrade['key'])) {
                    $applied[] = [$members[$index], $upgrade['key']];
                }
            }

            return $applied;
        });

        foreach ($applied as [$member, $key]) {
            User::updateUuidRevision($member->user_uuid);
            // A re-wrapped key is not logged: the member stays enrolled.
            if ($key === null) {
                self::logEvent(Event::ORGANIZATION_USER_RESET_PASSWORD_WITHDRAW, $member->uuid, $orgId, $headers);
            }
        }

        return new EmptyResponse;
    }

    /**
     * GET /api/collections: every collection the user reaches.
     */
    public function getUserCollections(Headers $headers): Response
    {
        $collections = OrgCollection::findByUserUuid($headers->user->uuid)->map(static fn (OrgCollection $collection): array => $collection->toApi())->all();

        return Json::response(Json::sorted(['data' => array_values($collections), 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * GET /api/organizations/{org_id}/collections: all for members who may
     * list them, or else those a user or Custom member manages.
     */
    public function getOrgCollections(ManagerHeadersLoose $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $member = $headers->membership;
        if ($member->canListAllCollections()) {
            $collections = self::sharedCollections($orgId);
        } elseif ($member->typeBelow(Membership::TYPE_MANAGER)) {
            $manageable = OrgCollection::findExplicitlyManageableByUser($orgId, $member->user_uuid);
            $collections = array_filter(self::sharedCollections($orgId), static fn (OrgCollection $collection): bool => in_array($collection->uuid, $manageable, true));
        } else {
            throw ApiError::message('Resource not found.', 404, 'User does not have full access');
        }
        $collections = array_map(static fn (OrgCollection $collection): array => $collection->toApi(), $collections);

        return Json::response(Json::sorted(['data' => array_values($collections), 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * GET /api/organizations/{org_id}/collections/details: with who may use
     * them. Managers and above get the collections they are assigned to (all
     * of them with full access), users and Custom members those they manage,
     * or all if they may read who has access to them.
     */
    public function getOrgCollectionsDetails(ManagerHeadersLoose $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $member = Membership::findByUserAndOrg($headers->user->uuid, $orgId) ?? throw ApiError::message('User is not part of organization');

        $accesses = CollectionUser::findByOrganizationSwapUserUuidWithMemberUuid($orgId);
        $types = self::membershipTypes($orgId);
        $groups = Group::enabled();
        $fullAccess = $member->hasFullAccess() || ($groups && GroupUser::hasFullAccessByMember($orgId, $member->uuid));

        // Owners, admins and managers with access to all are listed as well.
        $manageAll = array_values(Membership::findConfirmedAndManageAllByOrg($orgId)->map(static fn (Membership $manager): array => [
            'hidePasswords' => false, 'id' => $manager->uuid, 'manage' => true, 'readOnly' => false,
        ])->all());

        $belowManager = $member->typeBelow(Membership::TYPE_MANAGER);
        $manageable = $belowManager && ! $member->canViewAllCollectionAccessDetails() && ! $member->hasCustomPermission(CustomPermission::ManageGroups)
            ? OrgCollection::findExplicitlyManageableByUser($orgId, $member->user_uuid) : null;

        $data = [];
        foreach (self::sharedCollections($orgId) as $collection) {
            $assigned = $fullAccess
                || CollectionUser::hasAccessToCollectionByUser($collection->uuid, $member->user_uuid)
                || ($groups && GroupUser::hasAccessToCollectionByMember($collection->uuid, $member->uuid));
            $listed = $belowManager ? $manageable === null || in_array($collection->uuid, $manageable, true) : $assigned;
            if (! $listed) {
                continue;
            }

            $users = [];
            foreach ($accesses as $access) {
                if ($access->collectionUuid === $collection->uuid) {
                    $users[] = $access->toApiDetailsForMember($types[$access->userUuid] ?? Membership::TYPE_USER);
                }
            }

            $data[] = Json::sorted([
                ...$collection->toApiDetails($headers->user->uuid),
                'assigned' => $assigned,
                'users' => [...$users, ...$manageAll],
                'groups' => self::collectionGroups($collection->uuid),
                'object' => 'collectionAccessDetails',
                'unmanaged' => false,
            ]);
        }

        return Json::response(Json::sorted(['data' => $data, 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * POST /api/organizations/{org_id}/collections
     */
    public function postOrganizationCollections(ManagerHeadersLoose $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        [$name, $groups, $users, $externalId] = self::fullCollectionData(Body::json($request));
        self::validateCollectionAccess($orgId, $groups, $users);

        // Managing a collection is no permission to create one.
        $member = $headers->membership;
        if (($member->atype === Membership::TYPE_MANAGER && ! $member->access_all)
            || ($member->typeBelow(Membership::TYPE_MANAGER) && ! $member->hasCustomPermission(CustomPermission::CreateNewCollections))) {
            throw ApiError::message("You don't have permission to create collections");
        }
        $name ?? throw ApiError::message('The Name field is required.');

        $collection = OrgCollection::new($orgId, $name, $externalId);
        $collection->save();
        self::logEvent(Event::COLLECTION_CREATED, $collection->uuid, $orgId, $headers);
        self::saveCollectionAccess($orgId, $collection->uuid, $groups, $users);

        return Json::response($collection->toApiDetails($headers->membership->user_uuid));
    }

    /**
     * POST /api/organizations/{org_id}/collections/bulk-access: gives groups
     * and members access to each of the collections.
     */
    public function postBulkAccessCollections(ManagerHeadersLoose $headers, Request $request, string $orgId): EmptyResponse
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $body = Body::json($request);
        $collectionIds = $body->stringList('collectionIds');
        $groups = array_map(self::collectionAccessData(...), $body->objectList('groups'));
        $users = array_map(self::collectionAccessData(...), $body->objectList('users'));
        // Kennword: at most as many collections as the web vault selects.
        ItemLimits::checkBulk(count($collectionIds), 'select', noun: 'collections');

        Organization::findByUuid($orgId) ?? throw ApiError::message("Can't find organization details");

        // As in Bitwarden, missing, repeated and unmanageable collections are not found; invalid groups and members,
        // checked after them, are a bad request. Nothing changes unless all of them are valid.
        if ($collectionIds === [] || count(array_unique($collectionIds)) !== count($collectionIds)) {
            throw ApiError::message('One or more collections not found.', 404);
        }
        $managesAccess = $headers->membership->hasCustomPermission(CustomPermission::ManageUsers)
            && $headers->membership->hasCustomPermission(CustomPermission::ManageGroups);
        $collections = [];
        foreach ($collectionIds as $collectionId) {
            $collection = OrgCollection::findByUuidAndOrg($collectionId, $orgId) ?? throw ApiError::message('One or more collections not found.', 404);
            if (! $managesAccess && ! CollectionAction::Edit->allowedFor($headers->membership, $collection->uuid)) {
                throw ApiError::message('Resource not found.', 404, "The current user isn't a manager for this collection");
            }
            if ($collection->isDefaultUserCollection()) {
                throw ApiError::message('You cannot add access to collections with the type as DefaultUserCollection.');
            }
            $collections[] = $collection;
        }
        self::validateGroups($orgId, $groups);
        self::checkListLength($users, static fn (): int => Membership::countByOrg($orgId), 'User is not part of organization', 'members');
        foreach ($users as $user) {
            Membership::findByUuidAndOrg($user['id'], $orgId) ?? throw ApiError::message('User is not part of organization');
        }

        foreach ($collections as $collection) {
            // Bumps the revision of everyone with access.
            $collection->save();
            self::logEvent(Event::COLLECTION_UPDATED, $collection->uuid, $orgId, $headers);

            self::saveCollectionAccess($orgId, $collection->uuid, $groups, $users);
        }

        return new EmptyResponse;
    }

    /**
     * PUT /api/organizations/{org_id}/collections/{col_id}
     */
    public function putOrganizationCollectionUpdate(ManagerHeaders $headers, Request $request, string $orgId, string $colId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $colId = Uuid::parameter($request, $colId);
        [$name, $groups, $users, $externalId] = self::fullCollectionData(Body::json($request));
        self::validateCollectionAccess($orgId, $groups, $users);

        Organization::findByUuid($orgId) ?? throw ApiError::message("Can't find organization details");
        $collection = OrgCollection::findByUuidAndOrg($colId, $orgId) ?? throw ApiError::message('Collection not found');
        if ($collection->isDefaultUserCollection()) {
            throw ApiError::message('You cannot edit a collection with the type as DefaultUserCollection.');
        }

        // Former My Items are shown by the email address of their former owner; their name stays.
        if ($collection->default_user_collection_email === null && $name !== null && trim($name) !== '') {
            $collection->name = $name;
        }
        $collection->external_id = $externalId === null || trim($externalId) === '' ? null : $externalId;

        // The access is removed and added again row by row: a failure must not leave it half replaced.
        Transaction::run(static function () use ($collection, $orgId, $colId, $groups, $users): void {
            $collection->save();
            CollectionGroup::deleteAllByCollection($colId, $orgId);
            CollectionUser::deleteAllByCollection($colId);
            self::saveCollectionAccess($orgId, $colId, $groups, $users);
        });
        self::logEvent(Event::COLLECTION_UPDATED, $collection->uuid, $orgId, $headers);

        return Json::response($collection->toApiDetails($headers->user->uuid));
    }

    /**
     * DELETE /api/organizations/{org_id}/collections/{col_id}
     */
    public function deleteOrganizationCollection(CollectionDeleteHeaders $headers, Request $request, string $orgId, string $colId): EmptyResponse
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $this->deleteCollection($orgId, Uuid::parameter($request, $colId), $headers);

        return new EmptyResponse;
    }

    /**
     * DELETE /api/organizations/{org_id}/collections: several, each of which
     * the user must manage.
     */
    public function bulkDeleteOrganizationCollections(ManagerHeadersLoose $headers, Request $request, string $orgId): EmptyResponse
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $collectionIds = Body::json($request)->stringList('ids');
        // Kennword: at most as many collections as the web vault selects, counted as sent.
        ItemLimits::checkBulk(count($collectionIds), 'delete', noun: 'collections');

        // CollectionDeleteHeaders::from_loose
        foreach ($collectionIds as $collectionId) {
            if (! Uuid::isValid($collectionId)) {
                throw ApiError::message('Collection Id is malformed!');
            }
            if (! CollectionAction::Delete->allowedFor($headers->membership, $collectionId)) {
                throw ApiError::message('Collection not found', logMessage: "The current user isn't a manager for this collection");
            }
        }
        // All of them, before any is deleted.
        foreach ($collectionIds as $collectionId) {
            if (OrgCollection::findByUuidAndOrg($collectionId, $orgId)?->isDefaultUserCollection() === true) {
                throw ApiError::message('You cannot delete collections with the type as DefaultUserCollection.');
            }
        }

        foreach ($collectionIds as $collectionId) {
            $this->deleteCollection($orgId, $collectionId, $headers);
        }

        return new EmptyResponse;
    }

    /**
     * GET /api/organizations/{org_id}/collections/{col_id}/details
     */
    public function getOrgCollectionDetail(CollectionReadHeaders $headers, Request $request, string $orgId, string $colId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $colId = Uuid::parameter($request, $colId);

        $member = Membership::findByUserAndOrg($headers->user->uuid, $orgId) ?? throw ApiError::message('User is not part of organization');
        // A Custom member may read collections it is not assigned to.
        $collection = ($member->atype === Membership::TYPE_CUSTOM
            ? OrgCollection::findByUuidAndOrg($colId, $orgId)
            : OrgCollection::findByUuidAndUser($colId, $headers->user->uuid)) ?? throw ApiError::message('Collection not found');
        if ($collection->org_uuid !== $orgId) {
            throw ApiError::message('Collection is not owned by organization');
        }

        $types = self::membershipTypes($orgId);
        $users = array_map(
            static fn (CollectionUser $access): array => $access->toApiDetailsForMember($types[$access->userUuid] ?? Membership::TYPE_USER),
            CollectionUser::findByOrgAndCollSwapUserUuidWithMemberUuid($orgId, $collection->uuid),
        );

        return Json::response(Json::sorted([
            ...$collection->toApiDetails($headers->user->uuid),
            'assigned' => OrgCollection::canAccessCollection($member, $collection->uuid),
            'users' => $users,
            'groups' => self::collectionGroups($collection->uuid),
            'object' => 'collectionAccessDetails',
        ]));
    }

    /**
     * GET /api/organizations/{org_id}/collections/{col_id}/users
     */
    public function getCollectionUsers(CollectionUsersReadHeaders $headers, Request $request, string $orgId, string $colId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $colId = Uuid::parameter($request, $colId);
        $collection = OrgCollection::findByUuidAndOrg($colId, $orgId) ?? throw ApiError::message('Collection not found in Organization');

        $members = [];
        foreach (CollectionUser::findByCollection($collection->uuid) as $access) {
            $member = Membership::findByUserAndOrg($access->userUuid, $orgId) ?? throw new \LogicException("No membership for {$access->userUuid}");
            $members[] = $member->toApiUserAccessRestrictions($access);
        }

        return Json::response($members);
    }

    /**
     * GET /api/organizations/{org_id}/users. As in Bitwarden, Manage account
     * recovery alone only lists the members whose account it can recover.
     */
    public function getMembers(ManagerHeadersLoose $headers, Request $request, string $orgId): Response
    {
        $includeCollections = self::optionalQueryBool($request, 'includeCollections');
        $includeGroups = self::optionalQueryBool($request, 'includeGroups');
        $orgId = $this->orgId($request, $orgId, $headers);
        $recoveryOnly = ! $headers->membership->hasFullAccess() && ! $headers->membership->hasCustomPermission(CustomPermission::ManageUsers);
        if ($recoveryOnly && ! $headers->membership->hasCustomPermission(CustomPermission::ManageResetPassword)) {
            throw ApiError::message('Resource not found.', 404, 'User does not have full access');
        }

        $members = Membership::findByOrg($orgId)
            ->filter(static fn (Membership $member): bool => ! $recoveryOnly || ($member->status === Membership::STATUS_CONFIRMED && $member->reset_password_key !== null))
            ->map(static fn (Membership $member): array => $member->toApiDetailsForAdmin($includeCollections ?? false, $includeGroups ?? false))->all();

        return Json::response(Json::sorted(['data' => array_values($members), 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * GET /api/organizations/{org_id}/users/mini-details
     */
    public function getOrgUserMiniDetails(ManagerHeadersLoose $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        // Event logs and reports show basic member details as well.
        $member = $headers->membership;
        if ($member->atype === Membership::TYPE_CUSTOM
            && ! $member->hasCustomPermission(CustomPermission::AccessEventLogs)
            && ! $member->hasCustomPermission(CustomPermission::AccessReports)
            && ! self::mayAssignCollectionAccess($member)) {
            throw ApiError::message('Resource not found.', 404, 'User does not have access');
        }
        $members = Membership::findByOrg($orgId)->map(static fn (Membership $member): array => $member->toApiMiniDetails())->all();

        return Json::response(Json::sorted(['data' => array_values($members), 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * GET /api/organizations/{org_id}/users/{member_id}
     */
    public function getUser(ManageUsersHeaders $headers, Request $request, string $orgId, string $memberId): Response
    {
        $includeCollections = self::optionalQueryBool($request, 'includeCollections');
        // With groups the collections must come too, or saving would lose them.
        $includeGroups = self::optionalQueryBool($request, 'includeGroups') ?? false;
        $orgId = $this->orgId($request, $orgId, $headers);
        $memberId = Uuid::parameter($request, $memberId);

        $member = Membership::findByUuidAndOrg($memberId, $orgId) ?? throw ApiError::message("The specified user isn't a member of the organization");

        return Json::response($member->toApiDetailsForAdmin($includeCollections ?? $includeGroups, $includeGroups));
    }

    /**
     * POST /api/organizations/{org_id}/users/invite: without mail, existing
     * users join as accepted, new ones get an invitation to register.
     */
    public function sendInvite(ManageUsersHeaders $headers, Request $request, string $orgId): EmptyResponse
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $body = Body::json($request);
        $emails = $body->stringList('emails');
        // Kennword: as many addresses as Bitwarden's servers take.
        ItemLimits::checkInvites(count($emails));
        $data = self::memberData($body);
        [$newType, $accessAll, $permissions, $collections] = self::checkMemberGrants($headers, null, $data);
        $groups = $data['groups'];

        foreach ($emails as $email) {
            $status = Membership::STATUS_INVITED;
            $user = User::findByMail($email);
            $created = $user === null;
            if ($user === null) {
                if (! $this->config->bool('invitations_allowed')) {
                    throw ApiError::message('User does not exist: '.EscapeDebug::of($email));
                }
                if (! $this->config->isEmailDomainAllowed($email)) {
                    throw ApiError::message('Email domain not eligible for invitations');
                }
                if (! $this->config->mailEnabled()) {
                    Invitation::new($email)->save();
                }
                $user = User::new($email);
                $user->save();
            } else {
                if (Membership::findByUserAndOrg($user->uuid, $orgId) !== null) {
                    throw ApiError::message('User already in organization: '.EscapeDebug::of($email));
                }
                if (! $this->config->mailEnabled()) {
                    if ($user->password_hash === '') {
                        Invitation::new($email)->save();
                    } else {
                        // Without mail, existing users accept right away.
                        $status = Membership::STATUS_ACCEPTED;
                    }
                }
            }

            $member = Membership::new($user->uuid, $orgId, $headers->user->email);
            $member->setType($newType);
            $member->access_all = $accessAll;
            if ($permissions !== null) {
                $member->setCustomPermissions($permissions);
            }
            $member->status = $status;
            // With its access, before the mail: a failure must not leave the member with a part of it.
            Transaction::run(static function () use ($member, $accessAll, $collections, $groups): void {
                $member->save();
                self::saveMemberAccess($member, $accessAll ? [] : $collections, $groups);
            });

            if ($this->config->mailEnabled()) {
                $org = Organization::findByUuid($orgId) ?? throw ApiError::message('Error looking up organization');
                try {
                    Mail::sendInvite($user, $orgId, $member->uuid, $org->name, $headers->user->email);
                } catch (ApiError $error) {
                    // Undo what the invitation added.
                    if ($created) {
                        $user->deleteUser();
                    } else {
                        $member->deleteMembership();
                    }

                    throw ApiError::message("Error sending invite: {$error->debugText()} ");
                }
            }

            self::logEvent(Event::ORGANIZATION_USER_INVITED, $member->uuid, $orgId, $headers);
        }

        return new EmptyResponse;
    }

    /**
     * POST /api/organizations/{org_id}/users/{member_id}/accept: the invited
     * user accepts with the mailed token, which names the organization and
     * the membership.
     */
    public function acceptInvite(Headers $headers, Request $request, string $orgId, string $memberId): EmptyResponse
    {
        $orgId = Uuid::parameter($request, $orgId);
        $memberId = Uuid::parameter($request, $memberId);
        $body = Body::json($request);
        $token = $body->string('token');
        $resetPasswordKey = $body->optionalString('resetPasswordKey');

        $claims = $this->jwt->decode($token, JwtIssuer::Invite, fields: Jwt::INVITE_CLAIMS);
        // Nobody else may accept the invitation.
        if ($claims['email'] !== $headers->user->email) {
            throw ApiError::message('Invitation was issued to a different account', logMessage: 'Claim does not match user_id');
        }
        if ($claims['org_id'] !== $orgId) {
            throw ApiError::message('Error accepting the invitation', logMessage: 'Claim does not match the org_id');
        }
        if ($claims['member_id'] !== $memberId) {
            throw ApiError::message('Error accepting the invitation', logMessage: 'Claim does not match the member_id');
        }
        Invitation::take($claims['email']);

        // Invitations from the admin panel need no acceptance.
        if ($claims['member_id'] === self::FAKE_ADMIN_UUID) {
            if ($this->config->mailEnabled()) {
                Mail::sendInviteConfirmed($claims['email'], $this->config->string('invitation_org_name'));
            }

            return new EmptyResponse;
        }

        $membership = Membership::findByUuidAndOrg($claims['member_id'], $claims['org_id']) ?? throw ApiError::message('Error accepting the invitation');
        if ($this->orgIsResetPasswordAutoEnroll($membership->org_uuid)) {
            $resetPasswordKey ?? throw ApiError::message('Reset password key is required, but not provided.');
        } else {
            $resetPasswordKey = null;
        }
        // For members invited before the inviter was stored.
        $membership->invited_by_email ??= is_string($claims['invited_by_email']) ? $claims['invited_by_email'] : null;

        self::acceptOrgInvite($headers->user, $membership, $resetPasswordKey);

        return new EmptyResponse;
    }

    /**
     * POST /api/organizations/{org_id}/users/{member_id}/reinvite
     */
    public function reinviteMember(ManageUsersHeaders $headers, Request $request, string $orgId, string $memberId): EmptyResponse
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $this->reinvite($orgId, Uuid::parameter($request, $memberId), $headers->user->email);

        return new EmptyResponse;
    }

    /**
     * POST /api/organizations/{org_id}/users/reinvite
     */
    public function bulkReinviteMembers(ManageUsersHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $ids = Body::json($request)->stringList('ids');
        // Kennword: at most as many members as the web vault selects.
        ItemLimits::checkBulk(count($ids), 'reinvite', noun: 'members');

        return self::bulkResponse($ids, 'OrganizationBulkConfirmResponseModel', 'reinvite', fn (string $id) => $this->reinvite($orgId, $id, $headers->user->email));
    }

    /**
     * POST /api/organizations/{org_id}/users/{member_id}/confirm
     */
    public function confirmInvite(ManageUsersHeaders $headers, Request $request, string $orgId, string $memberId): EmptyResponse
    {
        $memberId = Uuid::parameter($request, $memberId);
        $orgId = Uuid::parameter($request, $orgId);
        $body = Body::json($request);
        $body->optionalString('id');
        $key = $body->optionalString('key') ?? '';
        $collectionName = self::defaultUserCollectionName($body);

        $this->confirm($orgId, $memberId, $key, $collectionName, $headers);

        return new EmptyResponse;
    }

    /**
     * POST /api/organizations/{org_id}/users/confirm
     */
    public function bulkConfirmInvite(ManageUsersHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $body = Body::json($request);
        $keys = $body->value('keys') === null ? null : $body->objectList('keys');
        // Kennword: at most as many members as the web vault selects.
        ItemLimits::checkBulk(count($keys ?? []), 'confirm', noun: 'members');
        $invites = array_map(static fn (Fields $invite): array => [$invite->optionalString('id'), $invite->optionalString('key')], $keys ?? []);
        $collectionName = self::defaultUserCollectionName($body);

        $responses = [];
        foreach ($invites as [$memberId, $key]) {
            $memberId ?? throw ApiError::message('Member id is required');
            $responses[] = self::bulkItem($memberId, 'OrganizationBulkConfirmResponseModel', 'confirm', fn () => $this->confirm($orgId, $memberId, $key ?? '', $collectionName, $headers));
        }
        if ($keys === null) {
            logger()->error('No keys to confirm');
        }

        return Json::response(Json::sorted(['data' => $responses, 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * PUT /api/organizations/{org_id}/users/{member_id}: type and collections.
     */
    public function editMember(ManageUsersHeaders $headers, Request $request, string $orgId, string $memberId): EmptyResponse
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $memberId = Uuid::parameter($request, $memberId);
        $body = Body::json($request);
        $data = self::memberData($body);
        $collectionName = self::defaultUserCollectionName($body);

        $member = Membership::findByUuidAndOrg($memberId, $orgId) ?? throw ApiError::message("The specified user isn't member of the organization");
        // The current role must be one the caller may manage, as well as the new one.
        self::checkRoleManageable($headers->membership, $member->atype);
        [$newType, $accessAll, $permissions, $collections] = self::checkMemberGrants($headers, $member, $data);

        // A Manager whose permissions change only becomes a Custom member if that keeps what it may do.
        $loss = $newType === Membership::TYPE_CUSTOM && $permissions !== null ? $member->customRoleConversionLoss($permissions) : null;
        if ($loss !== null) {
            throw ApiError::message($loss);
        }

        $demoted = $member->atLeast(Membership::TYPE_ADMIN) && ! Membership::typeAtLeast($newType, Membership::TYPE_ADMIN);
        $member->changeType($newType, $accessAll, $permissions);

        // The access is removed and added again row by row: a failure must not leave the member half updated.
        Transaction::run(static function () use ($member, $orgId, $collections, $data): void {
            CollectionUser::deleteAllButMyItemsByUserAndOrg($member->user_uuid, $orgId);
            GroupUser::deleteAllByMember($member->uuid);
            self::saveMemberAccess($member, $member->access_all ? [] : $collections, $data['groups']);
            $member->save();
        });
        // Only once the demotion is stored, see confirm().
        if ($demoted) {
            OrgCollection::createDefaultUserCollection($member, $collectionName);
        }
        self::logEvent(Event::ORGANIZATION_USER_UPDATED, $member->uuid, $orgId, $headers);

        return new EmptyResponse;
    }

    /**
     * DELETE /api/organizations/{org_id}/users/{member_id}
     */
    public function deleteMember(ManageUsersHeaders $headers, Request $request, string $orgId, string $memberId): EmptyResponse
    {
        $memberId = Uuid::parameter($request, $memberId);
        $this->removeMember(Uuid::parameter($request, $orgId), $memberId, $headers);

        return new EmptyResponse;
    }

    /**
     * DELETE /api/organizations/{org_id}/users
     */
    public function bulkDeleteMember(ManageUsersHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $ids = Body::json($request)->stringList('ids');
        // Kennword: at most as many members as the web vault selects.
        ItemLimits::checkBulk(count($ids), 'remove', noun: 'members');

        return self::bulkResponse($ids, 'OrganizationBulkConfirmResponseModel', 'delete', fn (string $id) => $this->removeMember($orgId, $id, $headers));
    }

    /**
     * POST /api/organizations/{org_id}/users/public-keys: of the members that exist.
     */
    public function bulkPublicKeys(ManageUsersHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $ids = Body::json($request)->stringList('ids');
        // Kennword: at most as many members as the web vault selects.
        ItemLimits::checkBulk(count($ids), 'fetch the keys of', noun: 'members');

        $keys = [];
        foreach ($ids as $id) {
            $member = Membership::findByUuidAndOrg($id, $orgId);
            $user = $member === null ? null : User::findByUuid($member->user_uuid);
            if ($user !== null) {
                $keys[] = Json::sorted(['object' => 'organizationUserPublicKeyResponseModel', 'id' => $id, 'userId' => $user->uuid, 'key' => $user->public_key]);
            }
        }

        return Json::response(Json::sorted(['data' => $keys, 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * PUT /api/organizations/{org_id}/users/{member_id}/revoke
     */
    public function revokeMember(ManageUsersHeaders $headers, Request $request, string $orgId, string $memberId): EmptyResponse
    {
        $memberId = Uuid::parameter($request, $memberId);
        $this->revoke(Uuid::parameter($request, $orgId), $memberId, $headers);

        return new EmptyResponse;
    }

    /**
     * PUT /api/organizations/{org_id}/users/revoke-self: a member declines to
     * move its personal items into its My Items, as the organization data
     * ownership policy asks for.
     */
    public function revokeSelf(OrgMemberHeaders $headers, Request $request, string $orgId): EmptyResponse
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $member = $headers->membership;
        if (! OrgPolicy::isPersonalOwnershipEnforcedFor($member)) {
            throw ApiError::message('User is not eligible for self-revocation. The organization data ownership policy must be enabled and the user must be a confirmed member.');
        }

        $member->revoke();
        $member->save();
        self::logEvent(Event::ORGANIZATION_USER_SELF_REVOKED, $member->uuid, $orgId, $headers);
        $this->nt->sendUserUpdate(UpdateType::SyncOrgKeys, $headers->user, $headers->device->push_uuid);

        return new EmptyResponse;
    }

    /**
     * PUT /api/organizations/{org_id}/users/revoke
     */
    public function bulkRevokeMembers(ManageUsersHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $body = Body::json($request);
        $ids = $body->value('ids') === null ? null : $body->stringList('ids');
        // Kennword: at most as many members as the web vault selects.
        ItemLimits::checkBulk(count($ids ?? []), 'revoke', noun: 'members');
        if ($ids === null) {
            logger()->error('No users to revoke');
        }

        return self::bulkResponse($ids ?? [], 'OrganizationUserBulkResponseModel', 'revoke', fn (string $id) => $this->revoke($orgId, $id, $headers));
    }

    /**
     * PUT /api/organizations/{org_id}/users/{member_id}/restore
     */
    public function restoreMember(ManageUsersHeaders $headers, Request $request, string $orgId, string $memberId): EmptyResponse
    {
        $memberId = Uuid::parameter($request, $memberId);
        $this->restore(Uuid::parameter($request, $orgId), $memberId, null, $headers);

        return new EmptyResponse;
    }

    /**
     * PUT /api/organizations/{org_id}/users/{member_id}/restore/vnext: with
     * the name for the member's My Items.
     */
    public function restoreMemberVnext(ManageUsersHeaders $headers, Request $request, string $orgId, string $memberId): EmptyResponse
    {
        $memberId = Uuid::parameter($request, $memberId);
        $orgId = Uuid::parameter($request, $orgId);
        $this->restore($orgId, $memberId, self::defaultUserCollectionName(Body::json($request)), $headers);

        return new EmptyResponse;
    }

    /**
     * PUT /api/organizations/{org_id}/users/restore
     */
    public function bulkRestoreMembers(ManageUsersHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $body = Body::json($request);
        $ids = $body->stringList('ids');
        // Kennword: at most as many members as the web vault selects.
        ItemLimits::checkBulk(count($ids), 'restore', noun: 'members');
        $collectionName = self::defaultUserCollectionName($body);

        return self::bulkResponse($ids, 'OrganizationUserBulkResponseModel', 'restore', fn (string $id) => $this->restore($orgId, $id, $collectionName, $headers));
    }

    /**
     * POST /api/ciphers/bulk-collections: adds the ciphers to the collections,
     * or removes them.
     */
    public function postBulkCollections(Headers $headers, Request $request): EmptyResponse
    {
        $body = Body::json($request);

        return $this->bulkCollections($headers, $body->string('organizationId'), $body->stringList('cipherIds'), $body->stringList('collectionIds'), $body->bool('removeCollections'));
    }

    /**
     * POST /api/ciphers/bulk-shared-folders: the same as Bitwarden calls it now.
     */
    public function postBulkSharedFolders(Headers $headers, Request $request): EmptyResponse
    {
        $body = Body::json($request);

        return $this->bulkCollections($headers, $body->string('organizationId'), $body->stringList('cipherIds'), $body->stringList('sharedFolderIds'), $body->bool('removeSharedFolders'));
    }

    /**
     * Everything is checked before anything changes; one cipher or collection
     * the user may not change fails them all.
     *
     * @param  list<string>  $cipherIds
     * @param  list<string>  $collectionIds
     *
     * @throws ApiError
     */
    private function bulkCollections(Headers $headers, string $orgId, array $cipherIds, array $collectionIds, bool $remove): EmptyResponse
    {
        // Kennword: at most as many items and collections as the web vault selects, counted as sent.
        ItemLimits::checkBulk(count($cipherIds), 'select');
        ItemLimits::checkBulk(count($collectionIds), 'select', noun: 'collections');
        // HashSets: each id once.
        $cipherIds = array_values(array_unique($cipherIds));
        $collectionIds = array_values(array_unique($collectionIds));
        $userUuid = $headers->user->uuid;

        $member = Membership::findConfirmedByUserAndOrg($userUuid, $orgId)
            ?? throw ApiError::message('You need to be a Member of the Organization to call this endpoint');

        // Who may edit any collection may use them all, but never the My Items of others. Others need an assignment
        // whose highest ranked one writes, or access to all through a group.
        $editAny = $member->canEditAnyCollection();
        $writesAll = $editAny || (Group::enabled() && GroupUser::hasFullAccessByMember($orgId, $member->uuid));
        $collections = [];
        foreach ($editAny ? OrgCollection::findByOrganization($orgId) : OrgCollection::findByOrganizationAndUserUuid($orgId, $userUuid) as $collection) {
            if (in_array($collection->uuid, $collectionIds, true) && ($collection->default_user_uuid ?? $userUuid) === $userUuid) {
                $collections[$collection->uuid] = $collection;
            }
        }
        foreach ($collectionIds as $collectionId) {
            $collection = $collections[$collectionId] ?? null;
            if ($collection === null || (! $writesAll && ($collection->assignedAccess($userUuid)[0] ?? true))) {
                throw ApiError::message('Resource not found', 404, 'User does not have access to a collection');
            }
        }

        // Write access with visible passwords: otherwise a member could link a cipher whose passwords are hidden from
        // them to a collection where they are not, and read them there.
        $ciphers = [];
        foreach ($cipherIds as $cipherId) {
            $cipher = Cipher::findByUuidAndOrg($cipherId, $orgId) ?? throw ApiError::message('Resource not found', 404, 'Cipher not found in the organization');
            [$readOnly, $hidePasswords] = $cipher->accessRestrictions($userUuid, CipherAccessScope::OrganizationAdmin) ?? [true, true];
            if ($readOnly || $hidePasswords) {
                throw ApiError::message('Resource not found', 404, 'User may not change the collections of a cipher');
            }
            if (! $remove) {
                CiphersController::checkNotOnlyInMyItemsOfOthers($cipher, $userUuid);
            }
            $ciphers[] = $cipher;
        }

        // Only the user's own can be among them.
        $myItems = $remove ? null : array_find($collections, static fn (OrgCollection $collection): bool => $collection->isDefaultUserCollection());
        if ($myItems !== null) {
            foreach ($ciphers as $cipher) {
                $myItems->checkCipherAssignment($cipher->accessibleCollections($userUuid), CollectionCipher::findMyItemsOfCipher($cipher->uuid));
            }
        }

        Transaction::run(static function () use ($ciphers, $collectionIds, $remove, $myItems): void {
            foreach ($ciphers as $cipher) {
                // Moved into My Items, an unassigned cipher is taken from the members with access to the whole
                // organization, so they sync as well.
                if ($myItems !== null) {
                    $cipher->updateUsersRevision();
                }
                foreach ($collectionIds as $collectionId) {
                    if ($remove) {
                        CollectionCipher::delete($cipher->uuid, $collectionId);
                    } else {
                        CollectionCipher::save($cipher->uuid, $collectionId);
                    }
                }
            }
        });

        return new EmptyResponse;
    }

    /**
     * GET /api/ciphers/organization-details?organizationId=&includeMemberItems=:
     * the organization's ciphers as an admin sees them; for the reports with
     * those that are only in the members' My Items.
     */
    public function getOrgDetails(ManagerHeadersLoose $headers, Request $request): Response
    {
        $orgId = Query::first($request, 'organizationId') ?? throw new HttpStatus(404, 'No organizationId.');
        $includeMemberItems = self::queryBool($request, 'includeMemberItems');
        if ($orgId !== $headers->membership->org_uuid) {
            throw ApiError::message('Resource not found.', 404, "Organization id's do not match");
        }
        if (! $headers->membership->canListAllCiphers()) {
            throw ApiError::message('Resource not found.', 404, 'User does not have full access');
        }

        return Json::response(Json::sorted(['data' => self::orgCiphers($orgId, $headers, $includeMemberItems), 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * get_org_details_impl
     *
     * @return list<array<string, mixed>>
     *
     * @throws ApiError
     */
    private static function orgCiphers(string $orgId, OrgHeaders $headers, bool $includeMemberItems): array
    {
        $ciphers = Cipher::findByOrg($orgId);
        if (! $includeMemberItems) {
            $myItemsOnly = CollectionCipher::findMyItemsOnlyByOrgs([$orgId]);
            $ciphers = $ciphers->reject(static fn (Cipher $cipher): bool => isset($myItemsOnly[$cipher->uuid]));
        }

        $sync = CiphersController::syncData($headers->user->uuid, organizationView: true);
        $sync['collections'] = Cipher::collectionsWithCipherByOrganization($orgId);
        // The members' items list all their collections, My Items last, the organization's none of those.
        foreach (CollectionCipher::findMyItemsByOrg($orgId) as $cipherUuid => $myItems) {
            $shared = array_values(array_diff($sync['collections'][$cipherUuid] ?? [], $myItems));
            $sync['collections'][$cipherUuid] = $includeMemberItems ? [...$shared, ...$myItems] : $shared;
        }

        return array_values($ciphers->map(static fn (Cipher $cipher): array => $cipher->toApi($headers->host, $headers->user->uuid, $sync, organizationView: true))->all());
    }

    /**
     * GET /api/ciphers/organization-details/assigned?organizationId=: what the
     * Admin Console lists for a member who may not edit every cipher. As in
     * Bitwarden, for any confirmed member.
     */
    public function getAssignedOrgDetails(Headers $headers, Request $request): Response
    {
        $orgId = Query::first($request, 'organizationId') ?? throw new HttpStatus(404, 'No organizationId.');
        $member = Membership::findConfirmedByUserAndOrg($headers->user->uuid, $orgId)
            ?? throw ApiError::message('Resource not found.', 404, 'User is not a confirmed member of the organization');

        [$assigned, $unassigned] = Cipher::findAssignedToMember($member);
        // Those of the member's vault as they are there, those in no collection as the Admin Console may use them.
        $sync = CiphersController::syncData($headers->user->uuid);
        $ciphers = [
            ...array_map(static fn (Cipher $cipher): array => $cipher->toApi($headers->host, $headers->user->uuid, $sync), $assigned),
            ...array_map(static fn (Cipher $cipher): array => $cipher->toApi($headers->host, $headers->user->uuid, scope: CipherAccessScope::OrganizationAdmin), $unassigned),
        ];

        return Json::response(Json::sorted(['data' => $ciphers, 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * PUT /api/organizations/{org_id}/users/{member_id}/recover-account: an
     * admin sets a new master password for an enrolled member, or removes
     * their two-factor login. The member gets a mail first.
     */
    public function putRecoverAccount(ManageResetPasswordHeaders $headers, Request $request, string $orgId, string $memberId): EmptyResponse
    {
        $orgId = Uuid::parameter($request, $orgId);
        $memberId = Uuid::parameter($request, $memberId);
        $body = Body::json($request);
        $newMasterPasswordHash = $body->optionalString('newMasterPasswordHash');
        $key = $body->optionalString('key');
        $authentication = $body->optionalObject('authenticationData');
        $authentication = $authentication === null ? null : AuthenticationData::fromFields($authentication);
        $unlock = $body->optionalObject('unlockData');
        $unlock = $unlock === null ? null : UnlockData::fromFields($unlock);
        $resetMasterPassword = $body->defaultBool('resetMasterPassword');
        $resetTwoFactor = $body->defaultBool('resetTwoFactor');
        $orgId = $this->orgId($request, $orgId, $headers);
        if (! $resetMasterPassword && ! $resetTwoFactor) {
            throw ApiError::message('At least one recovery action must be requested.');
        }

        $org = Organization::findByUuid($orgId) ?? throw ApiError::message('Required organization not found');
        $member = Membership::findByUuidAndOrg($memberId, $org->uuid) ?? throw ApiError::message("User to reset isn't member of required organization");
        $user = User::findByUuid($member->user_uuid) ?? throw ApiError::message('User not found');
        $this->checkResetPasswordApplicableAndPermissions($orgId, $memberId, $headers);

        if ($member->reset_password_key === null) {
            throw ApiError::message('Password reset not or not correctly enrolled');
        }
        if ($member->status !== Membership::STATUS_CONFIRMED) {
            throw ApiError::message('Organization user must be confirmed for password reset functionality');
        }

        $fallbackEmail = $resetTwoFactor && $this->config->mailEnabled() && $this->config->bool('email_2fa_auto_fallback') && $user->verified()
            && TwoFactor::findByUserAndType($user->uuid, TwoFactor::TYPE_EMAIL) === null;

        // Checked before the mail, so that a rejected request does not tell the user of a reset.
        $newPassword = null;
        if ($resetMasterPassword) {
            if ($authentication !== null && $unlock !== null) {
                $authentication->check($user, $unlock);
                if (! $authentication->kdf->matchesUser($user)) {
                    throw ApiError::message('KDF settings do not match the user account');
                }
                $newPassword = [$authentication->masterPasswordAuthenticationHash, $unlock->masterKeyWrappedUserKey];
            } elseif ($newMasterPasswordHash !== null && $key !== null) {
                $newPassword = [$newMasterPasswordHash, $key];
            } else {
                throw ApiError::message('Unprocessable request', 422, 'Missing fields to reset password');
            }
        }

        // The mail goes first: it proves the mail settings work and tells the user.
        try {
            Mail::sendAdminAccountRecovery($user->email, $user->displayName(), $org->name, $resetMasterPassword, $resetTwoFactor, $fallbackEmail);
        } catch (ApiError $error) {
            throw ApiError::message("Error sending user reset password email: {$error->debugText()}");
        }

        if ($newPassword !== null) {
            $user->setPassword($newPassword[0], $newPassword[1], true, null);
        }
        if ($resetTwoFactor) {
            TwoFactor::deleteAllByUser($user->uuid);
            Device::clearTwofactorRememberByUser($user->uuid);
            if (! $fallbackEmail || ! self::activatesEmail2fa($user->uuid)) {
                OrgPolicy::enforceTwoFactorForUser($user, $headers->user->uuid, $headers->device->atype, $headers->ip, acceptedToo: true);
            }
        }
        $user->save();

        $this->nt->sendLogout($user, null);

        if ($resetMasterPassword) {
            self::logEvent(Event::ORGANIZATION_USER_ADMIN_RESET_PASSWORD, $memberId, $orgId, $headers);
        }
        if ($resetTwoFactor) {
            self::logEvent(Event::ORGANIZATION_USER_ADMIN_RESET_TWO_FACTOR, $memberId, $orgId, $headers);
        }

        return new EmptyResponse;
    }

    /**
     * GET /api/organizations/{org_id}/users/{member_id}/reset-password-details:
     * what an admin needs to set a new master password.
     */
    public function getResetPasswordDetails(ManageResetPasswordHeaders $headers, Request $request, string $orgId, string $memberId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $memberId = Uuid::parameter($request, $memberId);

        $org = Organization::findByUuid($orgId) ?? throw ApiError::message('Required organization not found');
        $member = Membership::findByUuidAndOrg($memberId, $orgId) ?? throw ApiError::message("User to reset isn't member of required organization");
        $user = User::findByUuid($member->user_uuid) ?? throw ApiError::message('User not found');
        $this->checkResetPasswordApplicableAndPermissions($orgId, $memberId, $headers);

        return Json::response(Json::sorted([
            'object' => 'organizationUserResetPasswordDetails',
            'organizationUserId' => $memberId,
            'kdf' => $user->client_kdf_type,
            'kdfIterations' => $user->client_kdf_iter,
            'kdfMemory' => $user->client_kdf_memory,
            'kdfParallelism' => $user->client_kdf_parallelism,
            'masterPasswordSalt' => $user->masterPasswordSalt(),
            'resetPasswordKey' => $member->reset_password_key,
            'encryptedPrivateKey' => $org->private_key,
            // Set while the key above still wraps the V1 user key of a member who has V2 encryption now.
            'v2UpgradeToken' => KeyRotation::readUpgradeToken($member->v2_upgrade_token),
        ]));
    }

    /**
     * PUT /api/organizations/{org_id}/users/{user_id}/reset-password-enrollment:
     * a member enrolls in account recovery with a key, or withdraws.
     */
    public function putResetPasswordEnrollment(OrgMemberHeaders $headers, Request $request, string $orgId, string $userId): EmptyResponse
    {
        $orgId = Uuid::parameter($request, $orgId);
        $userId = Uuid::parameter($request, $userId);
        $body = Body::json($request);
        $resetPasswordKey = $body->optionalString('resetPasswordKey');
        $masterPasswordHash = $body->optionalString('masterPasswordHash');
        $otp = $body->optionalString('otp');

        if ($userId !== $headers->user->uuid) {
            throw ApiError::message("User to enroll isn't member of required organization", logMessage: 'The user_id and acting user do not match');
        }
        $membership = $headers->membership;
        $this->checkResetPasswordApplicable($orgId);

        $resetPasswordKey = $resetPasswordKey === '' ? null : $resetPasswordKey;
        if ($resetPasswordKey === null && $this->orgIsResetPasswordAutoEnroll($orgId)) {
            throw ApiError::message("Reset password can't be withdrawn due to an enterprise policy");
        }
        if ($resetPasswordKey !== null) {
            (new PasswordOrOtpData($masterPasswordHash, $otp))->validate($headers->user, $this->config);
        }

        $membership->reset_password_key = $resetPasswordKey;
        // A new key wraps the current user key already; an old token would only get the member unenrolled.
        $membership->v2_upgrade_token = null;
        $membership->save();
        self::logEvent($resetPasswordKey !== null ? Event::ORGANIZATION_USER_RESET_PASSWORD_ENROLL : Event::ORGANIZATION_USER_RESET_PASSWORD_WITHDRAW,
            $membership->uuid, $orgId, $headers);

        return new EmptyResponse;
    }

    /**
     * POST /api/ciphers/import-organization?organizationId=: ciphers into
     * existing or new collections, all of them or none.
     */
    public function postOrgImport(OrgMemberHeaders $headers, Request $request): EmptyResponse
    {
        $orgId = Query::first($request, 'organizationId') ?? throw new HttpStatus(422, 'No organizationId.');
        $body = Body::json($request);
        $ciphers = array_map(CipherData::fromFields(...), $body->objectList('ciphers'));
        $collections = array_map(static fn (Fields $collection): array => [
            'name' => $collection->string('name'),
            'id' => $collection->optionalString('id'),
            'externalId' => $collection->optionalString('externalId'),
        ], $body->objectList('collections'));
        $relations = self::importRelations($body, 'collectionRelationships');
        // The clients keep the folders of an import into My Items.
        $folders = array_map(
            static fn (Fields $folder): array => [$folder->string('name'), $folder->optionalNonEmptyString('id')],
            $body->value('folders') === null ? [] : $body->objectList('folders'),
        );
        $folderRelations = $body->value('folderRelationships') === null ? [] : self::importRelations($body, 'folderRelationships');
        ItemLimits::checkOrganizationImport(count($ciphers), count($collections), count($relations), count($folders), count($folderRelations));

        $member = $headers->membership;
        if ($orgId !== $member->org_uuid) {
            throw ApiError::message('Organization not found', logMessage: "Organization id's do not match");
        }
        // The guard lets invited and accepted members through too.
        if ($member->status !== Membership::STATUS_CONFIRMED) {
            throw ApiError::message('You need to be a Member of the Organization to call this endpoint');
        }

        $ciphersController = app(CiphersController::class);
        $ciphersController->validateCipherData($ciphers);
        foreach ($relations as [$cipherIndex, $collectionIndex]) {
            if (! isset($ciphers[$cipherIndex], $collections[$collectionIndex])) {
                throw ApiError::compact('Invalid collection relationship');
            }
        }

        $userHeaders = new Headers($headers->host, $headers->device, $headers->user, $headers->ip);
        // The permissions are checked in the transaction, too, and a failure of a later cipher takes back the
        // collections created before it.
        Transaction::run(static function () use ($orgId, $member, $ciphers, $collections, $relations, $folders, $folderRelations, $ciphersController, $userHeaders): void {
            $importExport = $member->hasCustomPermission(CustomPermission::AccessImportExport);
            $existing = self::checkImportCollections($orgId, $member, $collections);
            $collectionIds = [];
            foreach ($collections as $data) {
                $collection = $data['id'] === null ? null : ($existing[$data['id']] ?? null);
                if ($collection === null) {
                    $collection = OrgCollection::new($orgId, $data['name'], $data['externalId']);
                    $collection->save();
                    // A Custom member has no access to all, so it manages what it creates.
                    if ($member->atype === Membership::TYPE_CUSTOM) {
                        CollectionUser::save($member->user_uuid, $collection->uuid, false, false, true);
                    }
                }
                $collectionIds[] = $collection->uuid;
            }
            $folderOfCipher = CiphersController::importFolders($folders, $folderRelations, $member->user_uuid);

            $assigned = [];
            foreach ($relations as [$cipherIndex, $collectionIndex]) {
                $assigned[$cipherIndex][$collectionIndex] = $collectionIds[$collectionIndex];
            }
            foreach ($ciphers as $index => $data) {
                // Only the relationships of the import set a folder, and only the request the organization.
                $data->folderId = $folderOfCipher[$index] ?? null;
                $data->organizationId = $orgId;
                $cipher = Cipher::new($data->type);
                $cipherCollections = array_values($assigned[$index] ?? []);
                $ciphersController->updateCipherFromData($cipher, $data, $userHeaders, UpdateType::None, $cipherCollections, sideEffects: false, unassignedOrgImport: $importExport);
                foreach ($cipherCollections as $collectionId) {
                    CollectionCipher::save($cipher->uuid, $collectionId);
                }
            }
            $userHeaders->user->updateRevision();
        });

        return new EmptyResponse;
    }

    /**
     * @return list<array{int<0, max>, int<0, max>}> Index of the cipher and of its collection or folder
     *
     * @throws HttpStatus
     */
    private static function importRelations(Fields $body, string $name): array
    {
        return array_map(static fn (Fields $relation): array => [$relation->unsigned('key'), $relation->unsigned('value')], $body->objectList($name));
    }

    /**
     * validate_org_import_collections: owners, admins and members who may edit
     * any collection import into every one. Managers need write access, others
     * the manage option, and My Items take imports of their owner only. New
     * collections need the permission to create or to import.
     *
     * @param  list<array{name: string, id: ?string, externalId: ?string}>  $collections
     * @return array<string, OrgCollection> The organization's collections
     *
     * @throws ApiError
     */
    private static function checkImportCollections(string $orgId, Membership $member, array $collections): array
    {
        $existing = [];
        foreach (OrgCollection::findByOrganization($orgId) as $collection) {
            $existing[$collection->uuid] = $collection;
        }
        $editAny = $member->atLeast(Membership::TYPE_ADMIN) || $member->canEditAnyCollection();
        // Editing any collection does not include making new ones.
        $mayCreate = $member->hasFullAccess() || $member->hasCustomPermission(CustomPermission::CreateNewCollections) || $member->hasCustomPermission(CustomPermission::AccessImportExport);
        $manageable = $editAny || $member->atype === Membership::TYPE_MANAGER ? [] : OrgCollection::findExplicitlyManageableByUser($orgId, $member->user_uuid);

        foreach ($collections as $data) {
            $collection = $data['id'] === null ? null : ($existing[$data['id']] ?? null);
            if ($collection === null) {
                if (! $mayCreate) {
                    throw ApiError::compact("The current user isn't allowed to create new collections");
                }

                continue;
            }
            $mayImport = $editAny || in_array($collection->uuid, $manageable, true)
                || (($member->atype === Membership::TYPE_MANAGER || $collection->isDefaultUserCollection()) && $collection->isWritableByUser($member->user_uuid));
            if (! $mayImport) {
                throw ApiError::compact("The current user isn't allowed to manage this collection");
            }
        }

        return $existing;
    }

    /**
     * GET /api/organizations/{org_id}/export: all shared collections and their
     * ciphers, for owners, admins and Custom members with Access
     * import/export; exporting only managed collections is not supported.
     */
    public function getOrgExport(AccessImportExportHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);

        $collections = array_map(static fn (OrgCollection $collection): array => $collection->toApi(), self::sharedCollections($orgId));
        $ciphers = self::orgCiphers($orgId, $headers, includeMemberItems: false);

        // Clients cannot read keys with an upper-case first letter.
        return Json::response(Json::sorted([
            'collections' => JsonValue::lowercaseFirstKeys($collections),
            'ciphers' => JsonValue::lowercaseFirstKeys($ciphers),
        ]));
    }

    /**
     * POST /api/organizations/{org_id}/api-key: the organization's key for
     * the directory connector, made on first request.
     */
    public function postApiKey(OwnerHeaders $headers, Request $request, string $orgId): Response
    {
        return $this->apiKey($headers, $request, $orgId, false);
    }

    /**
     * POST /api/organizations/{org_id}/rotate-api-key
     */
    public function rotateApiKey(OwnerHeaders $headers, Request $request, string $orgId): Response
    {
        return $this->apiKey($headers, $request, $orgId, true);
    }

    /**
     * GET /api/organizations/{org_id}/groups: for members with full access,
     * also through a group, who may assign groups to a collection, or whose
     * permissions need the names.
     */
    public function getGroups(ManagerHeadersLoose $headers, Request $request, string $orgId): Response
    {
        return $this->groupsData(false, $headers, $request, $orgId);
    }

    /**
     * GET /api/organizations/{org_id}/groups/details: with the groups'
     * collections, for members with full access or who manage members or groups.
     */
    public function getGroupsDetails(ManagerHeadersLoose $headers, Request $request, string $orgId): Response
    {
        return $this->groupsData(true, $headers, $request, $orgId);
    }

    /**
     * POST /api/organizations/{org_id}/groups
     */
    public function postGroups(ManageGroupsHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = Uuid::parameter($request, $orgId);
        $data = self::groupRequest(Body::json($request));
        $this->checkGroups($orgId, $headers);
        // Only owners and admins may give a group access to all collections or an id of the directory connector.
        if ($headers->membership->atype === Membership::TYPE_CUSTOM) {
            [$data['accessAll'], $data['externalId']] = [null, null];
        }
        self::validateGroupRequest($orgId, $data);

        $group = Group::new($orgId, $data['name'], $data['accessAll'] ?? false, $data['externalId']);
        $response = self::addUpdateGroup($group, $data, $orgId, $headers);
        self::logEvent(Event::GROUP_CREATED, $group->uuid, $orgId, $headers);

        return Json::response($response);
    }

    /**
     * PUT /api/organizations/{org_id}/groups/{group_id}: the external id stays,
     * only the directory import sets it.
     */
    public function putGroup(ManageGroupsHeaders $headers, Request $request, string $orgId, string $groupId): Response
    {
        $orgId = Uuid::parameter($request, $orgId);
        $groupId = Uuid::parameter($request, $groupId);
        $data = self::groupRequest(Body::json($request));
        $this->checkGroups($orgId, $headers);

        $group = self::findGroup($groupId, $orgId);
        self::validateGroupRequest($orgId, $data);
        $group->name = $data['name'];
        // The access to all collections stays when the client does not send it, and for Custom members.
        if ($data['accessAll'] !== null && $headers->membership->atype !== Membership::TYPE_CUSTOM) {
            $group->access_all = $data['accessAll'];
        }

        $response = self::addUpdateGroup($group, $data, $orgId, $headers);
        self::logEvent(Event::GROUP_UPDATED, $group->uuid, $orgId, $headers);

        return Json::response($response);
    }

    /**
     * GET /api/organizations/{org_id}/groups/{group_id}/details
     */
    public function getGroupDetails(ManageGroupsHeaders $headers, Request $request, string $orgId, string $groupId): Response
    {
        $orgId = Uuid::parameter($request, $orgId);
        $groupId = Uuid::parameter($request, $groupId);
        $this->checkGroups($orgId, $headers);

        return Json::response(self::findGroup($groupId, $orgId)->toApiDetails());
    }

    /**
     * DELETE /api/organizations/{org_id}/groups/{group_id}
     */
    public function deleteGroup(ManageGroupsHeaders $headers, Request $request, string $orgId, string $groupId): EmptyResponse
    {
        $orgId = Uuid::parameter($request, $orgId);
        $this->deleteGroupImpl($orgId, Uuid::parameter($request, $groupId), $headers);

        return new EmptyResponse;
    }

    /**
     * DELETE /api/organizations/{org_id}/groups: one after the other, until one fails.
     */
    public function bulkDeleteGroups(ManageGroupsHeaders $headers, Request $request, string $orgId): EmptyResponse
    {
        $orgId = Uuid::parameter($request, $orgId);
        $ids = Body::json($request)->stringList('ids');
        $this->checkGroups($orgId, $headers);

        foreach ($ids as $groupId) {
            $this->deleteGroupImpl($orgId, $groupId, $headers);
        }

        return new EmptyResponse;
    }

    /**
     * GET /api/organizations/{org_id}/groups/{group_id}
     */
    public function getGroup(ManageGroupsHeaders $headers, Request $request, string $orgId, string $groupId): Response
    {
        $orgId = Uuid::parameter($request, $orgId);
        $groupId = Uuid::parameter($request, $groupId);
        $this->checkGroups($orgId, $headers);

        return Json::response(self::findGroup($groupId, $orgId)->toApi());
    }

    /**
     * GET /api/organizations/{org_id}/groups/{group_id}/users: the ids of its memberships.
     */
    public function getGroupMembers(ManageGroupsHeaders $headers, Request $request, string $orgId, string $groupId): Response
    {
        $orgId = Uuid::parameter($request, $orgId);
        $groupId = Uuid::parameter($request, $groupId);
        $this->checkGroups($orgId, $headers);

        Group::findByUuidAndOrg($groupId, $orgId)
            ?? throw ApiError::message('Group could not be found!', logMessage: 'Group uuid is invalid or does not belong to the organization');

        return Json::response(array_map(static fn (GroupUser $groupUser): string => $groupUser->membershipUuid, GroupUser::findByGroup($groupId, $orgId)));
    }

    /**
     * GET /api/organizations/{org_id}/policies
     */
    public function listPolicies(ManagePoliciesHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $policies = OrgPolicy::findByOrg($orgId);
        if (! $policies->contains(static fn (OrgPolicy $policy): bool => $policy->atype === OrgPolicy::TYPE_SEND_CONTROLS)) {
            $policies->push(SendControls::synthesize($orgId, $policies));
        }
        $policies = $policies->map(static fn (OrgPolicy $policy): array => $policy->toApi())->all();

        return Json::response(Json::sorted(['data' => array_values($policies), 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * GET /api/organizations/{org_id}/policies/token?token=: for the invited,
     * who have no account yet; the invitation token is the authorization.
     */
    public function listPoliciesToken(Request $request, string $orgId): Response
    {
        $token = Query::first($request, 'token');
        if (! Uuid::isValid($orgId) || $token === null) {
            // The route does not match. get_policy is next: its guard comes first, then it cannot read "token" as a type.
            app(ManagePoliciesHeaders::class);

            throw new HttpStatus(404, 'No token or no valid organization id.');
        }

        $claims = $this->jwt->decode($token, JwtIssuer::Invite, fields: Jwt::INVITE_CLAIMS);
        if ($claims['org_id'] !== $orgId) {
            throw ApiError::message("Token doesn't match request organization");
        }

        // Invited through the admin panel.
        if ($orgId === self::FAKE_ADMIN_UUID) {
            return Json::response(new stdClass);
        }

        // Only a pending invitation of the token's user may read the policies, and only those that are on.
        $memberId = $claims['member_id'];
        $member = (is_string($memberId) ? Membership::findByUuidAndOrg($memberId, $orgId) : null)
            ?? throw ApiError::message('Organization not found', logMessage: 'The invited membership no longer exists');
        if ($member->user_uuid !== $claims['sub'] || $member->status !== Membership::STATUS_INVITED) {
            throw ApiError::message('Organization not found', logMessage: 'The membership is not a pending invitation of this user');
        }

        $policies = OrgPolicy::findByOrg($orgId)
            ->filter(static fn (OrgPolicy $policy): bool => $policy->enabled)
            ->map(static fn (OrgPolicy $policy): array => $policy->toApi())->all();

        return Json::response(Json::sorted(['data' => array_values($policies), 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * GET /api/plans: just enough for the clients to create an organization.
     */
    public function getPlans(): Response
    {
        $free = static fn (int $product): array => ['object' => 'plan', 'type' => 0, 'product' => $product, 'name' => 'Free',
            'nameLocalizationKey' => 'planNameFree', 'bitwardenProduct' => $product, 'maxUsers' => 0, 'descriptionLocalizationKey' => 'planDescFree'];

        return Json::response(Json::sorted(['object' => 'list', 'data' => [$free(0), $free(1)], 'continuationToken' => null]));
    }

    /**
     * GET /api/organizations/{org_id}/billing/vnext/warnings: there is no billing to warn about.
     */
    public function getBillingWarnings(OrgMemberHeaders $headers, Request $request, string $orgId): Response
    {
        Uuid::parameter($request, $orgId);

        return Json::response(Json::sorted(['freeTrial' => null, 'inactiveSubscription' => null, 'resellerRenewal' => null, 'taxId' => null]));
    }

    /**
     * GET /api/organizations/{org_id}/billing/vnext/self-host/metadata: no
     * Secrets Manager and no seat count, but no 404 the web vault trips on.
     */
    public function getSelfHostBillingMetadata(OrgMemberHeaders $headers, Request $request, string $orgId): Response
    {
        Uuid::parameter($request, $orgId);

        return Json::response(Json::sorted(['isOnSecretsManagerStandalone' => false, 'organizationOccupiedSeats' => 0]));
    }

    /**
     * POST /api/organizations/domain/sso/verified: the clients prefill the
     * organization identifier of an SSO login with it; there is a single SSO
     * integration, so a dummy, whether SSO is enabled or not.
     */
    public function getOrgDomainSsoVerified(): Response
    {
        return Json::response(Json::sorted(['object' => 'list', 'data' => [[
            'organizationIdentifier' => self::FAKE_SSO_IDENTIFIER,
            'organizationName' => self::FAKE_SSO_IDENTIFIER,
            'domainName' => $this->config->string('domain'),
        ]], 'continuationToken' => null]));
    }

    /**
     * GET /api/organizations/{identifier}/auto-enroll-status: during the SSO
     * enrollment, whether account recovery enrolls the user. The fake SSO
     * organization stands for the user's main organization.
     */
    public function getAutoEnrollStatus(Headers $headers, string $identifier): Response
    {
        if ($identifier === self::FAKE_SSO_IDENTIFIER) {
            $member = Membership::findMainUserOrg($headers->user->uuid);
            $org = $member === null ? null : Organization::findByUuid($member->org_uuid);
        } else {
            $org = Organization::findByUuid($identifier);
            // As in Vaultwarden 1.38.0: only for the organizations of the user.
            if ($org !== null && Membership::findByUserAndOrg($headers->user->uuid, $org->uuid) === null) {
                throw ApiError::message('Resource not found.', 404);
            }
        }

        return Json::response(Json::sorted($org === null
            ? ['id' => $identifier, 'identifier' => $identifier, 'resetPasswordEnabled' => false]
            : ['id' => $org->uuid, 'identifier' => $org->uuid, 'resetPasswordEnabled' => $this->orgIsResetPasswordAutoEnroll($org->uuid)]));
    }

    /**
     * GET /api/organizations/00000000-01DC-01DC-01DC-000000000000/policies/master-password:
     * the SSO enrollment asks with this fake organization id.
     */
    public function getDummyMasterPasswordPolicy(): Response
    {
        return Json::response($this->defaultMasterPasswordPolicy(self::FAKE_SSO_IDENTIFIER)->toApi());
    }

    /**
     * GET /api/organizations/{org_id}/policies/master-password: the
     * organization's, or the one SSO configures.
     */
    public function getMasterPasswordPolicy(OrgMemberHeaders $headers, Request $request, string $orgId): Response
    {
        $orgId = Uuid::parameter($request, $orgId);
        $policy = OrgPolicy::findByOrgAndType($orgId, OrgPolicy::TYPE_MASTER_PASSWORD) ?? $this->defaultMasterPasswordPolicy($orgId);

        return Json::response($policy->toApi());
    }

    /**
     * GET /api/organizations/{org_id}/policies/{pol_type}: a disabled one when there is none.
     */
    public function getPolicy(ManagePoliciesHeaders $headers, Request $request, string $orgId, string $polType): Response
    {
        $orgId = Uuid::parameter($request, $orgId);
        $type = self::i32Parameter($request, $polType);
        $orgId = $this->orgId($request, $orgId, $headers);
        if (! in_array($type, OrgPolicy::TYPES, true)) {
            throw ApiError::message('Invalid or unsupported policy type');
        }

        $policy = OrgPolicy::findByOrgAndType($orgId, $type) ?? ($type === OrgPolicy::TYPE_SEND_CONTROLS
            ? SendControls::synthesize($orgId, OrgPolicy::findByOrg($orgId))
            : OrgPolicy::new($orgId, $type, false, 'null'));

        return Json::response($policy->toApi());
    }

    /**
     * PUT /api/organizations/{org_id}/policies/{pol_type}: enabling the 2FA
     * and single organization policies revokes the members they now exclude.
     */
    public function putPolicy(ManagePoliciesHeaders $headers, Request $request, string $orgId, string $polType): Response
    {
        $orgId = Uuid::parameter($request, $orgId);
        $type = self::i32Parameter($request, $polType);
        $body = Body::json($request);
        $policyData = $body->object('policy');
        $enabled = $policyData->bool('enabled');
        $data = $policyData->value('data');
        // Sent with the organization data ownership policy.
        $metadata = $body->optionalObject('metadata');
        $collectionName = $metadata?->optionalString('defaultUserCollectionName');
        $orgId = $this->orgId($request, $orgId, $headers);

        if (! in_array($type, OrgPolicy::TYPES, true)) {
            throw ApiError::message('Invalid or unsupported policy type');
        }
        if ($type === OrgPolicy::TYPE_PERSONAL_OWNERSHIP) {
            self::checkDefaultUserCollectionName($collectionName);
        }
        PolicyData::validate($type, $data);

        $current = OrgPolicy::findByOrgAndType($orgId, $type);
        $currentlyEnabled = $current?->enabled === true;

        // Fill Assist depends on Single Organization, checked like Bitwarden only when a policy changes state.
        if ($type === OrgPolicy::TYPE_FILL_ASSIST && $enabled && ! $currentlyEnabled
            && OrgPolicy::findByOrgAndType($orgId, OrgPolicy::TYPE_SINGLE_ORG)?->enabled !== true) {
            throw ApiError::message('Turn on the Single organization policy because it is required for the Activate fill assist policy.');
        }
        if ($type === OrgPolicy::TYPE_SINGLE_ORG && ! $enabled && $currentlyEnabled
            && OrgPolicy::findByOrgAndType($orgId, OrgPolicy::TYPE_FILL_ASSIST)?->enabled === true) {
            throw ApiError::message('Turn off the Activate fill assist policy because it requires the Single organization policy.');
        }

        // Bitwarden requires the single organization policy for account recovery; here only when configured.
        if ($this->config->bool('enforce_single_org_with_reset_pw_policy')) {
            if ($type === OrgPolicy::TYPE_RESET_PASSWORD && $enabled
                && OrgPolicy::findByOrgAndType($orgId, OrgPolicy::TYPE_SINGLE_ORG)?->enabled !== true) {
                throw ApiError::message('Single Organization policy is not enabled. It is mandatory for this policy to be enabled.');
            }
            if ($type === OrgPolicy::TYPE_SINGLE_ORG && ! $enabled
                && OrgPolicy::findByOrgAndType($orgId, OrgPolicy::TYPE_RESET_PASSWORD)?->enabled === true) {
                throw ApiError::message('Account recovery policy is enabled. It is not allowed to disable this policy.');
            }
        }

        if ($type === OrgPolicy::TYPE_FILL_ASSIST) {
            self::checkFillAssistData($data, $enabled);
        }

        // Like in Bitwarden, only when they are turned on, not with every update of an enabled policy.
        $newlyEnabled = $enabled && ! $currentlyEnabled;
        if ($type === OrgPolicy::TYPE_TWO_FACTOR_AUTHENTICATION && $newlyEnabled) {
            OrgPolicy::enforceTwoFactorForOrg($orgId, $headers->user->uuid, $headers->device->atype, $headers->ip);
        }
        if ($type === OrgPolicy::TYPE_SINGLE_ORG && $newlyEnabled) {
            $this->enforceSingleOrgPolicy($orgId, $headers);
        }

        $data = SendControls::policyData($type, $enabled, $data);

        $policy = $current ?? OrgPolicy::new($orgId, $type, false, '{}');
        $policy->enabled = $enabled;
        // serde_json::to_string of an Option<Value>: keys sorted, none as null.
        $policy->data = Json::encode(Json::sorted($data));
        $policy->save();
        self::logEvent(Event::POLICY_UPDATED, $policy->uuid, $orgId, $headers);
        SendControls::sync($policy);

        // Also only when turned on, once the policy is stored.
        if ($type === OrgPolicy::TYPE_PERSONAL_OWNERSHIP && $newlyEnabled) {
            OrgCollection::createDefaultUserCollections($orgId, Membership::findByOrg($orgId), $collectionName);
        }

        return Json::response($policy->toApi());
    }

    /**
     * enforce_single_org_policy_for_org: revokes who is in another
     * organization, except owners, admins and whoever turns the policy on.
     * Invited and revoked members are checked when they try again.
     *
     * @throws ApiError
     */
    private function enforceSingleOrgPolicy(string $orgId, ManagePoliciesHeaders $headers): void
    {
        foreach (Membership::findByOrg($orgId) as $member) {
            if (! $member->typeBelow(Membership::TYPE_ADMIN) || $member->user_uuid === $headers->user->uuid
                || ! in_array($member->status, [Membership::STATUS_ACCEPTED, Membership::STATUS_CONFIRMED], true)
                || Membership::countAcceptedConfirmedOrRevokedByUser($member->user_uuid, $orgId) === 0) {
                continue;
            }

            self::logEvent(Event::ORGANIZATION_USER_REVOKED_SINGLE_ORGANIZATION_NON_COMPLIANCE, $member->uuid, $orgId, $headers);
            $member->revoke();
            $member->save();

            // Last, and failing to send it changes nothing: a broken mail server must not keep the member in.
            if ($this->config->mailEnabled()) {
                $org = Organization::findByUuid($orgId) ?? throw new \LogicException("Organization {$orgId} is missing");
                $user = User::findByUuid($member->user_uuid) ?? throw new \LogicException("User {$member->user_uuid} is missing");
                try {
                    Mail::sendSingleOrgRemovedFromOrg($user->email, $org->name);
                } catch (ApiError $error) {
                    logger()->error("Error sending the Single Organization policy removal email: {$error->debugText()}");
                }
            }
        }
    }

    /**
     * The data of a Fill Assist policy (FillAssistPolicyData): a rules URL,
     * which an enabled policy needs, with HTTPS.
     *
     * @throws ApiError
     */
    private static function checkFillAssistData(mixed $data, bool $enabled): void
    {
        $rulesUrl = self::fillAssistRulesUrl($data) ?? throw ApiError::message('Invalid data for FillAssist policy: rulesUrl has an invalid value.');
        if (! $enabled) {
            return;
        }

        // Blank after str::trim.
        if ($rulesUrl[0] === null || preg_match('/^\p{White_Space}*$/Du', $rulesUrl[0]) === 1) {
            throw ApiError::message('The RulesUrl field is required.');
        }
        $url = Url::parse($rulesUrl[0]);
        if ($url === null || ($url->getAsciiHost() ?? '') === '' || ! in_array($url->getScheme(), ['http', 'https', 'ftp'], true)) {
            throw ApiError::message('The RulesUrl field is not a valid fully-qualified http, https, or ftp URL.');
        }
        if ($url->getScheme() !== 'https') {
            throw ApiError::message('RulesUrl must use HTTPS.');
        }
    }

    /**
     * serde_json::from_value::<FillAssistPolicyData>: null is no data, an
     * object has rulesUrl (alias RulesUrl), and like any derived struct, a
     * sequence holds its one field. Null when it does not deserialize.
     *
     * @return array{?string}|null
     */
    private static function fillAssistRulesUrl(mixed $data): ?array
    {
        if ($data === null) {
            return [null];
        }
        if ($data instanceof stdClass) {
            $values = array_values(array_intersect_key(get_object_vars($data), ['rulesUrl' => true, 'RulesUrl' => true]));
        } elseif (is_array($data) && count($data) === 1) {
            $values = $data;
        } else {
            return null;
        }
        $value = $values[0] ?? null;

        return count($values) <= 1 && ($value === null || is_string($value)) ? [$value] : null;
    }

    /**
     * get_groups_data
     *
     * @throws ApiError|HttpStatus
     */
    private function groupsData(bool $details, ManagerHeadersLoose $headers, Request $request, string $orgId): Response
    {
        $orgId = $this->orgId($request, $orgId, $headers);
        $member = $headers->membership;

        // A group with access to all collections gives a user or Custom member those, but not the Admin Console.
        $fullAccess = $member->hasFullAccess()
            || (Group::enabled() && $member->atLeast(Membership::TYPE_MANAGER) && GroupUser::hasFullAccessByMember($orgId, $member->uuid));
        $allowed = $fullAccess || ($details
            ? $member->hasCustomPermission(CustomPermission::ManageUsers) || $member->hasCustomPermission(CustomPermission::ManageGroups)
            // Reports and account recovery need the names.
            : $member->hasCustomPermission(CustomPermission::AccessReports) || $member->hasCustomPermission(CustomPermission::ManageResetPassword)
                || self::mayAssignCollectionAccess($member));
        if (! $allowed) {
            if ($details) {
                throw ApiError::message("You don't have permission to call this endpoint", 403, 'User does not have access');
            }

            throw ApiError::message('Resource not found.', 404, 'User does not have access');
        }

        // Clients ask regardless of whether groups are enabled.
        $groups = Group::enabled()
            ? array_values(Group::findByOrganization($orgId)->map(static fn (Group $group): array => $details ? $group->toApiDetails() : $group->toApi())->all())
            : [];

        return Json::response(Json::sorted(['data' => $groups, 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * may_assign_collection_access: whether the member may give others access
     * to collections, and so needs to see the members and groups: by seeing or
     * creating any collection, managing the members or groups, or by the
     * manage option on a collection.
     */
    private static function mayAssignCollectionAccess(Membership $member): bool
    {
        return $member->canViewAllCollections()
            || $member->hasCustomPermission(CustomPermission::CreateNewCollections)
            || $member->hasCustomPermission(CustomPermission::ManageUsers)
            || $member->hasCustomPermission(CustomPermission::ManageGroups)
            || OrgCollection::findExplicitlyManageableByUser($member->org_uuid, $member->user_uuid) !== [];
    }

    /**
     * The owner confirms with password or OTP; saving failures panic upstream.
     *
     * @throws ApiError|HttpStatus
     */
    private function apiKey(OwnerHeaders $headers, Request $request, string $orgId, bool $rotate): Response
    {
        $orgId = Uuid::parameter($request, $orgId);
        $data = PasswordOrOtpData::fromFields(Body::json($request));
        $orgId = $this->orgId($request, $orgId, $headers);
        $data->validate($headers->user, $this->config);

        $apiKey = OrganizationApiKey::findByOrgUuid($orgId);
        try {
            if ($apiKey === null) {
                $apiKey = OrganizationApiKey::new($orgId, OrganizationApiKey::generate());
                $apiKey->save();
            } elseif ($rotate) {
                $apiKey->api_key = OrganizationApiKey::generate();
                $apiKey->revision_date = Dates::now();
                $apiKey->save();
            }
        } catch (ApiError $error) {
            throw new \LogicException($rotate ? 'Error rotating organization API Key' : 'Error creating organization API Key', previous: $error);
        }

        return Json::response(Json::sorted(['apiKey' => $apiKey->api_key, 'revisionDate' => Dates::format($apiKey->revision_date), 'object' => 'apiKey']));
    }

    /**
     * The email method instead of the removed ones; false when that fails.
     */
    private static function activatesEmail2fa(string $userUuid): bool
    {
        try {
            EmailController::findAndActivateEmail2fa($userUuid);

            return true;
        } catch (ApiError) {
            return false;
        }
    }

    /**
     * core::accept_org_invite: accepted, if the policies allow it; whoever
     * invited the member hears of it.
     *
     * @throws ApiError
     */
    public static function acceptOrgInvite(User $user, Membership $member, ?string $resetPasswordKey): void
    {
        if ($member->status !== Membership::STATUS_INVITED) {
            throw ApiError::message('User already accepted the invitation');
        }
        $member->status = Membership::STATUS_ACCEPTED;
        $member->reset_password_key = $resetPasswordKey;
        // Not upstream: a token from before would belong to another key, as in putResetPasswordEnrollment().
        $member->v2_upgrade_token = null;
        OrgPolicy::checkUserAllowed($member, 'join');
        $member->save();

        if (app(Config::class)->mailEnabled()) {
            $org = Organization::findByUuid($member->org_uuid) ?? throw ApiError::message('Organization not found.');
            // The member must be confirmed by hand now.
            Mail::sendInviteAccepted($user->email, $member->invited_by_email ?? $org->billing_email, $org->name);
        }
    }

    /**
     * Account recovery needs mail and the enabled policy, and a member with no
     * more authority than the caller.
     *
     * @throws ApiError
     */
    private function checkResetPasswordApplicableAndPermissions(string $orgId, string $memberId, ManageResetPasswordHeaders $headers): void
    {
        $this->checkResetPasswordApplicable($orgId);

        $target = Membership::findByUuidAndOrg($memberId, $orgId) ?? throw ApiError::message('Reset target user not found');
        // As in Vaultwarden 1.38.0: the first SSO login may enroll a user in an
        // organization that only invited them.
        if (! $target->hasAcceptedInvitation()) {
            throw ApiError::message('Organization user must accept the invitation for password reset functionality');
        }
        // Recovering an account also gives access to the user's other organizations, which takes more than a Custom
        // role. A pending invitation does not count, or anyone could block the recovery by inviting the user.
        if (! self::mayRecoverAccount($headers->membership, $target)
            || ($headers->membership->atype === Membership::TYPE_CUSTOM && Membership::countAcceptedConfirmedOrRevokedByUser($target->user_uuid, $orgId) > 0)) {
            throw ApiError::message("No permission to reset this user's password");
        }
    }

    /**
     * may_recover_account, as in Bitwarden: owners may recover everyone,
     * admins everyone but owners, and Custom members with Manage account
     * recovery users and those Custom members whose permissions they all have.
     */
    private static function mayRecoverAccount(Membership $caller, Membership $target): bool
    {
        return match ($caller->atype) {
            Membership::TYPE_OWNER => true,
            Membership::TYPE_ADMIN => $target->typeBelow(Membership::TYPE_OWNER),
            default => $caller->hasCustomPermission(CustomPermission::ManageResetPassword)
                && self::customMemberManages($target->atype) && $caller->hasCustomPermissionsOf($target),
        };
    }

    /**
     * @throws ApiError
     */
    private function checkResetPasswordApplicable(string $orgId): void
    {
        if (! $this->config->mailEnabled()) {
            throw ApiError::message('Password reset is not supported on an email-disabled instance.');
        }
        $policy = OrgPolicy::findByOrgAndType($orgId, OrgPolicy::TYPE_RESET_PASSWORD) ?? throw ApiError::message('Policy not found');
        if (! $policy->enabled) {
            throw ApiError::message('Reset password policy not enabled');
        }
    }

    /**
     * OrgPolicy::org_is_reset_password_auto_enroll: inactive without mail.
     */
    private function orgIsResetPasswordAutoEnroll(string $orgId): bool
    {
        if (! $this->config->mailEnabled()) {
            return false;
        }
        $policy = OrgPolicy::findByOrgAndType($orgId, OrgPolicy::TYPE_RESET_PASSWORD);
        if ($policy === null) {
            return false;
        }

        // ResetPasswordDataModel { autoEnrollEnabled (alias AutoEnrollEnabled): bool, false if missing }
        [$ok, $data] = JsonValue::decode($policy->data);
        $values = $ok && $data instanceof stdClass ? array_values(array_intersect_key(get_object_vars($data), ['autoEnrollEnabled' => true, 'AutoEnrollEnabled' => true])) : [null];
        $values = $values === [] ? [false] : $values;
        if (count($values) !== 1 || ! is_bool($values[0])) {
            logger()->error("Failed to deserialize ResetPasswordDataModel: {$policy->data}");

            return false;
        }

        return $policy->enabled && $values[0];
    }

    /**
     * The master password policy SSO_MASTER_PASSWORD_POLICY sets while SSO is
     * enabled; a disabled one otherwise.
     */
    private function defaultMasterPasswordPolicy(string $orgId): OrgPolicy
    {
        $configured = $this->config->optionalString('sso_master_password_policy');
        [$ok, $value] = $configured === null ? [false, null] : JsonValue::decode($configured);
        if ($ok && $value instanceof stdClass && $this->config->bool('sso_enabled')) {
            return OrgPolicy::new($orgId, OrgPolicy::TYPE_MASTER_PASSWORD, true, Json::encode(Json::sorted($value)));
        }

        return OrgPolicy::new($orgId, OrgPolicy::TYPE_MASTER_PASSWORD, false, 'null');
    }

    /**
     * An i32 path parameter, as Rust parses it; a bad one forwards like a bad UUID.
     *
     * @throws HttpStatus
     */
    private static function i32Parameter(Request $request, string $value): int
    {
        return CheckedInt::parseI32($value)
            ?? throw new HttpStatus(in_array($request->getMethod(), ['GET', 'HEAD'], true) ? 404 : 422, 'Path parameter is not an i32.');
    }

    /**
     * The checks every group route of admins starts with.
     *
     * @throws ApiError
     */
    private function checkGroups(string $orgId, ManageGroupsHeaders $headers): void
    {
        if ($orgId !== $headers->membership->org_uuid) {
            throw ApiError::message('Organization not found', logMessage: "Organization id's do not match");
        }
        if (! Group::enabled()) {
            throw ApiError::message('Group support is disabled');
        }
    }

    /**
     * @throws ApiError
     */
    private function deleteGroupImpl(string $orgId, string $groupId, ManageGroupsHeaders $headers): void
    {
        $this->checkGroups($orgId, $headers);
        $group = self::findGroup($groupId, $orgId);
        self::logEvent(Event::GROUP_DELETED, $group->uuid, $orgId, $headers);
        $group->deleteGroup($orgId);
    }

    /**
     * @throws ApiError
     */
    private static function findGroup(string $groupId, string $orgId): Group
    {
        return Group::findByUuidAndOrg($groupId, $orgId)
            ?? throw ApiError::message('Group not found', logMessage: 'Group uuid is invalid or does not belong to the organization');
    }

    /**
     * GroupRequest
     *
     * @return array{name: string, accessAll: ?bool, externalId: ?string, collections: list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>, users: list<string>}
     *
     * @throws HttpStatus
     */
    private static function groupRequest(Fields $body): array
    {
        return [
            'name' => $body->string('name'),
            'accessAll' => $body->optionalBool('accessAll'),
            'externalId' => $body->optionalString('externalId'),
            'collections' => array_map(self::collectionAccessData(...), $body->objectList('collections')),
            'users' => $body->stringList('users'),
        ];
    }

    /**
     * GroupRequest::validate: the collections and members must be the organization's.
     *
     * @param  array{collections: list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>, users: list<string>}  $data
     *
     * @throws ApiError
     */
    private static function validateGroupRequest(string $orgId, array $data): void
    {
        $requested = self::checkOrgCollections($orgId, $data['collections']);
        if (array_any($requested, static fn (OrgCollection $collection): bool => $collection->isDefaultUserCollection())) {
            throw ApiError::message('You cannot modify group access for collections with the type as DefaultUserCollection.');
        }

        $members = Membership::findByOrg($orgId)->pluck('uuid')->all();
        self::checkListLength($data['users'], static fn (): int => count($members), 'Invalid member', 'members');
        foreach ($data['users'] as $memberId) {
            if (! in_array($memberId, $members, true)) {
                throw ApiError::message('Invalid member', logMessage: 'Member '.EscapeDebug::of($memberId)." does not belong to organization {$orgId}!");
            }
        }
    }

    /**
     * The collections an access list names, which must be the organization's.
     *
     * @param  list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>  $accesses
     * @return array<string, OrgCollection>
     *
     * @throws ApiError
     */
    private static function checkOrgCollections(string $orgId, array $accesses): array
    {
        $collections = [];
        foreach ($accesses === [] ? [] : OrgCollection::findByOrganization($orgId) as $collection) {
            $collections[$collection->uuid] = $collection;
        }
        self::checkListLength($accesses, static fn (): int => count($collections), 'Invalid collection', 'collections');

        $named = [];
        foreach ($accesses as ['id' => $id]) {
            $named[$id] = $collections[$id]
                ?? throw ApiError::message('Invalid collection', logMessage: 'Collection '.EscapeDebug::of($id)." does not belong to organization {$orgId}!");
        }

        return $named;
    }

    /**
     * add_update_group: saves the group with its collections and members. They
     * are removed and added again row by row: a failure must not leave the
     * group half replaced.
     *
     * @param  array{collections: list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>, users: list<string>}  $data
     * @return array<string, mixed>
     *
     * @throws ApiError
     */
    private static function addUpdateGroup(Group $group, array $data, string $orgId, ManageGroupsHeaders $headers): array
    {
        Transaction::run(static function () use ($group, $data, $orgId): void {
            $group->save();
            CollectionGroup::deleteAllByGroup($group->uuid, $orgId);
            GroupUser::deleteAllByGroup($group->uuid, $orgId);

            foreach ($data['collections'] as $collection) {
                (new CollectionGroup($collection['id'], $group->uuid, $collection['readOnly'], $collection['hidePasswords'], $collection['manage']))->save($orgId);
            }
            foreach ($data['users'] as $memberId) {
                (new GroupUser($group->uuid, $memberId))->save();
            }
        });
        foreach ($data['users'] as $memberId) {
            self::logEvent(Event::ORGANIZATION_USER_UPDATED_GROUPS, $memberId, $orgId, $headers);
        }

        return $group->toApi();
    }

    /**
     * api::core::events::log_event by the member of the request.
     */
    private static function logEvent(int $type, string $sourceUuid, string $orgId, OrgHeaders $headers): void
    {
        Event::log($type, $sourceUuid, $orgId, $headers->user->uuid, $headers->device->atype, $headers->ip);
    }

    /**
     * The org id of the path must be the guard's; it is, as the guard read it from there.
     *
     * @throws ApiError|HttpStatus
     */
    private function orgId(Request $request, string $orgId, OrgHeaders $headers): string
    {
        $orgId = Uuid::parameter($request, $orgId);
        if ($orgId !== $headers->membership->org_uuid) {
            throw ApiError::message('Organization not found', logMessage: "Organization id's do not match");
        }

        return $orgId;
    }

    /**
     * @throws ApiError
     */
    private function deleteCollection(string $orgId, string $collectionId, OrgHeaders $headers): void
    {
        $collection = OrgCollection::findByUuidAndOrg($collectionId, $orgId)
            ?? throw ApiError::message('Collection not found', logMessage: 'Collection does not exist or does not belong to this organization');
        if ($collection->isDefaultUserCollection()) {
            throw ApiError::message('You cannot delete a collection with the type as DefaultUserCollection.');
        }
        self::logEvent(Event::COLLECTION_DELETED, $collection->uuid, $orgId, $headers);
        $collection->deleteCollection();
    }

    /**
     * organizations::reinvite_member_impl: the invitation goes out again by
     * mail; without mail, users with an account accept right away.
     *
     * @throws ApiError
     */
    private function reinvite(string $orgId, string $memberId, string $invitedByEmail): void
    {
        $member = Membership::findByUuidAndOrg($memberId, $orgId) ?? throw ApiError::message("The user hasn't been invited to the organization.");
        if ($member->status !== Membership::STATUS_INVITED) {
            throw ApiError::message('The user is already accepted or confirmed to the organization');
        }
        $user = User::findByUuid($member->user_uuid) ?? throw ApiError::message('User not found.');
        if (! $this->config->bool('invitations_allowed') && $user->password_hash === '') {
            throw ApiError::message('Invitations are not allowed.');
        }
        $org = Organization::findByUuid($orgId) ?? throw ApiError::message('Error looking up organization.');

        if ($this->config->mailEnabled()) {
            Mail::sendInvite($user, $orgId, $member->uuid, $org->name, $invitedByEmail);
        } elseif ($user->password_hash === '') {
            Invitation::new($user->email)->save();
        } else {
            Invitation::take($user->email);
            $member->status = Membership::STATUS_ACCEPTED;
            $member->save();
        }
    }

    /**
     * organizations::confirm_invite_impl: the member gets the organization
     * key, and its My Items if the organization data ownership policy is on.
     * As in Bitwarden, everyone who manages the members may confirm them,
     * whatever their role: the invitation decided on it.
     *
     * @throws ApiError
     */
    private function confirm(string $orgId, string $memberId, string $key, ?string $collectionName, ManageUsersHeaders $headers): void
    {
        if ($orgId !== $headers->membership->org_uuid) {
            throw ApiError::message('Organization not found', logMessage: "Organization id's do not match");
        }
        if ($key === '' || $memberId === '') {
            throw ApiError::message('Key or UserId is not set, unable to process request');
        }

        $member = Membership::findByUuidAndOrg($memberId, $orgId) ?? throw ApiError::message("The specified user isn't a member of the organization");
        if ($member->status !== Membership::STATUS_ACCEPTED) {
            throw ApiError::message('User in invalid state');
        }

        $member->status = Membership::STATUS_CONFIRMED;
        $member->akey = $key;
        OrgPolicy::checkUserAllowed($member, 'confirm');
        self::logEvent(Event::ORGANIZATION_USER_CONFIRMED, $member->uuid, $orgId, $headers);

        if ($this->config->mailEnabled()) {
            $org = Organization::findByUuid($orgId) ?? throw ApiError::message('Error looking up organization.');
            $user = User::findByUuid($member->user_uuid) ?? throw ApiError::message('Error looking up user.');
            Mail::sendInviteConfirmed($user->email, $org->name);
        }

        try {
            $member->save();
            // Only once the member is stored as confirmed: a concurrent change of the policy then either finds it
            // confirmed, or this finds the policy enabled.
            OrgCollection::createDefaultUserCollection($member, $collectionName);
        } finally {
            $user = User::findByUuid($member->user_uuid);
            if ($user !== null) {
                $this->nt->sendUserUpdate(UpdateType::SyncOrgKeys, $user, $headers->device->push_uuid);
            }
        }
    }

    /**
     * organizations::delete_member_impl
     *
     * @throws ApiError
     */
    private function removeMember(string $orgId, string $memberId, ManageUsersHeaders $headers): void
    {
        if ($orgId !== $headers->membership->org_uuid) {
            throw ApiError::message('Organization not found', logMessage: "Organization id's do not match");
        }
        $member = Membership::findByUuidAndOrg($memberId, $orgId) ?? throw ApiError::message("User to delete isn't member of the organization");
        // Leaving is a route of its own.
        if ($member->user_uuid === $headers->user->uuid) {
            throw ApiError::message('You cannot remove yourself');
        }
        self::checkRoleManageable($headers->membership, $member->atype);
        if ($member->atype === Membership::TYPE_OWNER && $member->status === Membership::STATUS_CONFIRMED
            && Membership::countConfirmedByOrgAndType($orgId, Membership::TYPE_OWNER) <= 1) {
            throw ApiError::message("Can't delete the last owner");
        }

        self::logEvent(Event::ORGANIZATION_USER_REMOVED, $member->uuid, $orgId, $headers);
        $user = User::findByUuid($member->user_uuid);
        if ($user !== null) {
            $this->nt->sendUserUpdate(UpdateType::SyncOrgKeys, $user, $headers->device->push_uuid);
        }
        // Without mail the invitation goes with the last pending membership.
        if ($user !== null && ! $this->config->mailEnabled()
            && ! Membership::findInvitedByUser($user->uuid)->contains(static fn (Membership $other): bool => $other->uuid !== $member->uuid)) {
            Invitation::take($user->email);
        }

        $member->deleteMembership();
    }

    /**
     * organizations::revoke_member_impl
     *
     * @throws ApiError
     */
    private function revoke(string $orgId, string $memberId, ManageUsersHeaders $headers): void
    {
        if ($orgId !== $headers->membership->org_uuid) {
            throw ApiError::message('Organization not found', logMessage: "Organization id's do not match");
        }
        $member = Membership::findByUuidAndOrg($memberId, $orgId) ?? throw ApiError::message('User not found in organization');
        if ($member->status <= Membership::STATUS_REVOKED) {
            throw ApiError::message('User is already revoked');
        }
        if ($member->user_uuid === $headers->user->uuid) {
            throw ApiError::message('You cannot revoke yourself');
        }
        if ($member->atype === Membership::TYPE_OWNER && $headers->membership->atype !== Membership::TYPE_OWNER) {
            throw ApiError::message('Only owners can revoke other owners');
        }
        if ($headers->membership->atype === Membership::TYPE_CUSTOM && ! self::customMemberManages($member->atype)) {
            throw ApiError::message('You can only manage Users and Custom members');
        }
        if ($member->atype === Membership::TYPE_OWNER && Membership::countConfirmedByOrgAndType($orgId, Membership::TYPE_OWNER) <= 1) {
            throw ApiError::message('Organization must have at least one confirmed owner');
        }

        $member->revoke();
        $member->save();
        self::logEvent(Event::ORGANIZATION_USER_REVOKED, $member->uuid, $orgId, $headers);
    }

    /**
     * organizations::restore_member_impl
     *
     * @throws ApiError
     */
    private function restore(string $orgId, string $memberId, ?string $collectionName, ManageUsersHeaders $headers): void
    {
        if ($orgId !== $headers->membership->org_uuid) {
            throw ApiError::message('Organization not found', logMessage: "Organization id's do not match");
        }
        $member = Membership::findByUuidAndOrg($memberId, $orgId) ?? throw ApiError::message('User not found in organization');
        if ($member->status >= Membership::STATUS_INVITED) {
            throw ApiError::message('User is already active');
        }
        if ($member->user_uuid === $headers->user->uuid) {
            throw ApiError::message('You cannot restore yourself');
        }
        if ($member->atype === Membership::TYPE_OWNER && $headers->membership->atype !== Membership::TYPE_OWNER) {
            throw ApiError::message('Only owners can restore other owners');
        }
        if ($headers->membership->atype === Membership::TYPE_CUSTOM && ! self::customMemberManages($member->atype)) {
            throw ApiError::message('You can only manage Users and Custom members');
        }

        $member->restore();
        // With the restored status.
        OrgPolicy::checkUserAllowed($member, 'restore');
        $member->save();
        self::logEvent(Event::ORGANIZATION_USER_RESTORED, $member->uuid, $orgId, $headers);
        // Only once the restore is stored, see confirm().
        OrgCollection::createDefaultUserCollection($member, $collectionName);
    }

    /**
     * custom_member_manages: with Manage users, a Custom member manages users and Custom members only.
     */
    private static function customMemberManages(int $type): bool
    {
        return $type === Membership::TYPE_USER || $type === Membership::TYPE_CUSTOM;
    }

    /**
     * check_role_manageable, as in Bitwarden: owners manage every role, admins
     * every role but owner.
     *
     * @throws ApiError
     */
    private static function checkRoleManageable(Membership $caller, int $type): void
    {
        $allowed = match ($caller->atype) {
            Membership::TYPE_OWNER => true,
            Membership::TYPE_ADMIN => $type !== Membership::TYPE_OWNER,
            Membership::TYPE_CUSTOM => self::customMemberManages($type),
            default => false,
        };
        if (! $allowed) {
            throw ApiError::message($type === Membership::TYPE_OWNER ? 'Only Owners can manage Owners' : 'You can only manage Users and Custom members');
        }
    }

    /**
     * What InviteData and EditUserData have in common.
     *
     * @return array{type: string, permissions: array<string, mixed>, collections: list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>, groups: list<string>}
     *
     * @throws HttpStatus
     */
    private static function memberData(Fields $body): array
    {
        return [
            'type' => self::rawType($body),
            'permissions' => self::permissions($body),
            'collections' => $body->value('collections') === null ? [] : array_map(self::collectionAccessData(...), $body->objectList('collections')),
            'groups' => $body->value('groups') === null ? [] : $body->stringList('groups'),
        ];
    }

    /**
     * check_member_grants: the caller only grants a role it may manage and
     * permissions it has itself, and the collections and groups are the
     * organization's.
     *
     * @param  ?Membership  $member  The edited member, null for an invitation
     * @param  array{type: string, permissions: array<string, mixed>, collections: list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>, groups: list<string>}  $data
     * @return array{int, bool, list<CustomPermission>|null, list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>} The role, whether it has access to all collections, the permissions of a Custom role, and the collections
     *
     * @throws ApiError
     */
    private static function checkMemberGrants(ManageUsersHeaders $headers, ?Membership $member, array $data): array
    {
        $caller = $headers->membership;
        $requested = Membership::typeFromString($data['type']) ?? throw ApiError::message('Invalid type');
        $permissions = $requested === Membership::TYPE_CUSTOM && Membership::customRolesEnabled() ? CustomPermission::requested($data['permissions']) : null;
        $type = Membership::requestedType($requested, $member, $permissions);
        self::checkRoleManageable($caller, $type);
        if ($caller->atype === Membership::TYPE_CUSTOM && ! array_all($permissions ?? [], $caller->hasCustomPermission(...))) {
            throw ApiError::message('Custom users can only grant the same custom permissions that they have');
        }

        // My Items are no member's to give. They are refused like the collection of another organization, except in an
        // edit, as the clients send back those the member has; it keeps its own either way.
        $named = self::checkOrgCollections($caller->org_uuid, $data['collections']);
        $collections = [];
        foreach ($data['collections'] as $collection) {
            if (! $named[$collection['id']]->isDefaultUserCollection()) {
                $collections[] = $collection;
            } elseif ($member === null) {
                throw ApiError::message('Invalid collection', logMessage: "Collection {$collection['id']} is a member's My Items");
            }
        }
        self::checkOrgGroups($caller->org_uuid, $data['groups']);

        return [$type, self::accessAll($type, $data['type'], $data['permissions']), $permissions, $collections];
    }

    /**
     * @param  list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>  $collections
     * @param  list<string>  $groups
     *
     * @throws ApiError
     */
    private static function saveMemberAccess(Membership $member, array $collections, array $groups): void
    {
        foreach ($collections as $collection) {
            CollectionUser::save($member->user_uuid, $collection['id'], $collection['readOnly'], $collection['hidePasswords'], $collection['manage']);
        }
        foreach ($groups as $group) {
            (new GroupUser($group, $member->uuid))->save();
        }
    }

    /**
     * The encrypted name for a member's My Items, which the clients send when
     * they confirm or restore one, or demote one from owner or admin.
     *
     * @throws ApiError|HttpStatus
     */
    private static function defaultUserCollectionName(Fields $body): ?string
    {
        $name = $body->optionalString('defaultUserCollectionName');
        self::checkDefaultUserCollectionName($name);

        return $name;
    }

    /**
     * check_default_user_collection_name: it cannot be renamed afterwards.
     *
     * @throws ApiError
     */
    private static function checkDefaultUserCollectionName(?string $name): void
    {
        if ($name === null) {
            return;
        }
        if (strlen($name) > 1000) {
            throw ApiError::message('The field DefaultUserCollectionName exceeds the maximum encrypted value length of 1000 characters.');
        }
        if (! EncString::isValid($name)) {
            throw ApiError::message('DefaultUserCollectionName is not a valid encrypted string.');
        }
    }

    /**
     * The organization's shared collections, without the members' My Items.
     *
     * @return list<OrgCollection>
     */
    private static function sharedCollections(string $orgId): array
    {
        return array_values(OrgCollection::findByOrganization($orgId)->reject(static fn (OrgCollection $collection): bool => $collection->isDefaultUserCollection())->all());
    }

    /**
     * FullCollectionData: name, group and member accesses, external id. The
     * clients send no name to update former My Items.
     *
     * @return array{?string, list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>, list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>, ?string}
     *
     * @throws HttpStatus
     */
    private static function fullCollectionData(Fields $body): array
    {
        return [
            $body->optionalString('name'),
            array_map(self::collectionAccessData(...), $body->objectList('groups')),
            array_map(self::collectionAccessData(...), $body->objectList('users')),
            $body->optionalString('externalId'),
        ];
    }

    /**
     * CollectionData, CollectionGroupData and CollectionMembershipData alike.
     *
     * @return array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}
     *
     * @throws HttpStatus
     */
    private static function collectionAccessData(Fields $access): array
    {
        return [
            'id' => $access->string('id'),
            'readOnly' => $access->defaultBool('readOnly'),
            'hidePasswords' => $access->defaultBool('hidePasswords'),
            'manage' => $access->defaultBool('manage'),
        ];
    }

    /**
     * FullCollectionData::validate
     *
     * @param  list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>  $groups
     * @param  list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>  $users
     *
     * @throws ApiError
     */
    private static function validateCollectionAccess(string $orgId, array $groups, array $users): void
    {
        self::validateGroups($orgId, $groups);

        $members = Membership::findByOrg($orgId)->pluck('uuid')->all();
        self::checkListLength($users, static fn (): int => count($members), 'Invalid member', 'members');
        foreach ($users as $user) {
            if (! in_array($user['id'], $members, true)) {
                throw ApiError::message('Invalid member', logMessage: 'Member '.EscapeDebug::of($user['id'])." does not belong to organization {$orgId}!");
            }
        }
    }

    /**
     * @param  list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>  $groups
     *
     * @throws ApiError
     */
    private static function validateGroups(string $orgId, array $groups): void
    {
        self::checkOrgGroups($orgId, array_column($groups, 'id'));
    }

    /**
     * @param  list<string>  $groups
     *
     * @throws ApiError
     */
    private static function checkOrgGroups(string $orgId, array $groups): void
    {
        $orgGroups = $groups === [] ? [] : self::groupIds($orgId);
        self::checkListLength($groups, static fn (): int => count($orgGroups), 'Invalid group', 'groups');
        foreach ($groups as $group) {
            if (! in_array($group, $orgGroups, true)) {
                throw ApiError::message('Invalid group', logMessage: 'Group '.EscapeDebug::of($group)." does not belong to organization {$orgId}!");
            }
        }
    }

    /**
     * Kennword: a list of an organization's collections, groups or members
     * that is longer than the organization has names one twice or one of
     * another organization, and is refused with the message for an unknown
     * one. Upstream writes an entry as often as it is sent.
     *
     * @param  list<mixed>  $list
     * @param  Closure(): int  $existing  How many the organization has
     *
     * @throws ApiError
     */
    private static function checkListLength(array $list, Closure $existing, string $message, string $what): void
    {
        if ($list !== [] && count($list) > $existing()) {
            throw ApiError::message($message, logMessage: "The request names more {$what} than the organization has");
        }
    }

    /**
     * Members with access to all need no entry.
     *
     * @param  list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>  $groups
     * @param  list<array{id: string, readOnly: bool, hidePasswords: bool, manage: bool}>  $users
     *
     * @throws ApiError
     */
    private static function saveCollectionAccess(string $orgId, string $collectionId, array $groups, array $users): void
    {
        foreach ($groups as $group) {
            (new CollectionGroup($collectionId, $group['id'], $group['readOnly'], $group['hidePasswords'], $group['manage']))->save($orgId);
        }

        foreach ($users as $user) {
            $member = Membership::findByUuidAndOrg($user['id'], $orgId) ?? throw ApiError::message('User is not part of organization');
            if (! $member->access_all) {
                CollectionUser::save($member->user_uuid, $collectionId, $user['readOnly'], $user['hidePasswords'], $user['manage']);
            }
        }
    }

    /**
     * @return array<string, int> Membership type by membership id
     */
    private static function membershipTypes(string $orgId): array
    {
        $types = [];
        foreach (Membership::findByOrg($orgId) as $member) {
            $types[$member->uuid] = $member->atype;
        }

        return $types;
    }

    /**
     * @return list<string>
     */
    private static function groupIds(string $orgId): array
    {
        return array_values(Group::findByOrganization($orgId)->map(static fn (Group $group): string => $group->uuid)->all());
    }

    /**
     * The groups' accesses to a collection; none while groups are disabled,
     * as the clients ask regardless.
     *
     * @return list<array<string, mixed>>
     */
    private static function collectionGroups(string $collectionUuid): array
    {
        return Group::enabled()
            ? array_map(static fn (CollectionGroup $access): array => $access->toApiDetailsForGroup(), CollectionGroup::findByCollection($collectionUuid))
            : [];
    }

    /**
     * The `type` of InviteData and EditUserData, as NumberOrString::into_string.
     *
     * @throws HttpStatus
     */
    private static function rawType(Fields $body): string
    {
        $type = NumberOrString::optional($body, 'type') ?? throw new HttpStatus(422, 'Missing field `type`.');

        return (string) $type;
    }

    /**
     * The custom permissions, a map that defaults to empty.
     *
     * @return array<string, mixed>
     *
     * @throws HttpStatus
     */
    private static function permissions(Fields $body): array
    {
        $permissions = $body->value('permissions');
        if ($permissions === null) {
            return [];
        }
        if (! $permissions instanceof stdClass) {
            throw new HttpStatus(422, 'Field `permissions` must be a map.');
        }

        $map = [];
        foreach (get_object_vars($permissions) as $name => $value) {
            $map[(string) $name] = $value;
        }

        return $map;
    }

    /**
     * Admins and owners have access to all. The clients show a Manager as a
     * Custom member: one whose three collection permissions are all set has
     * access to all, too.
     *
     * @param  array<string, mixed>  $permissions
     */
    private static function accessAll(int $type, string $rawType, array $permissions): bool
    {
        return Membership::typeAtLeast($type, Membership::TYPE_ADMIN)
            || ($type === Membership::TYPE_MANAGER && $rawType === '4'
                && ($permissions['editAnyCollection'] ?? null) === true
                && ($permissions['deleteAnyCollection'] ?? null) === true
                && ($permissions['createNewCollections'] ?? null) === true);
    }

    /**
     * A bool query field that defaults to false; of repeated values the first counts.
     *
     * @throws HttpStatus
     */
    private static function queryBool(Request $request, string $name): bool
    {
        $value = Query::first($request, $name);

        return match ($value === null ? null : strtolower($value)) {
            null, 'off', 'false', 'no' => false,
            '', 'on', 'true', 'yes' => true,
            default => throw new HttpStatus(404, 'Query field is not a bool.'),
        };
    }

    /**
     * An Option<bool> query field: none when missing, repeated or no bool.
     */
    private static function optionalQueryBool(Request $request, string $name): ?bool
    {
        $values = Query::values($request, $name);
        if (count($values) !== 1) {
            return null;
        }

        return match (strtolower($values[0])) {
            'off', 'false', 'no' => false,
            '', 'on', 'true', 'yes' => true,
            default => null,
        };
    }

    /**
     * A list of per-member results, each with the error it ran into.
     *
     * @param  list<string>  $ids
     * @param  callable(string): void  $action
     */
    private static function bulkResponse(array $ids, string $object, string $verb, callable $action): Response
    {
        $responses = array_map(static fn (string $id): array => self::bulkItem($id, $object, $verb, static fn () => $action($id)), $ids);

        return Json::response(Json::sorted(['data' => $responses, 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * @param  callable(): void  $action
     * @return array<string, string>
     */
    private static function bulkItem(string $id, string $object, string $verb, callable $action): array
    {
        try {
            $action();
            $error = '';
        } catch (ApiError $exception) {
            // The details only go to the log.
            logger()->warning("Unable to {$verb} member ".EscapeDebug::of($id).": {$exception->debugText()}");
            $error = $exception->userMessage();
        }

        return ['error' => $error, 'id' => $id, 'object' => $object];
    }
}
