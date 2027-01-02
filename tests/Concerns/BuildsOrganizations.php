<?php

namespace Tests\Concerns;

use App\Auth\AuthMethod;
use App\Auth\Jwt;
use App\Auth\LoginClaims;
use App\Models\Cipher;
use App\Models\CollectionCipher;
use App\Models\CollectionUser;
use App\Models\CustomPermission;
use App\Models\Device;
use App\Models\Membership;
use App\Models\Organization;
use App\Models\OrgCollection;
use App\Models\OrgPolicy;
use App\Models\User;
use App\Support\Random;
use Illuminate\Support\Facades\DB;

/**
 * Organizations with members of every role, written directly to the database.
 */
trait BuildsOrganizations
{
    /**
     * An encrypted string as the clients send for the name of My Items.
     */
    private const string ENCRYPTED_NAME = '2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

    private function organization(string $name = '2.org'): string
    {
        $org = Organization::new($name, 'billing@example.com', '2.private', 'public');
        $org->save();

        return $org->uuid;
    }

    private function user(?string $email = null): User
    {
        $user = User::new($email ?? bin2hex(random_bytes(6)).'@example.com');
        $user->setPassword('hash', 'user-key', false, null);
        $user->save();

        return $user;
    }

    /**
     * @param  list<CustomPermission>  $permissions
     */
    private function member(string $orgUuid, int $type, array $permissions = [], bool $accessAll = false, int $status = Membership::STATUS_CONFIRMED, ?User $user = null): Membership
    {
        $member = Membership::new(($user ?? $this->user())->uuid, $orgUuid, null);
        $member->setType($type);
        $member->access_all = $accessAll || Membership::typeAtLeast($type, Membership::TYPE_ADMIN);
        $member->setCustomPermissions($permissions);
        $member->status = $status;
        $member->akey = '4.key';
        $member->save();

        return $member;
    }

    /**
     * The headers of a request by the member.
     *
     * @return array<string, string>
     */
    private function as(Membership $member): array
    {
        return $this->authorization($member->user_uuid);
    }

    /**
     * @return array<string, string>
     */
    private function authorization(string $userUuid): array
    {
        $user = User::findByUuid($userUuid);
        $this->assertNotNull($user);
        $device = Device::new(Random::uuid(), $user->uuid, 'cli', 25);
        $device->save();
        $jwt = $this->app->make(Jwt::class);

        return ['Authorization' => 'Bearer '.LoginClaims::default($device, $user, AuthMethod::Password, 'cli', $jwt)->token($jwt)];
    }

    private function collection(string $orgUuid, string $name = '2.collection'): string
    {
        $collection = OrgCollection::new($orgUuid, $name, null);
        $collection->save();

        return $collection->uuid;
    }

    private function assign(Membership $member, string $collectionUuid, bool $readOnly = false, bool $hidePasswords = false, bool $manage = false): void
    {
        CollectionUser::save($member->user_uuid, $collectionUuid, $readOnly, $hidePasswords, $manage);
    }

    private function orgCipher(string $orgUuid, string ...$collectionUuids): string
    {
        $cipher = Cipher::new(2, '2.item');
        $cipher->organization_uuid = $orgUuid;
        $cipher->data = '{"type":0}';
        $cipher->save();
        foreach ($collectionUuids as $collectionUuid) {
            CollectionCipher::save($cipher->uuid, $collectionUuid);
        }

        return $cipher->uuid;
    }

    private function enablePolicy(string $orgUuid, int $type): void
    {
        OrgPolicy::new($orgUuid, $type, true, 'null')->save();
    }

    private function myItems(Membership $member): string
    {
        $this->assertSame(Membership::STATUS_CONFIRMED, $member->status);
        OrgCollection::createDefaultUserCollections($member->org_uuid, [$member], self::ENCRYPTED_NAME);

        return (string) OrgCollection::findDefaultByUserAndOrg($member->user_uuid, $member->org_uuid)?->uuid;
    }

    /**
     * @return list<string>
     */
    private function collectionsOf(string $cipherUuid): array
    {
        $ids = array_values(array_filter(DB::table('ciphers_collections')->where('cipher_uuid', $cipherUuid)->pluck('collection_uuid')->all(), is_string(...)));
        sort($ids);

        return $ids;
    }

    /**
     * @return array<string, mixed>
     */
    private function note(User|string $user, string $name = '2.note', ?string $orgUuid = null): array
    {
        return ['type' => 2, 'name' => $name, 'encryptedFor' => $user instanceof User ? $user->uuid : $user, 'secureNote' => ['type' => 0], 'organizationId' => $orgUuid];
    }
}
