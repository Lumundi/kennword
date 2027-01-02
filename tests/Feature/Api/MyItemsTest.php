<?php

namespace Tests\Feature\Api;

use App\Models\Cipher;
use App\Models\CollectionUser;
use App\Models\CustomPermission;
use App\Models\Event;
use App\Models\Group;
use App\Models\GroupUser;
use App\Models\Membership;
use App\Models\OrgCollection;
use App\Models\OrgPolicy;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Attributes\Parity;
use Tests\Concerns\BuildsOrganizations;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\TestCase;

/**
 * My Items, Bitwarden's default user collections: where the organization data
 * ownership policy puts the items of a member. Nobody else sees them in their
 * vault, not even with access to all collections.
 */
class MyItemsTest extends TestCase
{
    use BuildsOrganizations;
    use UsesVaultwardenDatabase;

    private string $org;

    private Membership $owner;

    private Membership $member;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000', 'EXPERIMENTAL_CUSTOM_ROLES' => 'true', 'ORG_GROUPS_ENABLED' => 'true', 'ORG_EVENTS_ENABLED' => 'true'];
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->start('sqlite');
    }

    private function start(string $driver): void
    {
        $this->useDatabase($driver);
        $this->org = $this->organization();
        $this->owner = $this->member($this->org, Membership::TYPE_OWNER);
        $this->member = $this->member($this->org, Membership::TYPE_USER);
    }

    #[DataProvider('drivers')]
    public function test_turning_the_policy_on_creates_them(string $driver): void
    {
        $this->start($driver);
        $manager = $this->member($this->org, Membership::TYPE_MANAGER);
        $custom = $this->member($this->org, Membership::TYPE_CUSTOM);
        $this->member($this->org, Membership::TYPE_ADMIN);
        $this->member($this->org, Membership::TYPE_USER, status: Membership::STATUS_ACCEPTED);
        $this->member($this->org, Membership::TYPE_USER, status: -126);
        $put = fn (bool $enabled, ?string $name): TestResponse => $this->putJson("/api/organizations/{$this->org}/policies/5",
            ['policy' => ['enabled' => $enabled, 'data' => null], 'metadata' => ['defaultUserCollectionName' => $name]], $this->as($this->owner));

        $put(true, 'My items')->assertStatus(400)->assertJsonPath('message', 'DefaultUserCollectionName is not a valid encrypted string.');
        $put(true, self::ENCRYPTED_NAME.str_repeat('x', 1000))->assertStatus(400)
            ->assertJsonPath('message', 'The field DefaultUserCollectionName exceeds the maximum encrypted value length of 1000 characters.');
        $this->assertNull(OrgPolicy::findByOrgAndType($this->org, OrgPolicy::TYPE_PERSONAL_OWNERSHIP));

        $put(true, self::ENCRYPTED_NAME)->assertStatus(200);
        $this->assertEqualsCanonicalizing([$this->member->user_uuid, $manager->user_uuid, $custom->user_uuid], OrgCollection::query()->pluck('default_user_uuid')->all());
        $mine = OrgCollection::findDefaultByUserAndOrg($this->member->user_uuid, $this->org);
        $this->assertNotNull($mine);
        $this->get('/api/collections', $this->as($this->member))->assertJsonCount(1, 'data')->assertJsonPath('data.0.type', 1)->assertJsonPath('data.0.name', self::ENCRYPTED_NAME);
        $this->get('/api/sync', $this->as($this->member))->assertJsonPath('collections.0.manage', true)->assertJsonPath('collections.0.readOnly', false);

        // Not again with an update of the enabled policy; turned on again, whoever lacks them gets them, and a lost access comes back.
        $late = $this->member($this->org, Membership::TYPE_USER);
        $put(true, self::ENCRYPTED_NAME)->assertStatus(200);
        $this->assertNull(OrgCollection::findDefaultByUserAndOrg($late->user_uuid, $this->org));
        DB::table('users_collections')->where('user_uuid', $this->member->user_uuid)->delete();
        $put(false, null)->assertStatus(200);
        $put(true, self::ENCRYPTED_NAME)->assertStatus(200);
        $this->assertNotNull(OrgCollection::findDefaultByUserAndOrg($late->user_uuid, $this->org));
        $this->assertTrue(CollectionUser::hasAccessToCollectionByUser($mine->uuid, $this->member->user_uuid));
        $this->assertSame(4, OrgCollection::query()->count());
    }

    public function test_joining_restoring_and_demoting_creates_them(): void
    {
        $users = "/api/organizations/{$this->org}/users";
        $owner = $this->as($this->owner);
        $has = fn (Membership $member): bool => OrgCollection::findDefaultByUserAndOrg($member->user_uuid, $this->org) !== null;
        $name = ['defaultUserCollectionName' => self::ENCRYPTED_NAME];

        // Without the policy, none.
        $accepted = $this->member($this->org, Membership::TYPE_USER, status: Membership::STATUS_ACCEPTED);
        $this->postJson("{$users}/{$accepted->uuid}/confirm", ['key' => '4.k', ...$name], $owner)->assertStatus(200);
        $this->assertFalse($has($accepted));

        $this->enablePolicy($this->org, OrgPolicy::TYPE_PERSONAL_OWNERSHIP);
        foreach (["{$users}/%s/confirm" => ['key' => '4.k', ...$name], "{$users}/confirm" => $name] as $path => $body) {
            $accepted = $this->member($this->org, Membership::TYPE_USER, status: Membership::STATUS_ACCEPTED);
            $body = isset($body['key']) ? $body : ['keys' => [['id' => $accepted->uuid, 'key' => '4.k']], ...$body];
            $this->postJson(sprintf($path, $accepted->uuid), ['defaultUserCollectionName' => 'plain'] + $body, $owner)->assertStatus(400);
            $this->assertSame(Membership::STATUS_ACCEPTED, Membership::findByUuid($accepted->uuid)?->status);
            $this->postJson(sprintf($path, $accepted->uuid), $body, $owner)->assertStatus(200);
            $this->assertTrue($has($accepted), $path);
        }

        foreach (["{$users}/%s/restore/vnext" => $name, "{$users}/restore" => $name, "{$users}/%s/restore" => null] as $path => $body) {
            $revoked = $this->member($this->org, Membership::TYPE_USER, status: -126);
            $this->putJson(sprintf($path, $revoked->uuid), $body === null ? [] : ['ids' => [$revoked->uuid], ...$body], $owner)->assertStatus(200);
            $this->assertSame(Membership::STATUS_CONFIRMED, Membership::findByUuid($revoked->uuid)?->status);
            $this->assertSame($body !== null, $has($revoked), $path);
        }

        $admin = $this->member($this->org, Membership::TYPE_ADMIN);
        $this->putJson("{$users}/{$admin->uuid}", ['type' => 2, ...$name], $owner)->assertStatus(200);
        $this->assertTrue($has($admin));
        // A mere edit creates none.
        $this->putJson("{$users}/{$this->member->uuid}", ['type' => 2, ...$name], $owner)->assertStatus(200);
        $this->assertFalse($has($this->member));
    }

    public function test_nobody_else_sees_them_in_their_vault(): void
    {
        $mine = $this->myItems($this->member);
        $cipher = $this->orgCipher($this->org, $mine);
        $group = Group::new($this->org, 'All', true, null);
        $group->save();
        $inGroup = $this->member($this->org, Membership::TYPE_USER);
        (new GroupUser($group->uuid, $inGroup->uuid))->save();
        $others = [
            'owner' => $this->owner,
            'admin' => $this->member($this->org, Membership::TYPE_ADMIN),
            'manager with access to all' => $this->member($this->org, Membership::TYPE_MANAGER, accessAll: true),
            'user with access to all' => $this->member($this->org, Membership::TYPE_USER, accessAll: true),
            'user in a group with access to all' => $inGroup,
            'custom who edits any' => $this->member($this->org, Membership::TYPE_CUSTOM, [CustomPermission::EditAnyCollection]),
        ];

        foreach ($others as $who => $other) {
            $headers = $this->as($other);
            $sync = $this->get('/api/sync', $headers)->assertStatus(200);
            $this->assertSame([[], []], [$sync->json('ciphers'), $sync->json('collections')], $who);
            $this->get('/api/collections', $headers)->assertJsonCount(0, 'data');
            $this->get("/api/ciphers/{$cipher}", $headers)->assertStatus(400);
            $this->putJson("/api/ciphers/{$cipher}", $this->note($other->user_uuid, '2.x', $this->org), $headers)->assertStatus(400);
            $this->delete("/api/ciphers/{$cipher}", [], $headers)->assertStatus(400);
            // Nor can they put anything in.
            $this->postJson('/api/ciphers/create', ['cipher' => $this->note($other->user_uuid, '2.x', $this->org), 'collectionIds' => [$mine]], $headers)->assertStatus(400);
            $this->postJson('/api/ciphers/admin', ['cipher' => $this->note($other->user_uuid, '2.x', $this->org), 'collectionIds' => [$mine]], $headers)->assertStatus(400);
        }
        $this->assertSame(1, Cipher::query()->count());

        $this->get("/api/ciphers/{$cipher}", $this->as($this->member))->assertStatus(200)->assertJsonPath('edit', true)->assertJsonPath('collectionIds', [$mine]);
        $this->get('/api/sync', $this->as($this->member))->assertJsonCount(1, 'ciphers');

        // With a shared collection as well, everybody who reaches that one sees the item.
        $shared = $this->collection($this->org);
        DB::table('ciphers_collections')->insert(['cipher_uuid' => $cipher, 'collection_uuid' => $shared]);
        $this->get("/api/ciphers/{$cipher}", $this->as($this->owner))->assertStatus(200)->assertJsonPath('collectionIds', [$shared]);
    }

    public function test_the_admin_console(): void
    {
        $mine = $this->myItems($this->member);
        $shared = $this->collection($this->org);
        $cipher = $this->orgCipher($this->org, $mine);
        $both = $this->orgCipher($this->org, $mine, $shared);
        $owner = $this->as($this->owner);
        $path = "/api/organizations/{$this->org}";

        // The lists leave them out, unless a report asks for them.
        $this->get("{$path}/collections", $owner)->assertJsonCount(1, 'data')->assertJsonPath('data.0.id', $shared);
        $this->get("{$path}/collections/details", $owner)->assertJsonCount(1, 'data')->assertJsonPath('data.0.id', $shared);
        $this->get("{$path}/export", $owner)->assertJsonCount(1, 'collections')->assertJsonCount(1, 'ciphers')->assertJsonPath('ciphers.0.collectionIds', [$shared]);
        $details = "/api/ciphers/organization-details?organizationId={$this->org}";
        $this->get($details, $owner)->assertJsonCount(1, 'data')->assertJsonPath('data.0.id', $both)->assertJsonPath('data.0.collectionIds', [$shared]);
        $all = array_column((array) $this->get("{$details}&includeMemberItems=true", $owner)->assertJsonCount(2, 'data')->json('data'), 'collectionIds', 'id');
        $this->assertSame([[$mine], [$shared, $mine]], [$all[$cipher], $all[$both]]);
        $this->get("{$details}&includeMemberItems=perhaps", $owner)->assertStatus(404);
        $this->get("{$path}/users/{$this->member->uuid}?includeCollections=true", $owner)->assertJsonPath('collections', []);

        // The administrative routes open an item, but do not share it.
        $this->get("/api/ciphers/{$cipher}/admin", $owner)->assertStatus(200)->assertJsonPath('collectionIds', [$mine]);
        $this->putJson("/api/ciphers/{$cipher}/collections-admin", ['collectionIds' => [$shared]], $owner)->assertStatus(404);
        $this->postJson('/api/ciphers/bulk-collections', ['organizationId' => $this->org, 'cipherIds' => [$cipher], 'collectionIds' => [$shared], 'removeCollections' => false], $owner)
            ->assertStatus(404);
        $this->assertSame([$mine], $this->collectionsOf($cipher));
        // Leaving My Items out of the collections does not take the item away.
        $this->putJson("/api/ciphers/{$both}/collections-admin", ['collectionIds' => []], $owner)->assertStatus(200);
        $this->assertSame([$mine], $this->collectionsOf($both));

        // They are neither edited, deleted nor given to others.
        $access = ['name' => '2.x', 'groups' => [], 'users' => []];
        $give = [['id' => $mine, 'manage' => true]];
        $target = $this->member($this->org, Membership::TYPE_USER);
        foreach ([
            ['PUT', "{$path}/collections/{$mine}", $access, 'You cannot edit a collection with the type as DefaultUserCollection.'],
            ['DELETE', "{$path}/collections/{$mine}", [], 'You cannot delete a collection with the type as DefaultUserCollection.'],
            ['DELETE', "{$path}/collections", ['ids' => [$shared, $mine]], 'You cannot delete collections with the type as DefaultUserCollection.'],
            ['POST', "{$path}/collections/bulk-access", ['collectionIds' => [$shared, $mine], 'groups' => [], 'users' => []], 'You cannot add access to collections with the type as DefaultUserCollection.'],
            ['POST', "{$path}/groups", ['name' => 'G', 'collections' => $give, 'users' => []], 'You cannot modify group access for collections with the type as DefaultUserCollection.'],
            ['POST', "{$path}/users/invite", ['emails' => ['new@example.com'], 'groups' => [], 'type' => 2, 'collections' => $give], 'Invalid collection'],
        ] as [$method, $route, $body, $message]) {
            $this->json($method, $route, $body, $owner)->assertStatus(400)->assertJsonPath('message', $message);
        }
        $this->assertNotNull(OrgCollection::findByUuid($shared));
        // An edit ignores them: the target gets no access, the member keeps its own.
        $this->putJson("{$path}/users/{$target->uuid}", ['type' => 2, 'collections' => $give], $owner)->assertStatus(200);
        $this->putJson("{$path}/users/{$this->member->uuid}", ['type' => 2, 'collections' => []], $owner)->assertStatus(200);
        $this->assertSame([$this->member->user_uuid], DB::table('users_collections')->where('collection_uuid', $mine)->pluck('user_uuid')->all());

        // A purge keeps what is in them.
        $loose = $this->orgCipher($this->org, $shared);
        DB::table('ciphers_collections')->insert(['cipher_uuid' => $both, 'collection_uuid' => $shared]);
        $this->postJson("/api/ciphers/purge?organizationId={$this->org}", ['masterPasswordHash' => 'hash'], $owner)->assertStatus(200);
        $this->assertNull(Cipher::findByUuid($loose));
        $this->assertSame([[$mine], [$mine]], [$this->collectionsOf($cipher), $this->collectionsOf($both)]);
    }

    #[Parity('route:PUT /api/ciphers/{cipher_id}/shared-folders')]
    #[Parity('route:PUT /api/ciphers/{cipher_id}/shared-folders_v2')]
    #[Parity('route:POST /api/ciphers/bulk-shared-folders')]
    public function test_moving_items_in_and_out(): void
    {
        $mine = $this->myItems($this->member);
        $shared = $this->collection($this->org);
        $this->assign($this->member, $shared);
        $headers = $this->as($this->member);
        $bulk = fn (string $cipher, string $collection): TestResponse => $this->postJson('/api/ciphers/bulk-shared-folders',
            ['organizationId' => $this->org, 'cipherIds' => [$cipher], 'sharedFolderIds' => [$collection], 'removeSharedFolders' => false], $headers);

        // A personal item moves in, and from there into a shared collection, but not back.
        $personal = Cipher::new(2, '2.mine');
        $personal->user_uuid = $this->member->user_uuid;
        $personal->save();
        $this->putJson("/api/ciphers/{$personal->uuid}/share", ['cipher' => $this->note($this->member->user_uuid, '2.mine', $this->org), 'collectionIds' => [$mine]], $headers)
            ->assertStatus(200)->assertJsonPath('collectionIds', [$mine]);
        $this->putJson("/api/ciphers/{$personal->uuid}/shared-folders_v2", ['sharedFolderIds' => [$shared]], $headers)->assertStatus(200)
            ->assertJsonPath('unavailable', false)->assertJsonPath('cipher.sharedFolderIds', [$shared])->assertJsonPath('cipher.collectionIds', [$shared]);
        $message = 'The cipher(s) cannot be assigned to a default collection when only assigned to non-default collections.';
        $this->putJson("/api/ciphers/{$personal->uuid}/shared-folders", ['sharedFolderIds' => [$mine, $shared]], $headers)->assertStatus(400)->assertJsonPath('message', $message);
        $bulk($personal->uuid, $mine)->assertStatus(400)->assertJsonPath('message', $message);
        $this->assertSame([$shared], $this->collectionsOf($personal->uuid));

        // The last own collection gone, the item is out of reach.
        $readOnly = $this->collection($this->org);
        $both = $this->orgCipher($this->org, $shared);
        $this->putJson("/api/ciphers/{$both}/collections_v2", ['collectionIds' => []], $headers)->assertStatus(200)->assertJsonPath('unavailable', true)->assertJsonPath('cipher', null);
        $this->assertSame([], $this->collectionsOf($both));
        $other = $this->orgCipher($this->org, $shared);
        $this->putJson("/api/ciphers/{$other}/collections", ['collectionIds' => []], $headers)
            ->assertStatus(400)->assertJsonPath('message', 'The cipher is no longer accessible after changing its collections');

        // Another member's are out of the question, also for bulk changes.
        $theirs = $this->myItems($this->member($this->org, Membership::TYPE_USER));
        $item = $this->orgCipher($this->org, $shared);
        $bulk($item, $theirs)->assertStatus(404);
        $this->putJson("/api/ciphers/{$item}/collections", ['collectionIds' => [$shared, $theirs]], $headers)->assertStatus(400);
        $this->assertSame([$shared], $this->collectionsOf($item));
        $this->assertNotSame($readOnly, $mine);
    }

    #[DataProvider('drivers')]
    public function test_they_stay_as_a_shared_collection_when_the_member_leaves(string $driver): void
    {
        $this->start($driver);
        $email = User::findByUuid($this->member->user_uuid)?->email;
        $mine = $this->myItems($this->member);
        $cipher = $this->orgCipher($this->org, $mine);
        $elsewhere = $this->member($this->organization('2.other'), Membership::TYPE_USER, user: User::findByUuid($this->member->user_uuid));
        $kept = $this->myItems($elsewhere);

        $this->delete("/api/organizations/{$this->org}/users/{$this->member->uuid}", [], $this->as($this->owner))->assertStatus(200);
        $this->get("/api/organizations/{$this->org}/collections", $this->as($this->owner))->assertJsonCount(1, 'data')
            ->assertJsonPath('data.0.type', 0)->assertJsonPath('data.0.defaultUserCollectionEmail', $email);
        $this->get("/api/ciphers/{$cipher}", $this->as($this->owner))->assertStatus(200)->assertJsonPath('collectionIds', [$mine]);
        $this->assertSame([$kept], DB::table('users_collections')->pluck('collection_uuid')->all());

        // It keeps its name, as the clients show the email address and send none.
        $this->putJson("/api/organizations/{$this->org}/collections/{$mine}", ['name' => '2.x', 'groups' => [], 'users' => []], $this->as($this->owner))->assertStatus(200);
        $this->assertSame(self::ENCRYPTED_NAME, OrgCollection::findByUuid($mine)?->name);

        // Deleting the account does the same in every organization.
        User::findByUuid($elsewhere->user_uuid)?->deleteUser();
        $this->assertSame([null, $email], [OrgCollection::findByUuid($kept)?->default_user_uuid, OrgCollection::findByUuid($kept)?->default_user_collection_email]);
    }

    #[Parity('route:PUT /api/organizations/{org_id}/users/revoke-self')]
    public function test_a_member_may_revoke_itself_instead(): void
    {
        $path = "/api/organizations/{$this->org}/users/revoke-self";
        $message = 'User is not eligible for self-revocation. The organization data ownership policy must be enabled and the user must be a confirmed member.';
        $this->put($path, [], $this->as($this->member))->assertStatus(400)->assertJsonPath('message', $message);

        $this->enablePolicy($this->org, OrgPolicy::TYPE_PERSONAL_OWNERSHIP);
        foreach ([$this->owner, $this->member($this->org, Membership::TYPE_ADMIN), $this->member($this->org, Membership::TYPE_USER, status: Membership::STATUS_ACCEPTED)] as $exempt) {
            $this->put($path, [], $this->as($exempt))->assertStatus(400)->assertJsonPath('message', $message);
        }
        $this->put($path, [], $this->as($this->member($this->organization('2.other'), Membership::TYPE_USER)))->assertStatus(401);

        $this->put($path, [], $this->as($this->member))->assertStatus(200);
        $this->assertSame(-126, Membership::findByUuid($this->member->uuid)?->status);
        $this->assertSame(1, Event::query()->where('event_type', 1518)->where('org_user_uuid', $this->member->uuid)->count());
        $this->put($path, [], $this->as($this->member))->assertStatus(401);
    }
}
