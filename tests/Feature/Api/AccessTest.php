<?php

namespace Tests\Feature\Api;

use App\Models\AccessRank;
use App\Models\Cipher;
use App\Models\CollectionGroup;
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
use Tests\Concerns\BuildsOrganizations;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\TestCase;

/**
 * What the assignments of a member allow (get_access_grants in
 * src/db/models/cipher.rs), the policies about memberships, and changes that
 * are stored as a whole.
 */
class AccessTest extends TestCase
{
    use BuildsOrganizations;
    use UsesVaultwardenDatabase;

    private string $org;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000', 'ORG_GROUPS_ENABLED' => 'true', 'ORG_EVENTS_ENABLED' => 'true'];
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->useDatabase('sqlite');
        $this->org = $this->organization();
    }

    public function test_assignments_are_ranked_and_never_combined(): void
    {
        $ranked = [[true, true, false], [true, false, false], [false, true, false], [false, false, false], [true, true, true], [true, false, true], [false, true, true], [false, false, true]];
        foreach ($ranked as $rank => $access) {
            $this->assertSame($rank, AccessRank::of($access));
            $this->assertSame($access, AccessRank::highest(array_slice($ranked, 0, $rank + 1)));
            $this->assertSame($access, AccessRank::highest(array_reverse(array_slice($ranked, 0, $rank + 1))));
        }
        $this->assertNull(AccessRank::highest([]));
    }

    /**
     * Read only, hide passwords and manage of each assignment; then whether the
     * item shows its passwords, and may be edited, deleted and put into other
     * collections.
     *
     * @return iterable<string, array{list<array{bool, bool, bool}>, bool, bool, bool, bool}>
     */
    public static function assignments(): iterable
    {
        yield 'reading' => [[[true, false, false]], true, false, false, false];
        yield 'reading without passwords' => [[[true, true, false]], false, false, false, false];
        yield 'writing' => [[[false, false, false]], true, true, true, true];
        yield 'writing without passwords' => [[[false, true, false]], false, true, true, false];
        // Managing a collection read-only deletes its items, but does not edit them.
        yield 'managing read-only' => [[[true, false, true]], true, false, true, false];
        // Seen in one collection and written in another: the passwords stay hidden, as writing ranks higher.
        yield 'passwords here, writing there' => [[[true, false, false], [false, true, false]], false, true, true, false];
        yield 'writing here, managing there' => [[[false, true, false], [true, false, true]], true, true, true, true];
    }

    /**
     * @param  list<array{bool, bool, bool}>  $accesses
     */
    #[DataProvider('assignments')]
    public function test_several_assignments(array $accesses, bool $viewPassword, bool $edits, bool $deletes, bool $moves): void
    {
        foreach (['directly', 'through groups'] as $how) {
            $member = $this->member($this->org, Membership::TYPE_USER);
            $collections = [];
            foreach ($accesses as [$readOnly, $hidePasswords, $manage]) {
                $collections[] = $collection = $this->collection($this->org);
                if ($how === 'directly') {
                    $this->assign($member, $collection, $readOnly, $hidePasswords, $manage);
                } else {
                    $group = Group::new($this->org, 'G', false, null);
                    $group->save();
                    (new GroupUser($group->uuid, $member->uuid))->save();
                    (new CollectionGroup($collection, $group->uuid, $readOnly, $hidePasswords, $manage))->save($this->org);
                }
            }
            $cipher = $this->orgCipher($this->org, ...$collections);
            $headers = $this->as($member);

            foreach (["/api/ciphers/{$cipher}" => '', '/api/sync' => 'ciphers.0.'] as $path => $prefix) {
                $this->get($path, $headers)->assertJsonPath("{$prefix}viewPassword", $viewPassword)
                    ->assertJsonPath("{$prefix}edit", (AccessRank::highest($accesses)[0] ?? true) === false)->assertJsonPath("{$prefix}permissions.delete", $deletes);
            }
            $this->putJson("/api/ciphers/{$cipher}", $this->note($member->user_uuid, '2.item', $this->org), $headers)->assertStatus($edits ? 200 : 400);
            $this->putJson("/api/ciphers/{$cipher}/collections", ['collectionIds' => $collections], $headers)->assertStatus($moves ? 200 : 400);
            $this->put("/api/ciphers/{$cipher}/delete", [], $headers)->assertStatus($deletes ? 200 : 400);
            $this->put("/api/ciphers/{$cipher}/restore", [], $headers)->assertStatus($deletes ? 200 : 400);

            $this->changeVaultwardenEnvironment(['ORG_GROUPS_ENABLED' => 'false']);
            $this->get("/api/ciphers/{$cipher}", $headers)->assertStatus($how === 'directly' ? 200 : 400);
            $this->get('/api/sync', $headers)->assertJsonCount($how === 'directly' ? 1 : 0, 'ciphers')->assertJsonCount($how === 'directly' ? count($collections) : 0, 'collections');
            $this->changeVaultwardenEnvironment(['ORG_GROUPS_ENABLED' => 'true']);
        }
    }

    public function test_the_manage_option_shows_for_every_member(): void
    {
        $collection = $this->collection($this->org);
        $member = $this->member($this->org, Membership::TYPE_USER);
        $this->assign($member, $collection, readOnly: true, manage: true);
        $this->get('/api/sync', $this->as($member))->assertJsonPath('collections.0.manage', true)->assertJsonPath('collections.0.readOnly', true);
        $this->assign($member, $collection);
        $this->get('/api/sync', $this->as($member))->assertJsonPath('collections.0.manage', false);
        // Managers also manage what they write to, which who looks at their accesses is not told.
        $manager = $this->member($this->org, Membership::TYPE_MANAGER);
        $this->assign($manager, $collection);
        $this->get('/api/sync', $this->as($manager))->assertJsonPath('collections.0.manage', true);
        $this->get("/api/organizations/{$this->org}/users/{$manager->uuid}?includeCollections=true", $this->as($this->member($this->org, Membership::TYPE_OWNER)))
            ->assertJsonPath('collections.0.manage', false);
    }

    public function test_the_single_organization_policy(): void
    {
        $owner = $this->member($this->org, Membership::TYPE_OWNER);
        $other = $this->organization('2.other');
        $elsewhere = function (int $type, int $status, int $here = Membership::STATUS_CONFIRMED) use ($other): Membership {
            $member = $this->member($this->org, $type, status: $here);
            $this->member($other, Membership::TYPE_USER, status: $status, user: User::findByUuid($member->user_uuid));

            return $member;
        };
        $members = [
            [$elsewhere(Membership::TYPE_USER, Membership::STATUS_CONFIRMED), -126],
            [$elsewhere(Membership::TYPE_USER, Membership::STATUS_CONFIRMED, Membership::STATUS_ACCEPTED), -127],
            // Memberships revoked elsewhere count, pending invitations do not.
            [$elsewhere(Membership::TYPE_USER, -126), -126],
            [$elsewhere(Membership::TYPE_USER, Membership::STATUS_INVITED), 2],
            [$elsewhere(Membership::TYPE_ADMIN, Membership::STATUS_CONFIRMED), 2],
            [$elsewhere(Membership::TYPE_USER, Membership::STATUS_CONFIRMED, Membership::STATUS_INVITED), 0],
            [$this->member($this->org, Membership::TYPE_USER), 2],
        ];
        $put = fn (): TestResponse => $this->putJson("/api/organizations/{$this->org}/policies/3", ['policy' => ['enabled' => true, 'data' => null]], $this->as($owner))->assertStatus(200);
        $put();
        foreach ($members as $index => [$member, $status]) {
            $this->assertSame($status, Membership::findByUuid($member->uuid)?->status, (string) $index);
        }
        $this->assertSame(3, Event::query()->where('event_type', Event::ORGANIZATION_USER_REVOKED_SINGLE_ORGANIZATION_NON_COMPLIANCE)->count());

        // Saving the enabled policy again revokes nobody.
        Membership::query()->where('uuid', $members[0][0]->uuid)->update(['status' => Membership::STATUS_CONFIRMED]);
        $put();
        $this->assertSame(Membership::STATUS_CONFIRMED, Membership::query()->where('uuid', $members[0][0]->uuid)->value('status'));

        // A modification counts active memberships elsewhere only, a restore the revoked ones too.
        $revoked = $members[2][0]->uuid;
        $this->put("/api/organizations/{$this->org}/users/{$revoked}/restore", [], $this->as($owner))->assertStatus(400);
        Membership::query()->where('uuid', $revoked)->update(['status' => Membership::STATUS_CONFIRMED]);
        $this->putJson("/api/organizations/{$this->org}/users/{$revoked}", ['type' => 2], $this->as($owner))->assertStatus(200);
    }

    public function test_the_policy_of_another_organization_binds_admins_as_well(): void
    {
        $strict = $this->organization('2.strict');
        $this->enablePolicy($strict, OrgPolicy::TYPE_SINGLE_ORG);
        $owner = $this->member($this->org, Membership::TYPE_OWNER);
        foreach ([Membership::TYPE_USER, Membership::TYPE_ADMIN, Membership::TYPE_OWNER] as $role) {
            $member = $this->member($this->org, $role, status: Membership::STATUS_ACCEPTED);
            $this->member($strict, Membership::TYPE_USER, user: User::findByUuid($member->user_uuid));
            $this->postJson("/api/organizations/{$this->org}/users/{$member->uuid}/confirm", ['key' => '4.k'], $this->as($owner))
                ->assertStatus(400)->assertJsonPath('message', "Cannot confirm because another organization policy forbids it (membership {$member->uuid})");
        }
        // There, an admin is exempt.
        $member = $this->member($this->org, Membership::TYPE_USER, status: Membership::STATUS_ACCEPTED);
        $this->member($strict, Membership::TYPE_ADMIN, user: User::findByUuid($member->user_uuid));
        $this->postJson("/api/organizations/{$this->org}/users/{$member->uuid}/confirm", ['key' => '4.k'], $this->as($owner))->assertStatus(200);
    }

    public function test_the_two_factor_policy_only_acts_when_it_is_turned_on(): void
    {
        $owner = $this->member($this->org, Membership::TYPE_OWNER);
        $member = $this->member($this->org, Membership::TYPE_USER);
        $put = fn (): TestResponse => $this->putJson("/api/organizations/{$this->org}/policies/0", ['policy' => ['enabled' => true, 'data' => null]], $this->as($owner))->assertStatus(200);
        $put();
        $status = static fn (): mixed => Membership::query()->where('uuid', $member->uuid)->value('status');
        $this->assertSame(-126, $status());
        Membership::query()->where('uuid', $member->uuid)->update(['status' => Membership::STATUS_CONFIRMED]);
        $put();
        $this->assertSame(Membership::STATUS_CONFIRMED, $status());
    }

    public function test_policy_data_fits_the_type(): void
    {
        $owner = $this->as($this->member($this->org, Membership::TYPE_OWNER));
        $put = fn (int $type, mixed $data): TestResponse => $this->putJson("/api/organizations/{$this->org}/policies/{$type}", ['policy' => ['enabled' => false, 'data' => $data]], $owner);

        foreach ([0, 1, 3, 8] as $type) {
            foreach ([[], 'x', 5] as $data) {
                $put($type, $data)->assertStatus(400)->assertJsonPath('message', 'Invalid policy data');
            }
        }
        foreach ([['minLength' => 'x'], ['minLength' => 12.5], ['requireLower' => 1], ['minComplexity' => true]] as $data) {
            $put(1, $data)->assertStatus(400)->assertJsonPath('message', 'Invalid data for MasterPassword policy.');
        }
        $put(1, ['minComplexity' => 5, 'minLength' => 11])->assertStatus(400)->assertJsonPath('message',
            'Invalid data for MasterPassword policy: The field MinComplexity must be between 0 and 4., The field MinLength must be between 12 and 128.');
        $put(1, ['minComplexity' => 4, 'minLength' => 128, 'requireLower' => null, 'more' => 'x'])->assertStatus(200);
        foreach ([['autoEnrollEnabled' => null], ['autoEnrollEnabled' => true, 'AutoEnrollEnabled' => true]] as $data) {
            $put(8, $data)->assertStatus(400)->assertJsonPath('message', 'Invalid data for ResetPassword policy.');
        }
        $put(8, ['AutoEnrollEnabled' => true])->assertStatus(200);
        $put(7, ['disableHideEmail' => 'yes'])->assertStatus(400)->assertJsonPath('message', 'Invalid data for SendOptions policy.');
    }

    /**
     * A database error in the middle leaves everything as it was, and no client is told to sync.
     */
    public function test_changes_are_stored_as_a_whole(): void
    {
        $owner = $this->member($this->org, Membership::TYPE_OWNER);
        $member = $this->member($this->org, Membership::TYPE_USER);
        $collection = $this->collection($this->org);
        $this->assign($member, $collection, readOnly: true);
        $group = Group::new($this->org, 'Before', false, null);
        $group->save();
        (new CollectionGroup($collection, $group->uuid, true, false, false))->save($this->org);
        (new GroupUser($group->uuid, $member->uuid))->save();
        $cipher = $this->orgCipher($this->org, $collection);
        $second = $this->collection($this->org);
        DB::table('users')->update(['updated_at' => '2020-01-01 00:00:00']);
        $state = static fn (): array => array_map(static fn (string $table): array => DB::table($table)->get()->map(static fn (object $row): array => (array) $row)->all(),
            ['users', 'users_organizations', 'collections', 'users_collections', 'groups', 'groups_users', 'collections_groups', 'ciphers', 'ciphers_collections', 'folders']);
        $headers = $this->as($owner);
        $before = $state();

        foreach ([
            ['groups_users', 'PUT', "/api/organizations/{$this->org}/users/{$member->uuid}", ['type' => 1, 'groups' => [$group->uuid]]],
            ['groups_users', 'PUT', "/api/organizations/{$this->org}/groups/{$group->uuid}", ['name' => 'After', 'collections' => [], 'users' => [$member->uuid]]],
            ['users_collections', 'PUT', "/api/organizations/{$this->org}/collections/{$collection}", ['name' => '2.after', 'groups' => [], 'users' => [['id' => $member->uuid]]]],
            ['ciphers_collections', 'POST', '/api/ciphers/bulk-collections', ['organizationId' => $this->org, 'cipherIds' => [$cipher], 'collectionIds' => [$second], 'removeCollections' => false]],
            ['ciphers_collections', 'POST', '/api/ciphers/create', ['cipher' => $this->note($owner->user_uuid, '2.new', $this->org), 'collectionIds' => [$second]]],
            ['ciphers_collections', 'PUT', "/api/ciphers/{$cipher}/collections", ['collectionIds' => [$second]]],
            ['ciphers_collections', 'POST', "/api/ciphers/import-organization?organizationId={$this->org}", ['ciphers' => [$this->note($owner->user_uuid)],
                'collections' => [['name' => '2.new']], 'collectionRelationships' => [['key' => 0, 'value' => 0]], 'folders' => [['name' => '2.f']], 'folderRelationships' => []]],
        ] as [$table, $method, $path, $body]) {
            DB::statement("CREATE TRIGGER refuse BEFORE INSERT ON {$table} BEGIN SELECT RAISE(ABORT, 'refused'); END");
            $this->json($method, $path, $body, $headers)->assertStatus(400);
            DB::statement('DROP TRIGGER refuse');
            $this->assertEquals($before, $state(), "{$method} {$path}");
            $this->assertSame(0, DB::connection()->transactionLevel());
        }

        $this->putJson("/api/organizations/{$this->org}/users/{$member->uuid}", ['type' => 2, 'groups' => [$group->uuid]], $headers)->assertStatus(200);
        $this->assertNotSame('2020-01-01 00:00:00', DB::table('users')->where('uuid', $member->user_uuid)->value('updated_at'));
        $this->assertSame([1, 2], [Cipher::query()->count(), OrgCollection::query()->count()]);
    }
}
