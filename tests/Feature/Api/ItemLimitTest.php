<?php

namespace Tests\Feature\Api;

use App\Auth\AuthMethod;
use App\Auth\Jwt;
use App\Auth\LoginClaims;
use App\Models\Cipher;
use App\Models\Device;
use App\Models\Folder;
use App\Models\Group;
use App\Models\Membership;
use App\Models\OrgCollection;
use App\Models\User;
use App\Support\Random;
use Closure;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use Symfony\Component\HttpFoundation\Response;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\TestCase;

/**
 * Imports and bulk actions carry at most as many items as Bitwarden's servers
 * take (ImportCiphersController, CiphersController), unless the settings of
 * Kennword's (IMPORT_ITEM_LIMIT, ORG_IMPORT_ITEM_LIMIT, BULK_ITEM_LIMIT) say otherwise.
 */
class ItemLimitTest extends TestCase
{
    use UsesVaultwardenDatabase;

    private const string TOO_MUCH = 'You cannot import this much data at once.';

    /**
     * @var array<string, string>
     */
    private array $auth;

    private User $user;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000', 'ORG_GROUPS_ENABLED' => 'true'];
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->useDatabase('sqlite');

        $this->user = User::new('limits@example.com');
        $this->user->save();
        $device = Device::new(Random::uuid(), $this->user->uuid, 'cli', 25);
        $device->save();
        $jwt = $this->app->make(Jwt::class);
        $this->auth = ['Authorization' => 'Bearer '.LoginClaims::default($device, $this->user, AuthMethod::Password, 'cli', $jwt)->token($jwt)];
    }

    public function test_a_personal_import_is_limited(): void
    {
        // tests/Unit/Support/ItemLimitsTest checks Bitwarden's numbers; these requests stay small.
        $this->import(folders: 2001)->assertStatus(400)->assertJsonPath('message', self::TOO_MUCH);
        $this->assertSame(0, Folder::query()->count());

        config(['vaultwarden.item_limits.import' => '3']);
        $this->import(ciphers: 4)->assertStatus(400)->assertJsonPath('message', self::TOO_MUCH);
        $this->import(relationships: 4)->assertStatus(400)->assertJsonPath('message', self::TOO_MUCH);
        $this->assertSame(0, Cipher::query()->count());
        // Folder assignments of ciphers that are not there are ignored.
        $this->import(ciphers: 3, folders: 2, relationships: 3)->assertStatus(200);
        $this->assertSame(3, Cipher::query()->count());

        config(['vaultwarden.item_limits.import' => '0']);
        $this->import(ciphers: 4, relationships: 4)->assertStatus(200);
        $this->assertSame(7, Cipher::query()->count());
    }

    public function test_bulk_actions_take_as_many_items_as_bitwardens_by_default(): void
    {
        $ids = array_map(static fn (): string => Random::uuid(), range(1, 501));
        $hardDelete = 'You can only delete up to 500 items at a time. Consider using the "Purge Vault" option instead.';

        foreach ([
            ['DELETE', '/api/ciphers', $hardDelete],
            ['POST', '/api/ciphers/delete', $hardDelete],
            ['DELETE', '/api/ciphers/admin', $hardDelete],
            ['POST', '/api/ciphers/delete-admin', $hardDelete],
            ['PUT', '/api/ciphers/delete', 'You can only delete up to 500 items at a time.'],
            ['PUT', '/api/ciphers/delete-admin', 'You can only delete up to 500 items at a time.'],
            ['PUT', '/api/ciphers/restore', 'You can only restore up to 500 items at a time.'],
            ['PUT', '/api/ciphers/restore-admin', 'You can only restore up to 500 items at a time.'],
            ['POST', '/api/ciphers/move', 'You can only move up to 500 items at a time.'],
            ['PUT', '/api/ciphers/move', 'You can only move up to 500 items at a time.'],
            ['PUT', '/api/ciphers/archive', 'You can only archive up to 500 items at a time.'],
            ['PUT', '/api/ciphers/unarchive', 'You can only unarchive up to 500 items at a time.'],
        ] as [$method, $path, $message]) {
            $this->json($method, $path, ['ids' => $ids], $this->auth)->assertStatus(400)->assertJsonPath('message', $message);
            // One fewer passes the limit and fails at the first unknown cipher.
            $this->assertNotSame($message, $this->json($method, $path, ['ids' => array_slice($ids, 1)], $this->auth)->json('message'), "{$method} {$path}");
        }

        $this->putJson('/api/ciphers/share', $this->share($ids), $this->auth)
            ->assertStatus(400)->assertJsonPath('message', 'You can only share up to 500 items at a time.');
        $this->putJson('/api/ciphers/share', $this->share(array_slice($ids, 1)), $this->auth)
            ->assertStatus(400)->assertJsonPath('message', 'Trying to share ciphers that you do not own.');
    }

    public function test_the_bulk_limit_can_be_set(): void
    {
        $first = $this->create('2.first');
        $second = $this->create('2.second');
        $third = $this->create('2.third');

        config(['vaultwarden.item_limits.bulk' => '2']);
        $this->putJson('/api/ciphers/delete', ['ids' => [$first, $second, $third]], $this->auth)
            ->assertStatus(400)->assertJsonPath('message', 'You can only delete up to 2 items at a time.');
        $this->assertSame(0, Cipher::query()->whereNotNull('deleted_at')->count());
        // Bitwarden counts the ids as sent.
        $this->putJson('/api/ciphers/delete', ['ids' => [$first, $second, $second]], $this->auth)
            ->assertStatus(400)->assertJsonPath('message', 'You can only delete up to 2 items at a time.');
        $this->putJson('/api/ciphers/delete', ['ids' => [$first, $second]], $this->auth)->assertStatus(200);
        $this->assertSame(2, Cipher::query()->whereNotNull('deleted_at')->count());

        config(['vaultwarden.item_limits.bulk' => '0']);
        $this->putJson('/api/ciphers/restore', ['ids' => [$first, $second, $third]], $this->auth)->assertStatus(200)->assertJsonCount(3, 'data');

        // Like Vaultwarden's settings, a value that is no number counts as unset.
        config(['vaultwarden.item_limits.bulk' => 'many']);
        $ids = array_map(static fn (): string => Random::uuid(), range(1, 501));
        $this->putJson('/api/ciphers/restore', ['ids' => $ids], $this->auth)
            ->assertStatus(400)->assertJsonPath('message', 'You can only restore up to 500 items at a time.');
    }

    public function test_lists_of_collections_take_the_bulk_limit(): void
    {
        $org = $this->organization();
        $personal = $this->create('2.personal');
        $inOrg = [...$this->cipher('2.shared'), 'organizationId' => $org];
        $ids = static fn (int $count): array => array_map(static fn (): string => Random::uuid(), range(1, $count));

        foreach ([
            // Ciphers into collections of the organization.
            ['POST', '/api/ciphers/bulk-collections', static fn (int $n): array => ['organizationId' => $org, 'cipherIds' => $ids($n), 'collectionIds' => [],
                'removeCollections' => false], 'You can only select up to %d items at a time.'],
            ['POST', '/api/ciphers/bulk-collections', static fn (int $n): array => ['organizationId' => $org, 'cipherIds' => [], 'collectionIds' => $ids($n),
                'removeCollections' => true], 'You can only select up to %d collections at a time.'],
            ['POST', '/api/ciphers/create', static fn (int $n): array => ['cipher' => $inOrg, 'collectionIds' => $ids($n)],
                'You can only select up to %d collections at a time.'],
            ['PUT', "/api/ciphers/{$personal}/share", static fn (int $n): array => ['cipher' => $inOrg, 'collectionIds' => $ids($n)],
                'You can only select up to %d collections at a time.'],
            ['PUT', '/api/ciphers/share', static fn (int $n): array => ['ciphers' => [[...$inOrg, 'id' => $personal]], 'collectionIds' => $ids($n)],
                'You can only select up to %d collections at a time.'],
            // Collections of the organization.
            ['DELETE', "/api/organizations/{$org}/collections", static fn (int $n): array => ['ids' => $ids($n)],
                'You can only delete up to %d collections at a time.'],
            ['POST', "/api/organizations/{$org}/collections/bulk-access", static fn (int $n): array => ['collectionIds' => $ids($n), 'groups' => [], 'users' => []],
                'You can only select up to %d collections at a time.'],
        ] as [$method, $path, $body, $message]) {
            $this->assertLimited($method, $path, $body, $message);
        }
        // Nothing was linked or created on the way.
        $this->assertSame(1, Cipher::query()->count());
        $this->assertSame(1, OrgCollection::findByOrganization($org)->count());
    }

    public function test_bulk_actions_on_members_take_the_bulk_limit(): void
    {
        $org = $this->organization();
        $ids = static fn (int $count): array => array_map(static fn (): string => Random::uuid(), range(1, $count));

        foreach ([
            ['PUT', "/api/organizations/{$org}/users/revoke", 'revoke'],
            ['PUT', "/api/organizations/{$org}/users/restore", 'restore'],
            ['DELETE', "/api/organizations/{$org}/users", 'remove'],
            ['POST', "/api/organizations/{$org}/users/reinvite", 'reinvite'],
            ['POST', "/api/organizations/{$org}/users/public-keys", 'fetch the keys of'],
        ] as [$method, $path, $action]) {
            $this->assertLimited($method, $path, static fn (int $n): array => ['ids' => $ids($n)], "You can only {$action} up to %d members at a time.");
        }
        $this->assertLimited('POST', "/api/organizations/{$org}/users/confirm",
            static fn (int $n): array => ['keys' => array_map(static fn (string $id): array => ['id' => $id, 'key' => '4.key'], $ids($n))],
            'You can only confirm up to %d members at a time.');
        $this->assertSame(1, Membership::query()->where('org_uuid', $org)->count());
    }

    public function test_an_invitation_takes_as_many_addresses_as_bitwardens(): void
    {
        $org = $this->organization();
        $invite = fn (int $count, int $from = 0): TestResponse => $this->postJson("/api/organizations/{$org}/users/invite", [
            'emails' => array_map(static fn (int $i): string => "invited{$i}@example.com", range($from + 1, $from + $count)),
            'groups' => [], 'type' => 2, 'accessAll' => false, 'collections' => []], $this->auth);
        $message = 'You can only submit up to 20 emails at a time.';

        $invite(21)->assertStatus(400)->assertJsonPath('message', $message);
        // As many queries for 21 addresses as for 210: none of them was looked up.
        $queries = $this->queries(static fn () => $invite(21));
        $this->assertGreaterThan(0, $queries);
        $this->assertSame($queries, $this->queries(static fn () => $invite(210)));
        $this->assertSame(1, Membership::query()->where('org_uuid', $org)->count());
        $invite(20)->assertStatus(200);
        $this->assertSame(21, Membership::query()->where('org_uuid', $org)->count());

        // The bulk limit does not change it, lifting it lifts this one too.
        config(['vaultwarden.item_limits.bulk' => '1000']);
        $invite(21, 100)->assertStatus(400)->assertJsonPath('message', $message);
        config(['vaultwarden.item_limits.bulk' => '0']);
        $invite(21, 100)->assertStatus(200);
        $this->assertSame(42, Membership::query()->where('org_uuid', $org)->count());
    }

    public function test_lists_of_access_name_no_more_than_the_organization_has(): void
    {
        $org = $this->organization();
        $collection = (string) OrgCollection::findByOrganization($org)->first()?->uuid;
        $owner = (string) Membership::findByUserAndOrg($this->user->uuid, $org)?->uuid;
        $group = $this->postJson("/api/organizations/{$org}/groups", ['name' => '2.group', 'accessAll' => false, 'collections' => [], 'users' => []], $this->auth)
            ->assertStatus(200)->json('id');
        $this->assertIsString($group);
        $invited = 0;
        $invite = fn (array $fields = []): TestResponse => $this->postJson("/api/organizations/{$org}/users/invite",
            ['emails' => ['invited'.++$invited.'@example.com'], 'groups' => [], 'type' => 2, 'collections' => [], ...$fields], $this->auth);
        $invite()->assertStatus(200);
        $member = (string) Membership::query()->where('org_uuid', $org)->where('uuid', '!=', $owner)->first()?->uuid;
        // Each id as often as asked.
        $access = static fn (string $id, int $count): array => array_fill(0, $count, ['id' => $id, 'readOnly' => false, 'hidePasswords' => false, 'manage' => false]);
        $members = static fn (int $count): array => array_slice([...array_fill(0, max(0, $count - 1), $member), $owner], 0, $count);
        $collections = static fn (): int => OrgCollection::countByOrg($org);
        $groups = static fn (): int => Group::countByOrg($org);
        $memberships = static fn (): int => Membership::countByOrg($org);

        foreach ([
            ['PUT', "/api/organizations/{$org}/users/{$member}", static fn (int $n): array => ['type' => 2, 'collections' => $access($collection, $n), 'groups' => []],
                $collections, 'Collection not found in Organization'],
            ['PUT', "/api/organizations/{$org}/users/{$member}", static fn (int $n): array => ['type' => 2, 'collections' => [], 'groups' => array_fill(0, $n, $group)],
                $groups, 'Group not found in Organization'],
            ['PUT', "/api/organizations/{$org}/groups/{$group}", static fn (int $n): array => ['name' => '2.group', 'accessAll' => false, 'collections' => $access($collection, $n),
                'users' => []], $collections, 'Invalid collection'],
            ['PUT', "/api/organizations/{$org}/groups/{$group}", static fn (int $n): array => ['name' => '2.group', 'accessAll' => false, 'collections' => [],
                'users' => $members($n)], $memberships, 'Invalid member'],
            ['POST', "/api/organizations/{$org}/groups", static fn (int $n): array => ['name' => '2.more', 'accessAll' => false, 'collections' => $access($collection, $n),
                'users' => []], $collections, 'Invalid collection'],
            ['POST', "/api/organizations/{$org}/groups", static fn (int $n): array => ['name' => '2.more', 'accessAll' => false, 'collections' => [],
                'users' => $members($n)], $memberships, 'Invalid member'],
            ['PUT', "/api/organizations/{$org}/collections/{$collection}", static fn (int $n): array => ['name' => '2.first', 'groups' => $access($group, $n), 'users' => []],
                $groups, 'Invalid group'],
            ['PUT', "/api/organizations/{$org}/collections/{$collection}", static fn (int $n): array => ['name' => '2.first', 'groups' => [], 'users' => $access($owner, $n)],
                $memberships, 'Invalid member'],
            ['POST', "/api/organizations/{$org}/collections/bulk-access", static fn (int $n): array => ['collectionIds' => [$collection], 'groups' => $access($group, $n),
                'users' => []], $groups, 'Invalid group'],
            ['POST', "/api/organizations/{$org}/collections/bulk-access", static fn (int $n): array => ['collectionIds' => [$collection], 'groups' => [],
                'users' => $access($owner, $n)], $memberships, 'User is not part of organization'],
            ['POST', "/api/organizations/{$org}/collections", static fn (int $n): array => ['name' => '2.more', 'groups' => $access($group, $n), 'users' => []],
                $groups, 'Invalid group'],
            ['POST', "/api/organizations/{$org}/collections", static fn (int $n): array => ['name' => '2.more', 'groups' => [], 'users' => $access($owner, $n)],
                $memberships, 'Invalid member'],
        ] as [$method, $path, $body, $existing, $message]) {
            $this->assertNoLongerThanTheOrganization(fn (int $n): TestResponse => $this->json($method, $path, $body($n), $this->auth), $existing, $message, "{$method} {$path}");
        }
        $this->assertNoLongerThanTheOrganization(static fn (int $n): TestResponse => $invite(['collections' => $access($collection, $n)]), $collections, 'Invalid collection', 'invite');
        $this->assertNoLongerThanTheOrganization(static fn (int $n): TestResponse => $invite(['groups' => array_fill(0, $n, $group)]), $groups, 'Invalid group', 'invite');
    }

    public function test_an_organization_import_is_limited(): void
    {
        $org = $this->organization();
        $import = fn (int $ciphers = 0, int $collections = 0, int $relationships = 0, int $folders = 0, int $folderRelationships = 0): TestResponse => $this->postJson(
            "/api/ciphers/import-organization?organizationId={$org}", [
                'ciphers' => array_map(fn (int $i): array => [...$this->cipher("2.item{$i}"), 'organizationId' => $org], $ciphers > 0 ? range(1, $ciphers) : []),
                'collections' => array_map(static fn (int $i): array => ['name' => "2.collection{$i}"], $collections > 0 ? range(1, $collections) : []),
                'collectionRelationships' => self::relations($relationships),
                // Upstream reads no folders here.
                'folders' => array_map(static fn (int $i): array => ['name' => "2.folder{$i}"], $folders > 0 ? range(1, $folders) : []),
                'folderRelationships' => self::relations($folderRelationships),
            ], $this->auth);

        $import(collections: 2001)->assertStatus(400)->assertJsonPath('message', self::TOO_MUCH);
        $import(folders: 2001)->assertStatus(400)->assertJsonPath('message', self::TOO_MUCH);
        $this->assertSame(1, OrgCollection::findByOrganization($org)->count());

        config(['vaultwarden.item_limits.org_import' => '2']);
        $import(ciphers: 3)->assertStatus(400)->assertJsonPath('message', self::TOO_MUCH);
        // Twice as many assignments as items.
        $import(ciphers: 2, collections: 2, relationships: 5)->assertStatus(400)->assertJsonPath('message', self::TOO_MUCH);
        $import(ciphers: 2, collections: 2, folderRelationships: 5)->assertStatus(400)->assertJsonPath('message', self::TOO_MUCH);
        $this->assertSame(0, Cipher::findByOrg($org)->count());
        $import(ciphers: 2, collections: 2, relationships: 4, folderRelationships: 4)->assertStatus(200);
        $this->assertSame(2, Cipher::findByOrg($org)->count());
    }

    /**
     * The route refuses one item more than BULK_ITEM_LIMIT before it looks at
     * any of them, by default and when set, and takes as many as the limit.
     *
     * @param  Closure(int): array<string, mixed>  $body  A body with this many items
     * @param  string  $message  With %d for the limit
     */
    private function assertLimited(string $method, string $path, Closure $body, string $message): void
    {
        $route = "{$method} {$path}";
        config(['vaultwarden.item_limits.bulk' => null]);
        $this->json($method, $path, $body(501), $this->auth)->assertStatus(400)->assertJsonPath('message', sprintf($message, 500));
        $this->assertNotSame(sprintf($message, 500), self::message($this->json($method, $path, $body(500), $this->auth)), $route);

        config(['vaultwarden.item_limits.bulk' => '2']);
        $this->json($method, $path, $body(3), $this->auth)->assertStatus(400)->assertJsonPath('message', sprintf($message, 2));
        // As many queries for three items as for thirty: none of them was looked up.
        $queries = $this->queries(fn () => $this->json($method, $path, $body(3), $this->auth));
        $this->assertGreaterThan(0, $queries);
        $this->assertSame($queries, $this->queries(fn () => $this->json($method, $path, $body(30), $this->auth)), $route);
        $this->assertNotSame(sprintf($message, 2), self::message($this->json($method, $path, $body(2), $this->auth)), $route);
        config(['vaultwarden.item_limits.bulk' => null]);
    }

    /**
     * A list one longer than the organization has is refused before any
     * entry is looked up; one as long passes.
     *
     * @param  Closure(int): TestResponse<Response>  $request  With a list this long
     * @param  Closure(): int  $existing  How many the organization has
     */
    private function assertNoLongerThanTheOrganization(Closure $request, Closure $existing, string $message, string $route): void
    {
        $count = $existing();
        $request($count + 1)->assertStatus(400)->assertJsonPath('message', $message);
        $queries = $this->queries(static fn () => $request($count + 1));
        $this->assertGreaterThan(0, $queries);
        $this->assertSame($queries, $this->queries(static fn () => $request($count + 30)), $route);
        $this->assertNotSame($message, self::message($request($count)), $route);
    }

    /**
     * The error message of a response, if it has one.
     *
     * @param  TestResponse<Response>  $response
     */
    private static function message(TestResponse $response): mixed
    {
        $body = json_decode((string) $response->getContent(), true);

        return is_array($body) ? $body['message'] ?? null : null;
    }

    /**
     * How many database queries the request makes.
     */
    private function queries(Closure $request): int
    {
        $connection = DB::connection();
        $connection->flushQueryLog();
        $connection->enableQueryLog();
        $request();
        $connection->disableQueryLog();

        return count($connection->getQueryLog());
    }

    private function organization(): string
    {
        $org = $this->postJson('/api/organizations', ['billingEmail' => 'billing@example.com', 'collectionName' => '2.first',
            'key' => '4.owner-key', 'name' => '2.org', 'planType' => 0], $this->auth)->assertStatus(200)->json('id');
        $this->assertIsString($org);

        return $org;
    }

    /**
     * @return TestResponse<Response>
     */
    private function import(int $ciphers = 0, int $folders = 0, int $relationships = 0): TestResponse
    {
        return $this->postJson('/api/ciphers/import', [
            'ciphers' => array_map(fn (int $i): array => $this->cipher("2.item{$i}"), $ciphers > 0 ? range(1, $ciphers) : []),
            'folders' => array_map(static fn (int $i): array => ['name' => "2.folder{$i}"], $folders > 0 ? range(1, $folders) : []),
            'folderRelationships' => self::relations($relationships),
        ], $this->auth);
    }

    /**
     * The given ids into a collection of another organization.
     *
     * @param  list<string>  $ids
     * @return array<string, mixed>
     */
    private function share(array $ids): array
    {
        $orgId = Random::uuid();

        return ['collectionIds' => [Random::uuid()], 'ciphers' => array_map(
            fn (string $id): array => [...$this->cipher('2.shared'), 'id' => $id, 'organizationId' => $orgId], $ids)];
    }

    /**
     * Item i to collection or folder i modulo 2, which is there in the tests that pass.
     *
     * @return list<array{key: int, value: int}>
     */
    private static function relations(int $count): array
    {
        return array_map(static fn (int $i): array => ['key' => intdiv($i, 2), 'value' => $i % 2], $count > 0 ? range(0, $count - 1) : []);
    }

    private function create(string $name): string
    {
        $id = $this->postJson('/api/ciphers', $this->cipher($name), $this->auth)->assertStatus(200)->json('id');
        $this->assertIsString($id);

        return $id;
    }

    /**
     * @return array<string, mixed>
     */
    private function cipher(string $name): array
    {
        return ['type' => 2, 'name' => $name, 'secureNote' => ['type' => 0], 'encryptedFor' => $this->user->uuid];
    }
}
