<?php

namespace Tests\Feature\Api;

use App\Mail\Transport;
use App\Models\Attachment;
use App\Models\Cipher;
use App\Models\CollectionGroup;
use App\Models\CustomPermission;
use App\Models\Event;
use App\Models\Group;
use App\Models\GroupUser;
use App\Models\Membership;
use App\Models\OrgCollection;
use App\Models\OrgPolicy;
use App\Models\User;
use App\Support\Random;
use Closure;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Response;
use Tests\Attributes\Parity;
use Tests\Concerns\BuildsOrganizations;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\Fakes\MailTransportFake;
use Tests\TestCase;

/**
 * Who may do what in an organization: Custom roles (EXPERIMENTAL_CUSTOM_ROLES),
 * the older roles and the manage option (src/auth.rs, src/api/core/organizations.rs
 * and ciphers.rs). The refusals matter most.
 */
class CustomRoleTest extends TestCase
{
    use BuildsOrganizations;
    use UsesVaultwardenDatabase;

    private string $org;

    private MailTransportFake $mail;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000', 'EXPERIMENTAL_CUSTOM_ROLES' => 'true', 'ORG_GROUPS_ENABLED' => 'true', 'ORG_EVENTS_ENABLED' => 'true',
            'SMTP_HOST' => 'smtp.example.com', 'SMTP_FROM' => 'vault@example.com'];
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->useDatabase('sqlite');
        $this->mail = new MailTransportFake;
        $this->app->instance(Transport::class, $this->mail);
        $this->org = $this->organization();
    }

    /**
     * The routes a permission opens: method, path below the organization, body.
     *
     * @return iterable<string, array{CustomPermission, list<array{string, string, array<string, mixed>}>}>
     */
    public static function guardedRoutes(): iterable
    {
        $group = ['name' => 'G', 'collections' => [], 'users' => []];
        $range = 'start=2020-01-01T00:00:00Z&end=2099-01-01T00:00:00Z';

        yield 'manage users' => [CustomPermission::ManageUsers, [
            ['GET', 'users/{member}', []], ['POST', 'users/public-keys', ['ids' => []]], ['POST', 'users/invite', ['emails' => [], 'groups' => [], 'type' => 2]],
            ['POST', 'users/reinvite', ['ids' => []]], ['POST', 'users/confirm', ['keys' => []]], ['PUT', 'users/revoke', ['ids' => []]],
            ['PUT', 'users/restore', ['ids' => []]], ['DELETE', 'users', ['ids' => []]], ['POST', 'users/{member}/reinvite', []],
            ['POST', 'users/{member}/confirm', ['key' => '4.k']], ['PUT', 'users/{member}', ['type' => 2]], ['PUT', 'users/{member}/restore', []],
            ['GET', 'private-key', []], ['PUT', 'users/{member}/restore/vnext', ['defaultUserCollectionName' => null]], ['PUT', 'users/{member}/revoke', []], ['DELETE', 'users/{member}', []],
        ]];
        yield 'manage policies' => [CustomPermission::ManagePolicies, [
            ['GET', 'policies', []], ['GET', 'policies/2', []], ['PUT', 'policies/2', ['policy' => ['enabled' => true, 'data' => null]]],
        ]];
        yield 'manage groups' => [CustomPermission::ManageGroups, [
            ['GET', 'groups/{group}', []], ['GET', 'groups/{group}/details', []], ['GET', 'groups/{group}/users', []], ['POST', 'groups', $group],
            ['PUT', 'groups/{group}', $group], ['DELETE', 'groups', ['ids' => []]], ['DELETE', 'groups/{group}', []],
        ]];
        yield 'access event logs' => [CustomPermission::AccessEventLogs, [['GET', "events?{$range}", []], ['GET', "users/{member}/events?{$range}", []],
            ['GET', "sends/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/events?{$range}", []]]];
        yield 'access import/export' => [CustomPermission::AccessImportExport, [['GET', 'export', []]]];
        yield 'manage account recovery' => [CustomPermission::ManageResetPassword, [
            ['POST', 'keys', ['encryptedPrivateKey' => '2.k', 'publicKey' => 'p']], ['GET', 'users/{member}/reset-password-details', []],
            ['PUT', 'users/{member}/recover-account', ['resetTwoFactor' => true]],
        ]];
    }

    /**
     * @param  list<array{string, string, array<string, mixed>}>  $routes
     */
    #[DataProvider('guardedRoutes')]
    public function test_a_permission_opens_its_routes_and_no_others(CustomPermission $permission, array $routes): void
    {
        $managing = $this->member($this->org, Membership::TYPE_USER);
        $this->assign($managing, $this->collection($this->org), manage: true);
        $allowed = [
            'owner' => $this->member($this->org, Membership::TYPE_OWNER),
            'admin' => $this->member($this->org, Membership::TYPE_ADMIN),
            'custom' => $this->custom($permission),
        ];
        $refused = [
            'user' => [403, $this->member($this->org, Membership::TYPE_USER)],
            'user with access to all' => [403, $this->member($this->org, Membership::TYPE_USER, accessAll: true)],
            'user who manages a collection' => [403, $managing],
            // The columns alone grant nothing to other roles.
            'user with the column set' => [403, $this->member($this->org, Membership::TYPE_USER, [$permission])],
            'manager with access to all' => [403, $this->member($this->org, Membership::TYPE_MANAGER, accessAll: true)],
            'custom without permissions' => [403, $this->custom()],
            'custom with the other permissions' => [403, $this->custom(...self::without($permission))],
            'accepted custom' => [403, $this->member($this->org, Membership::TYPE_CUSTOM, [$permission], status: Membership::STATUS_ACCEPTED)],
            'invited custom' => [403, $this->member($this->org, Membership::TYPE_CUSTOM, [$permission], status: Membership::STATUS_INVITED)],
            'accepted admin' => [403, $this->member($this->org, Membership::TYPE_ADMIN, status: Membership::STATUS_ACCEPTED)],
            'revoked custom' => [401, $this->member($this->org, Membership::TYPE_CUSTOM, [$permission], status: -126)],
            'revoked admin' => [401, $this->member($this->org, Membership::TYPE_ADMIN, status: -126)],
            'custom of another organization' => [401, $this->member($this->organization('2.other'), Membership::TYPE_CUSTOM, CustomPermission::cases())],
        ];

        foreach ($routes as $route) {
            foreach ($refused as $who => [$status, $member]) {
                $this->assertSame($status, $this->send($route, $member)->getStatusCode(), "{$route[0]} {$route[1]} as {$who}");
            }
            foreach ($allowed as $who => $member) {
                $this->assertContains($this->send($route, $member)->getStatusCode(), [200, 400], "{$route[0]} {$route[1]} as {$who}");
            }
        }

        $this->changeVaultwardenEnvironment(['EXPERIMENTAL_CUSTOM_ROLES' => 'false']);
        foreach ($routes as $route) {
            $this->assertSame(403, $this->send($route, $allowed['custom'])->getStatusCode(), "{$route[0]} {$route[1]} without Custom roles");
            $this->assertContains($this->send($route, $allowed['admin'])->getStatusCode(), [200, 400]);
        }
    }

    /**
     * auth::member_may, through the routes.
     */
    public function test_collections(): void
    {
        $collection = $this->collection($this->org);
        $group = $this->group($this->org, accessAll: false);
        (new CollectionGroup($collection, $group, true, true, true))->save($this->org);
        $assigned = function (int $type, bool $manage) use ($collection): Membership {
            $member = $this->member($this->org, $type);
            $this->assign($member, $collection, manage: $manage);

            return $member;
        };
        $inGroup = function (int $type) use ($group): Membership {
            $member = $this->member($this->org, $type);
            (new GroupUser($group, $member->uuid))->save();

            return $member;
        };
        $overruled = $inGroup(Membership::TYPE_USER);
        $this->assign($overruled, $collection);
        $rest = [CustomPermission::ManageGroups, CustomPermission::ManagePolicies, CustomPermission::CreateNewCollections, CustomPermission::AccessEventLogs,
            CustomPermission::AccessImportExport, CustomPermission::AccessReports, CustomPermission::ManageResetPassword];

        // Edit, details, users, delete.
        $cases = [
            'owner' => [$this->member($this->org, Membership::TYPE_OWNER), [200, 200, 200, 200]],
            'admin' => [$this->member($this->org, Membership::TYPE_ADMIN), [200, 200, 200, 200]],
            'manager with access to all' => [$this->member($this->org, Membership::TYPE_MANAGER, accessAll: true), [200, 200, 200, 200]],
            'managing manager' => [$assigned(Membership::TYPE_MANAGER, true), [200, 200, 200, 200]],
            'manager through a group' => [$inGroup(Membership::TYPE_MANAGER), [200, 200, 200, 200]],
            'writing manager' => [$assigned(Membership::TYPE_MANAGER, false), [404, 404, 404, 404]],
            'manager' => [$this->member($this->org, Membership::TYPE_MANAGER), [404, 404, 404, 404]],
            'managing user' => [$assigned(Membership::TYPE_USER, true), [200, 200, 200, 404]],
            'user through a group' => [$inGroup(Membership::TYPE_USER), [200, 200, 200, 404]],
            'user whose own access overrules the group' => [$overruled, [404, 404, 404, 404]],
            'writing user' => [$assigned(Membership::TYPE_USER, false), [404, 404, 404, 404]],
            'user with access to all' => [$this->member($this->org, Membership::TYPE_USER, accessAll: true), [404, 404, 404, 404]],
            'managing custom' => [$assigned(Membership::TYPE_CUSTOM, true), [200, 200, 200, 404]],
            'custom who edits any' => [$this->custom(CustomPermission::EditAnyCollection), [200, 200, 200, 404]],
            'custom who deletes any' => [$this->custom(CustomPermission::DeleteAnyCollection), [404, 200, 200, 200]],
            'custom who manages users' => [$this->custom(CustomPermission::ManageUsers), [404, 200, 404, 404]],
            'custom with the rest' => [$this->custom(...$rest), [404, 404, 404, 404]],
            'accepted owner' => [$this->member($this->org, Membership::TYPE_OWNER, status: Membership::STATUS_ACCEPTED), [401, 401, 401, 401]],
            'revoked owner' => [$this->member($this->org, Membership::TYPE_OWNER, status: -126), [401, 401, 401, 401]],
            'owner of another organization' => [$this->member($this->organization('2.other'), Membership::TYPE_OWNER), [401, 401, 401, 401]],
        ];
        $statuses = function (Membership $member) use ($collection): array {
            $path = "/api/organizations/{$this->org}/collections/{$collection}";
            $headers = $this->as($member);

            return [
                $this->rolledBack(fn () => $this->putJson($path, ['name' => '2.edited', 'groups' => [], 'users' => []], $headers)),
                $this->rolledBack(fn () => $this->get("{$path}/details", $headers)),
                $this->rolledBack(fn () => $this->get("{$path}/users", $headers)),
                $this->rolledBack(fn () => $this->delete($path, [], $headers)),
            ];
        };
        foreach ($cases as $who => [$member, $expected]) {
            $this->assertSame($expected, $statuses($member), $who);
        }

        // Without groups those through a group have nothing, without Custom roles those with permissions.
        $this->changeVaultwardenEnvironment(['ORG_GROUPS_ENABLED' => 'false', 'EXPERIMENTAL_CUSTOM_ROLES' => 'false']);
        foreach (['manager through a group', 'user through a group', 'custom who edits any', 'custom who deletes any', 'custom who manages users'] as $who) {
            $this->assertSame([404, 404, 404, 404], $statuses($cases[$who][0]), $who);
        }
        // The manage option is no permission of the role.
        $this->assertSame([200, 200, 200, 404], $statuses($cases['managing custom'][0]));

        // The collection of another organization is unknown, whatever the role.
        $foreign = $this->collection($cases['owner of another organization'][0]->org_uuid);
        $this->get("/api/organizations/{$this->org}/collections/{$foreign}/details", $this->as($cases['owner'][0]))->assertStatus(404);
        $this->json('DELETE', "/api/organizations/{$this->org}/collections", ['ids' => [$foreign]], $this->as($cases['owner'][0]))
            ->assertStatus(400)->assertJsonPath('message', 'Collection not found');
    }

    public function test_listing_and_creating_collections(): void
    {
        $first = $this->collection($this->org);
        $this->collection($this->org);
        $managing = $this->member($this->org, Membership::TYPE_USER);
        $this->assign($managing, $first, readOnly: true, manage: true);
        $inGroup = $this->member($this->org, Membership::TYPE_USER);
        (new GroupUser($this->group($this->org, accessAll: true), $inGroup->uuid))->save();
        $denied = "You don't have permission to create collections";

        // How many are in the plain list and in the one with who has access (or the status), and whether it creates.
        foreach ([
            'owner' => [$this->member($this->org, Membership::TYPE_OWNER), 2, 2, true],
            'manager with access to all' => [$this->member($this->org, Membership::TYPE_MANAGER, accessAll: true), 2, 2, true],
            'manager' => [$this->member($this->org, Membership::TYPE_MANAGER), 404, 0, false],
            'managing user' => [$managing, 1, 1, false],
            'user' => [$this->member($this->org, Membership::TYPE_USER), 401, 401, null],
            'user with access to all' => [$this->member($this->org, Membership::TYPE_USER, accessAll: true), 401, 401, null],
            'user in a group with access to all' => [$inGroup, 401, 401, null],
            'custom' => [$this->custom(), 0, 0, false],
            'custom who edits any' => [$this->custom(CustomPermission::EditAnyCollection), 2, 2, false],
            'custom who deletes any' => [$this->custom(CustomPermission::DeleteAnyCollection), 2, 2, false],
            'custom who manages users' => [$this->custom(CustomPermission::ManageUsers), 0, 2, false],
            'custom who manages groups' => [$this->custom(CustomPermission::ManageGroups), 2, 2, false],
            'custom who imports' => [$this->custom(CustomPermission::AccessImportExport), 2, 0, false],
            'custom who creates' => [$this->custom(CustomPermission::CreateNewCollections), 0, 0, true],
        ] as $who => [$member, $plain, $details, $creates]) {
            $path = "/api/organizations/{$this->org}/collections";
            foreach (['' => $plain, '/details' => $details] as $suffix => $expected) {
                $response = $this->get($path.$suffix, $this->as($member));
                $this->assertSame($expected > 2 ? $expected : 200, $response->getStatusCode(), "{$who} {$suffix}");
                if ($expected <= 2) {
                    $response->assertJsonCount($expected, 'data');
                }
            }

            $response = $this->postJson($path, ['name' => '2.new', 'groups' => [], 'users' => []], $this->as($member));
            $this->assertSame($creates === null ? 401 : ($creates ? 200 : 400), $response->getStatusCode(), $who);
            if ($creates === false) {
                $response->assertJsonPath('message', $denied);
            }
            DB::table('collections')->where('name', '2.new')->delete();
        }
    }

    public function test_bulk_access(): void
    {
        [$first, $second] = [$this->collection($this->org), $this->collection($this->org)];
        $foreign = $this->collection($this->organization('2.other'));
        $target = $this->member($this->org, Membership::TYPE_USER);
        $bystander = $this->member($this->org, Membership::TYPE_USER);
        $this->assign($bystander, $first);
        $managing = $this->member($this->org, Membership::TYPE_USER);
        $this->assign($managing, $first, manage: true);
        $access = [['id' => $target->uuid, 'readOnly' => true]];
        $give = fn (Membership $member, array $collections, array $users, array $groups = []): TestResponse => $this->postJson("/api/organizations/{$this->org}/collections/bulk-access",
            ['collectionIds' => $collections, 'groups' => $groups, 'users' => $users], $this->as($member));

        $owner = $this->member($this->org, Membership::TYPE_OWNER);
        foreach ([[], [$first, $first], [$first, $foreign], [$first, Random::uuid()]] as $collections) {
            $give($owner, $collections, $access)->assertStatus(404)->assertJsonPath('message', 'One or more collections not found.');
        }
        // Collections the member does not manage come before invalid members.
        $give($managing, [$first, $second], [['id' => Random::uuid()]])->assertStatus(404)->assertJsonPath('message', 'Resource not found.');
        $give($owner, [$first], [...$access, ['id' => Random::uuid()]])->assertStatus(400)->assertJsonPath('message', 'User is not part of organization');
        $give($owner, [$first], $access, [['id' => Random::uuid()]])->assertStatus(400)->assertJsonPath('message', 'Invalid group');
        foreach ([CustomPermission::ManageUsers, CustomPermission::ManageGroups, CustomPermission::DeleteAnyCollection] as $permission) {
            $give($this->custom($permission), [$first], $access)->assertStatus(404)->assertJsonPath('message', 'Resource not found.');
        }
        $this->assertFalse(DB::table('users_collections')->where('user_uuid', $target->user_uuid)->exists());

        $give($managing, [$first], $access)->assertStatus(200);
        $give($this->custom(CustomPermission::ManageUsers, CustomPermission::ManageGroups), [$first, $second], $access)->assertStatus(200);
        $this->assertSame(2, DB::table('users_collections')->where('user_uuid', $target->user_uuid)->where('read_only', true)->count());
        // It adds to what others have.
        $this->assertTrue(DB::table('users_collections')->where('user_uuid', $bystander->user_uuid)->exists());
    }

    public function test_reading_members_and_groups(): void
    {
        $managing = $this->member($this->org, Membership::TYPE_USER);
        $this->assign($managing, $this->collection($this->org), manage: true);
        foreach ([Membership::STATUS_CONFIRMED, Membership::STATUS_ACCEPTED] as $status) {
            $enrolled[$status] = $this->member($this->org, Membership::TYPE_USER, status: $status);
            $enrolled[$status]->reset_password_key = '4.recovery';
            $enrolled[$status]->save();
        }
        $group = $this->group($this->org, accessAll: true);
        $inGroup = fn (int $type): Membership => tap($this->member($this->org, $type), static fn (Membership $member) => (new GroupUser($group, $member->uuid))->save());

        // The members, their mini details, the groups and the groups' details.
        foreach ([
            'owner' => [$this->member($this->org, Membership::TYPE_OWNER), [200, 200, 200, 200]],
            'manager with access to all' => [$this->member($this->org, Membership::TYPE_MANAGER, accessAll: true), [200, 200, 200, 200]],
            'manager' => [$this->member($this->org, Membership::TYPE_MANAGER), [404, 200, 404, 403]],
            'manager in a group with access to all' => [$inGroup(Membership::TYPE_MANAGER), [404, 200, 200, 200]],
            'managing user' => [$managing, [404, 200, 200, 403]],
            'user' => [$this->member($this->org, Membership::TYPE_USER), [401, 401, 401, 401]],
            'user in a group with access to all' => [$inGroup(Membership::TYPE_USER), [401, 401, 401, 401]],
            'custom in a group with access to all' => [$inGroup(Membership::TYPE_CUSTOM), [404, 404, 404, 403]],
            'custom who manages users' => [$this->custom(CustomPermission::ManageUsers), [200, 200, 200, 200]],
            'custom who manages groups' => [$this->custom(CustomPermission::ManageGroups), [404, 200, 200, 200]],
            'custom who recovers accounts' => [$this->custom(CustomPermission::ManageResetPassword), [200, 404, 200, 403]],
            'custom who reads reports' => [$this->custom(CustomPermission::AccessReports), [404, 200, 200, 403]],
            'custom who reads events' => [$this->custom(CustomPermission::AccessEventLogs), [404, 200, 404, 403]],
            'custom who creates collections' => [$this->custom(CustomPermission::CreateNewCollections), [404, 200, 200, 403]],
            'custom who manages policies' => [$this->custom(CustomPermission::ManagePolicies), [404, 404, 404, 403]],
        ] as $who => [$member, $expected]) {
            $headers = $this->as($member);
            $this->assertSame($expected, array_map(fn (string $path): int => $this->get("/api/organizations/{$this->org}/{$path}", $headers)->getStatusCode(),
                ['users', 'users/mini-details', 'groups', 'groups/details']), $who);
        }

        // Manage account recovery alone lists only the confirmed members who enrolled.
        $this->get("/api/organizations/{$this->org}/users", $this->as($this->custom(CustomPermission::ManageResetPassword)))
            ->assertJsonCount(1, 'data')->assertJsonPath('data.0.id', $enrolled[Membership::STATUS_CONFIRMED]->uuid);
    }

    public function test_custom_members_manage_users_and_custom_members_only(): void
    {
        $caller = $this->custom(CustomPermission::ManageUsers, CustomPermission::CreateNewCollections);
        $headers = $this->as($caller);
        $users = "/api/organizations/{$this->org}/users";
        $refuse = fn (string $method, string $path, array $body, string $message): TestResponse => $this->json($method, $users.$path, $body, $headers)
            ->assertStatus(400)->assertJsonPath('message', $message);

        foreach ([Membership::TYPE_OWNER, Membership::TYPE_ADMIN, Membership::TYPE_MANAGER] as $role) {
            $isOwner = $role === Membership::TYPE_OWNER;
            $message = $isOwner ? 'Only Owners can manage Owners' : 'You can only manage Users and Custom members';
            $target = $this->member($this->org, $role);
            $refuse('POST', '/invite', ['emails' => ['new@example.com'], 'groups' => [], 'type' => $role], $message);
            // Neither a member of the role, nor into it.
            $refuse('PUT', "/{$target->uuid}", ['type' => 2], $message);
            $refuse('PUT', "/{$this->member($this->org, Membership::TYPE_USER)->uuid}", ['type' => $role], $message);
            $refuse('DELETE', "/{$target->uuid}", [], $message);
            $refuse('PUT', "/{$target->uuid}/revoke", [], $isOwner ? 'Only owners can revoke other owners' : $message);
            $target->revoke();
            $target->save();
            $refuse('PUT', "/{$target->uuid}/restore", [], $isOwner ? 'Only owners can restore other owners' : $message);
            $this->assertSame([$role, -126], [Membership::findByUuid($target->uuid)?->atype, Membership::findByUuid($target->uuid)?->status]);
        }
        $this->assertNull(User::findByMail('new@example.com'));

        // Users and Custom members they do manage, but without granting a permission they lack, not even to themselves.
        $lacking = 'Custom users can only grant the same custom permissions that they have';
        $target = $this->member($this->org, Membership::TYPE_USER);
        $refuse('PUT', "/{$target->uuid}", ['type' => 4, 'permissions' => ['createNewCollections' => true, 'editAnyCollection' => true]], $lacking);
        $refuse('POST', '/invite', ['emails' => ['new@example.com'], 'groups' => [], 'type' => 4, 'permissions' => ['manageGroups' => true]], $lacking);
        $refuse('PUT', "/{$caller->uuid}", ['type' => 4, 'permissions' => ['manageUsers' => true, 'manageResetPassword' => true]], $lacking);
        $this->assertSame([CustomPermission::ManageUsers, CustomPermission::CreateNewCollections], Membership::findByUuid($caller->uuid)?->shownCustomPermissions());

        $collection = $this->collection($this->org);
        $this->putJson("{$users}/{$target->uuid}", ['type' => 4, 'permissions' => ['createNewCollections' => true], 'collections' => [['id' => $collection]]], $headers)->assertStatus(200);
        $this->get("{$users}/{$target->uuid}?includeCollections=true", $headers)->assertJsonPath('type', 4)->assertJsonPath('permissions.createNewCollections', true)
            ->assertJsonPath('permissions.manageUsers', false)->assertJsonPath('collections', [['hidePasswords' => false, 'id' => $collection, 'manage' => false, 'readOnly' => false]]);
        $this->put("{$users}/{$target->uuid}/revoke", [], $headers)->assertStatus(200);
        $this->put("{$users}/{$target->uuid}/restore", [], $headers)->assertStatus(200);
        $refuse('DELETE', "/{$caller->uuid}", [], 'You cannot remove yourself');
        $this->delete("{$users}/{$target->uuid}", [], $headers)->assertStatus(200);

        // Another organization's member, collection and group are unknown.
        $foreign = $this->organization('2.other');
        $target = $this->member($this->org, Membership::TYPE_USER);
        $foreignGroup = $this->group($foreign, accessAll: true);
        $refuse('PUT', "/{$this->member($foreign, Membership::TYPE_USER)->uuid}", ['type' => 2], "The specified user isn't member of the organization");
        $refuse('PUT', "/{$target->uuid}", ['type' => 2, 'collections' => [['id' => $this->collection($foreign)]]], 'Invalid collection');
        $refuse('PUT', "/{$target->uuid}", ['type' => 2, 'groups' => [$foreignGroup]], 'Invalid group');
        $refuse('POST', '/invite', ['emails' => ['new@example.com'], 'groups' => [$foreignGroup], 'type' => 2], 'Invalid group');
    }

    public function test_admins_manage_everyone_but_owners(): void
    {
        $admin = $this->as($this->member($this->org, Membership::TYPE_ADMIN));
        $users = "/api/organizations/{$this->org}/users";
        $owner = $this->member($this->org, Membership::TYPE_OWNER);

        foreach ([Membership::TYPE_ADMIN, Membership::TYPE_MANAGER, Membership::TYPE_CUSTOM, Membership::TYPE_USER] as $role) {
            $this->postJson("{$users}/invite", ['emails' => ["role{$role}@example.com"], 'groups' => [], 'type' => $role], $admin)->assertStatus(200);
            $target = $this->member($this->org, $role);
            $this->putJson("{$users}/{$target->uuid}", ['type' => Membership::TYPE_ADMIN], $admin)->assertStatus(200);
            $this->delete("{$users}/{$target->uuid}", [], $admin)->assertStatus(200);
        }
        $message = 'Only Owners can manage Owners';
        $this->postJson("{$users}/invite", ['emails' => ['owner2@example.com'], 'groups' => [], 'type' => 0], $admin)->assertStatus(400)->assertJsonPath('message', $message);
        $this->putJson("{$users}/{$owner->uuid}", ['type' => 1], $admin)->assertStatus(400)->assertJsonPath('message', $message);
        $this->delete("{$users}/{$owner->uuid}", [], $admin)->assertStatus(400)->assertJsonPath('message', $message);

        $this->putJson("{$users}/{$owner->uuid}", ['type' => 1], $this->as($owner))->assertStatus(400)->assertJsonPath('message', "Can't change the type of the last owner");
        // Whoever manages the members confirms them: the invitation decided on the role.
        $accepted = $this->member($this->org, Membership::TYPE_OWNER, status: Membership::STATUS_ACCEPTED);
        $this->postJson("{$users}/{$accepted->uuid}/confirm", ['key' => '4.k'], $admin)->assertStatus(200);
    }

    public function test_the_custom_role_of_the_clients_and_the_manager(): void
    {
        $this->changeVaultwardenEnvironment(['EXPERIMENTAL_CUSTOM_ROLES' => 'false']);
        $owner = $this->as($this->member($this->org, Membership::TYPE_OWNER));
        $users = "/api/organizations/{$this->org}/users";
        $legacy = ['createNewCollections' => true, 'editAnyCollection' => true, 'deleteAnyCollection' => true];
        $all = [...$legacy, 'manageUsers' => true];
        $member = $this->member($this->org, Membership::TYPE_USER);
        $edit = fn (Membership $member, array $permissions): TestResponse => $this->putJson("{$users}/{$member->uuid}", ['type' => 4, 'permissions' => $permissions], $owner);
        $stored = static fn (Membership $member): array => [Membership::findByUuid($member->uuid)?->atype, Membership::findByUuid($member->uuid)?->access_all,
            Membership::findByUuid($member->uuid)?->manage_users];

        $edit($member, $all)->assertStatus(200);
        $this->assertSame([Membership::TYPE_MANAGER, true, false], $stored($member));
        $this->get("{$users}/{$member->uuid}", $owner)->assertJsonPath('type', 4)->assertJsonPath('permissions.editAnyCollection', true)->assertJsonPath('permissions.manageUsers', false);

        // An existing Custom member stays one with its permissions, which nobody is shown.
        $custom = $this->custom(CustomPermission::ManageUsers);
        $edit($custom, $all)->assertStatus(200);
        $this->assertSame([Membership::TYPE_CUSTOM, false, true], $stored($custom));
        $this->get("{$users}/{$custom->uuid}", $owner)->assertJsonPath('type', 4)->assertJsonPath('permissions', null);

        // With Custom roles an unrelated edit keeps the Manager, who loses nothing unasked.
        $this->changeVaultwardenEnvironment(['EXPERIMENTAL_CUSTOM_ROLES' => 'true']);
        $edit($member, $legacy)->assertStatus(200);
        $this->assertSame(Membership::TYPE_MANAGER, $stored($member)[0]);
        $this->assertStringContainsString('This Manager has access to all collections', (string) $edit($member, $all)->assertStatus(400)->getContent());
        $edit($member, ['editAnyCollection' => 'yes'])->assertStatus(400)->assertJsonPath('message', "The Custom role permission 'editAnyCollection' must be true or false");
        $edit($member, ['editAnyCollection' => true])->assertStatus(200);
        $this->assertSame([Membership::TYPE_CUSTOM, false, false], $stored($member));
    }

    /**
     * CipherAccessScope: Edit any collection opens every cipher on the administrative routes, and none in the member's vault.
     */
    #[Parity('route:PUT /api/ciphers/{cipher_id}/shared-folders-admin')]
    #[Parity('config:EXPERIMENTAL_CUSTOM_ROLES')]
    public function test_edit_any_collection_only_counts_on_the_administrative_routes(): void
    {
        $collection = $this->collection($this->org);
        $cipher = $this->orgCipher($this->org, $collection);
        $attachment = Attachment::new(Attachment::generateId(), $cipher, '2.file', 1, '2.key');
        $attachment->save();
        $path = "/api/ciphers/{$cipher}";
        $file = "{$path}/attachment/{$attachment->id}";
        $note = fn (Membership $member): array => $this->note($member->user_uuid, '2.edited', $this->org);
        $none = static fn (Membership $member): array => [];
        $ids = static fn (Membership $member): array => ['ids' => [$cipher]];

        // Method, the route of the vault, its administrative variant, body.
        $routes = [
            ['GET', $path, "{$path}/admin", $none],
            ['PUT', $path, "{$path}/admin", $note],
            ['POST', $path, "{$path}/admin", $note],
            ['PUT', "{$path}/collections", "{$path}/collections-admin", static fn (Membership $member): array => ['collectionIds' => [$collection]]],
            ['POST', "{$path}/collections", "{$path}/collections-admin", static fn (Membership $member): array => ['collectionIds' => [$collection]]],
            ['PUT', "{$path}/shared-folders", "{$path}/shared-folders-admin", static fn (Membership $member): array => ['sharedFolderIds' => [$collection]]],
            ['GET', $file, "{$file}/admin", $none],
            ['DELETE', $file, "{$file}/admin", $none],
            ['POST', "{$file}/delete", "{$file}/delete-admin", $none],
            ['PUT', "{$path}/delete", "{$path}/delete-admin", $none],
            ['PUT', "{$path}/restore", "{$path}/restore-admin", $none],
            ['PUT', '/api/ciphers/delete', '/api/ciphers/delete-admin', $ids],
            ['PUT', '/api/ciphers/restore', '/api/ciphers/restore-admin', $ids],
            ['POST', '/api/ciphers/delete', '/api/ciphers/delete-admin', $ids],
            ['DELETE', '/api/ciphers', '/api/ciphers/admin', $ids],
            ['POST', "{$path}/delete", "{$path}/delete-admin", $none],
            ['DELETE', $path, "{$path}/admin", $none],
        ];
        $send = fn (string $method, string $route, Closure $body, Membership $member): int => $this->rolledBack(
            fn (): TestResponse => $this->json($method, $route, (array) $body($member), $this->as($member)),
        );
        $editor = $this->custom(CustomPermission::EditAnyCollection);
        $refused = [
            'custom with the other permissions' => $this->custom(...self::without(CustomPermission::EditAnyCollection)),
            'accepted editor' => $this->member($this->org, Membership::TYPE_CUSTOM, [CustomPermission::EditAnyCollection], status: Membership::STATUS_ACCEPTED),
            'revoked editor' => $this->member($this->org, Membership::TYPE_CUSTOM, [CustomPermission::EditAnyCollection], status: -126),
            'editor of another organization' => $this->member($this->organization('2.other'), Membership::TYPE_CUSTOM, [CustomPermission::EditAnyCollection]),
            'user with the column set' => $this->member($this->org, Membership::TYPE_USER, [CustomPermission::EditAnyCollection]),
            'manager' => $this->member($this->org, Membership::TYPE_MANAGER),
        ];
        foreach ($routes as [$method, $own, $admin, $body]) {
            foreach ($refused as $who => $member) {
                $this->assertContains($send($method, $own, $body, $member), [400, 404], "{$method} {$own} as {$who}");
                $this->assertContains($send($method, $admin, $body, $member), [400, 404], "{$method} {$admin} as {$who}");
            }
            $this->assertContains($send($method, $own, $body, $editor), [400, 404], "{$method} {$own} as the editor");
            $this->assertSame(200, $send($method, $admin, $body, $editor), "{$method} {$admin} as the editor");
        }
        $this->get('/api/sync', $this->as($editor))->assertJsonCount(0, 'ciphers')->assertJsonCount(0, 'collections');

        $this->changeVaultwardenEnvironment(['EXPERIMENTAL_CUSTOM_ROLES' => 'false']);
        foreach ($routes as [$method, , $admin, $body]) {
            $this->assertContains($send($method, $admin, $body, $editor), [400, 404], "{$method} {$admin} without Custom roles");
        }
    }

    public function test_answers_of_the_administrative_routes(): void
    {
        [$first, $second] = [$this->collection($this->org), $this->collection($this->org)];
        $cipher = $this->orgCipher($this->org, $first, $second);
        $editor = $this->custom(CustomPermission::EditAnyCollection);
        $this->assign($editor, $first);

        // The vault shows the collections the member sees, the Admin Console all of them.
        $this->get("/api/ciphers/{$cipher}", $this->as($editor))->assertJsonPath('collectionIds', [$first]);
        $admin = $this->get("/api/ciphers/{$cipher}/admin", $this->as($editor))->assertJsonPath('edit', true)->assertJsonPath('permissions.delete', true);
        $this->assertEqualsCanonicalizing([$first, $second], $admin->json('collectionIds'));

        // The personal route leaves the collections alone that the member may not change.
        $this->putJson("/api/ciphers/{$cipher}/collections", ['collectionIds' => [$first]], $this->as($editor))->assertStatus(200);
        $this->assertCount(2, $this->collectionsOf($cipher));
        $this->putJson("/api/ciphers/{$cipher}/collections-admin", ['collectionIds' => [$second]], $this->as($editor))->assertStatus(200)
            ->assertJsonPath('collectionIds', [$second])->assertJsonMissingPath('edit');
        $this->putJson("/api/ciphers/{$cipher}/collections-admin", ['collectionIds' => [$this->collection($this->organization('2.other'))]], $this->as($editor))
            ->assertStatus(400)->assertJsonPath('message', 'Invalid collection ID provided');
        $this->assertSame([$second], $this->collectionsOf($cipher));
    }

    public function test_creating_ciphers_in_the_admin_console(): void
    {
        $collection = $this->collection($this->org);
        $editor = $this->custom(CustomPermission::EditAnyCollection);
        $create = fn (string $path, Membership $member): TestResponse => $this->postJson("/api/ciphers/{$path}",
            ['cipher' => $this->note($member->user_uuid, '2.new', $this->org), 'collectionIds' => [$collection]], $this->as($member));

        $create('create', $editor)->assertStatus(400)->assertJsonPath('message', 'No rights to modify the collection');
        $create('admin', $editor)->assertStatus(200)->assertJsonPath('collectionIds', [$collection]);
        // Write access to the collection is not enough there.
        $writer = $this->member($this->org, Membership::TYPE_USER);
        $this->assign($writer, $collection);
        foreach ([$writer, $this->custom(CustomPermission::CreateNewCollections)] as $member) {
            $create('admin', $member)->assertStatus(400)->assertJsonPath('message', 'Cipher is not write accessible');
        }
        $create('create', $writer)->assertStatus(200);
        $this->assertSame(2, Cipher::query()->count());
    }

    #[Parity('route:GET /api/ciphers/organization-details/assigned')]
    public function test_listing_the_ciphers_of_an_organization(): void
    {
        $collection = $this->collection($this->org);
        $shared = $this->orgCipher($this->org, $collection);
        $unassigned = $this->orgCipher($this->org);
        $reader = $this->member($this->org, Membership::TYPE_USER);
        $this->assign($reader, $collection, readOnly: true, manage: true);
        $foreign = $this->organization('2.other');
        $this->orgCipher($foreign);

        // The status of the list of all, and the assigned ones.
        foreach ([
            'owner' => [$this->member($this->org, Membership::TYPE_OWNER), 200, [$shared, $unassigned]],
            'custom who edits any' => [$this->custom(CustomPermission::EditAnyCollection), 200, [$unassigned]],
            'custom who reads reports' => [$this->custom(CustomPermission::AccessReports), 200, []],
            'custom who exports' => [$this->custom(CustomPermission::AccessImportExport), 200, []],
            'custom with the rest' => [$this->custom(CustomPermission::DeleteAnyCollection, CustomPermission::ManageUsers, CustomPermission::ManageGroups), 404, []],
            'manager' => [$this->member($this->org, Membership::TYPE_MANAGER), 404, []],
            'managing user' => [$reader, 404, [$shared]],
            'user' => [$this->member($this->org, Membership::TYPE_USER), 401, []],
        ] as $who => [$member, $status, $assigned]) {
            $all = $this->get("/api/ciphers/organization-details?organizationId={$this->org}", $this->as($member));
            $this->assertSame($status, $all->getStatusCode(), $who);
            if ($status === 200) {
                $all->assertJsonCount(2, 'data');
            }
            $own = $this->get("/api/ciphers/organization-details/assigned?organizationId={$this->org}", $this->as($member))->assertStatus(200)->json('data.*.id');
            $this->assertEqualsCanonicalizing($assigned, $own, $who);
        }
        foreach ([$this->member($this->org, Membership::TYPE_OWNER, status: Membership::STATUS_ACCEPTED), $this->member($this->org, Membership::TYPE_OWNER, status: -126),
            $this->member($foreign, Membership::TYPE_OWNER)] as $member) {
            $this->get("/api/ciphers/organization-details/assigned?organizationId={$this->org}", $this->as($member))->assertStatus(404);
        }
    }

    #[Parity('route:GET /api/ciphers/{cipher_id}/attachment/{attachment_id}/admin')]
    public function test_attachments_in_the_admin_console(): void
    {
        $collection = $this->collection($this->org);
        $cipher = $this->orgCipher($this->org, $collection);
        $editor = $this->custom(CustomPermission::EditAnyCollection);
        $upload = fn (Membership $member, bool $admin): TestResponse => $this->postJson("/api/ciphers/{$cipher}/attachment/v2",
            ['key' => '2.k', 'fileName' => '2.n', 'fileSize' => 1, 'adminRequest' => $admin], $this->as($member));

        $upload($editor, false)->assertStatus(400)->assertJsonPath('message', 'Cipher is not write accessible');
        $id = $upload($editor, true)->assertStatus(200)->assertJsonPath('cipherMiniResponse.id', $cipher)->json('attachmentId');
        $this->assertIsString($id);
        // The client's word alone opens nothing.
        $upload($this->member($this->org, Membership::TYPE_USER), true)->assertStatus(400);
        $upload($this->custom(CustomPermission::DeleteAnyCollection), true)->assertStatus(400);
        $this->assertSame(1, Attachment::query()->count());

        $file = "/api/ciphers/{$cipher}/attachment/{$id}";
        $this->get($file, $this->as($editor))->assertStatus(400)->assertJsonPath('message', 'Cipher is not accessible');
        $url = $this->get("{$file}/admin", $this->as($editor))->assertStatus(200)->json('url');
        $this->assertIsString($url);
        $this->assertStringContainsString('?token=', $url);
        foreach ([$this->custom(...self::without(CustomPermission::EditAnyCollection)),
            $this->member($this->org, Membership::TYPE_CUSTOM, [CustomPermission::EditAnyCollection], status: Membership::STATUS_ACCEPTED),
            $this->member($this->org, Membership::TYPE_CUSTOM, [CustomPermission::EditAnyCollection], status: -126),
            $this->member($this->organization('2.other'), Membership::TYPE_CUSTOM, [CustomPermission::EditAnyCollection])] as $refused) {
            $this->get("{$file}/admin", $this->as($refused))->assertStatus(404)->assertJsonPath('message', 'Cipher is not accessible');
        }
        $this->changeVaultwardenEnvironment(['EXPERIMENTAL_CUSTOM_ROLES' => 'false']);
        $this->get("{$file}/admin", $this->as($editor))->assertStatus(404);
        $this->changeVaultwardenEnvironment(['EXPERIMENTAL_CUSTOM_ROLES' => 'true']);

        // A reader opens an attachment there as well, but not one of a personal item.
        $reader = $this->member($this->org, Membership::TYPE_USER);
        $this->assign($reader, $collection, readOnly: true);
        $this->get("/api/ciphers/{$cipher}/attachment/{$id}/admin", $this->as($reader))->assertStatus(200);
        $this->get("/api/ciphers/{$cipher}/attachment/{$id}/admin", $this->as($this->member($this->org, Membership::TYPE_USER)))
            ->assertStatus(404)->assertJsonPath('message', 'Cipher is not accessible');
        $personal = Cipher::new(2, '2.mine');
        $personal->user_uuid = $reader->user_uuid;
        $personal->save();
        $this->get("/api/ciphers/{$personal->uuid}/attachment/{$id}/admin", $this->as($reader))->assertStatus(404)->assertJsonPath('message', 'Cipher is not owned by an organization');
    }

    public function test_importing_into_an_organization(): void
    {
        $existing = $this->collection($this->org);
        $import = fn (Membership $member, array $collections): TestResponse => $this->postJson("/api/ciphers/import-organization?organizationId={$this->org}", [
            'ciphers' => [$this->note($member->user_uuid)], 'collections' => $collections,
            'collectionRelationships' => $collections === [] ? [] : [['key' => 0, 'value' => 0]],
        ], $this->as($member));
        $new = [['name' => '2.new']];
        $assigned = function (int $type, bool $readOnly, bool $manage) use ($existing): Membership {
            $member = $this->member($this->org, $type);
            $this->assign($member, $existing, readOnly: $readOnly, manage: $manage);

            return $member;
        };

        // Into an existing collection, into a new one, into none.
        foreach ([
            'owner' => [$this->member($this->org, Membership::TYPE_OWNER), [200, 200, 200]],
            'admin' => [$this->member($this->org, Membership::TYPE_ADMIN), [200, 200, 200]],
            'manager with access to all' => [$this->member($this->org, Membership::TYPE_MANAGER, accessAll: true), [200, 200, 200]],
            'writing manager' => [$assigned(Membership::TYPE_MANAGER, false, false), [200, 400, 400]],
            'reading manager' => [$assigned(Membership::TYPE_MANAGER, true, false), [400, 400, 400]],
            'managing user' => [$assigned(Membership::TYPE_USER, false, true), [200, 400, 400]],
            'writing user' => [$assigned(Membership::TYPE_USER, false, false), [400, 400, 400]],
            'custom who edits any' => [$this->custom(CustomPermission::EditAnyCollection), [200, 400, 200]],
            'custom who creates' => [$this->custom(CustomPermission::CreateNewCollections), [400, 200, 400]],
            'custom who imports' => [$this->custom(CustomPermission::AccessImportExport), [400, 200, 200]],
            'custom who manages users' => [$this->custom(CustomPermission::ManageUsers), [400, 400, 400]],
            'accepted owner' => [$this->member($this->org, Membership::TYPE_OWNER, status: Membership::STATUS_ACCEPTED), [400, 400, 400]],
        ] as $who => [$member, $expected]) {
            [$ciphers, $collections] = [Cipher::query()->count(), OrgCollection::query()->count()];
            $this->assertSame($expected, array_map(static fn (array $into): int => $import($member, $into)->getStatusCode(), [[['name' => '2.x', 'id' => $existing]], $new, []]), $who);
            // What is refused leaves nothing behind.
            $this->assertSame([$ciphers + count(array_keys($expected, 200, true)), $collections + ($expected[1] === 200 ? 1 : 0)],
                [Cipher::query()->count(), OrgCollection::query()->count()], $who);
        }

        // A Custom member manages what it created.
        $creator = $this->custom(CustomPermission::CreateNewCollections);
        $import($creator, $new)->assertStatus(200);
        $this->assertCount(1, OrgCollection::findExplicitlyManageableByUser($this->org, $creator->user_uuid));
        // The id of another organization's collection makes a new one here.
        $foreign = $this->collection($this->organization('2.other'));
        $import($this->member($this->org, Membership::TYPE_OWNER), [['name' => '2.y', 'id' => $foreign]])->assertStatus(200);
        $this->assertSame(0, DB::table('ciphers_collections')->where('collection_uuid', $foreign)->count());

        $this->changeVaultwardenEnvironment(['EXPERIMENTAL_CUSTOM_ROLES' => 'false']);
        $import($creator, $new)->assertStatus(400)->assertJsonPath('message', "The current user isn't allowed to create new collections");
    }

    public function test_groups_by_a_custom_member(): void
    {
        $caller = $this->as($this->custom(CustomPermission::ManageGroups));
        $groups = "/api/organizations/{$this->org}/groups";

        // Neither the access to all collections nor the id of the directory connector is theirs to give.
        $id = $this->postJson($groups, ['name' => 'G', 'accessAll' => true, 'externalId' => 'x', 'collections' => [['id' => $this->collection($this->org)]], 'users' => []], $caller)
            ->assertStatus(200)->assertJsonPath('externalId', null)->json('id');
        $this->assertIsString($id);
        $this->putJson("{$groups}/{$id}", ['name' => 'H', 'accessAll' => true, 'collections' => [], 'users' => []], $caller)->assertStatus(200)->assertJsonPath('name', 'H');
        $this->assertFalse(Group::findByUuidAndOrg($id, $this->org)?->access_all);
        $all = $this->group($this->org, accessAll: true);
        $this->putJson("{$groups}/{$all}", ['name' => 'All', 'accessAll' => false, 'collections' => [], 'users' => []], $caller)->assertStatus(200);
        $this->assertTrue(Group::findByUuidAndOrg($all, $this->org)?->access_all);

        $foreign = $this->organization('2.other');
        $this->putJson("{$groups}/{$this->group($foreign, accessAll: false)}", ['name' => 'H', 'collections' => [], 'users' => []], $caller)
            ->assertStatus(400)->assertJsonPath('message', 'Group not found');
        $this->postJson($groups, ['name' => 'G', 'collections' => [['id' => $this->collection($foreign)]], 'users' => []], $caller)
            ->assertStatus(400)->assertJsonPath('message', 'Invalid collection');
        $this->postJson($groups, ['name' => 'G', 'collections' => [], 'users' => [$this->member($foreign, Membership::TYPE_USER)->uuid]], $caller)
            ->assertStatus(400)->assertJsonPath('message', 'Invalid member');

        $this->changeVaultwardenEnvironment(['ORG_GROUPS_ENABLED' => 'false']);
        $this->postJson($groups, ['name' => 'G', 'collections' => [], 'users' => []], $caller)->assertStatus(400)->assertJsonPath('message', 'Group support is disabled');
        $this->get($groups, $caller)->assertStatus(200)->assertJsonPath('data', []);
    }

    /**
     * may_recover_account: who may recover whom.
     */
    public function test_account_recovery(): void
    {
        $this->enablePolicy($this->org, OrgPolicy::TYPE_RESET_PASSWORD);
        $members = [
            $this->member($this->org, Membership::TYPE_OWNER),
            $this->member($this->org, Membership::TYPE_ADMIN),
            $this->member($this->org, Membership::TYPE_MANAGER),
            $this->member($this->org, Membership::TYPE_USER),
            $this->custom(CustomPermission::ManageResetPassword),
            $this->custom(CustomPermission::ManageResetPassword, CustomPermission::ManageUsers),
        ];
        foreach ($members as $member) {
            $member->reset_password_key = '4.recovery';
            $member->save();
        }
        $details = fn (Membership $caller, Membership $target): TestResponse => $this->get("/api/organizations/{$this->org}/users/{$target->uuid}/reset-password-details", $this->as($caller));

        // A row per caller, a column per target, both in the order above.
        foreach (['111111', '011111', '------', '------', '000110', '000111'] as $row => $expected) {
            foreach (str_split($expected) as $column => $allowed) {
                $status = match ($allowed) {
                    '1' => 200,
                    '0' => 400,
                    default => 403,
                };
                $this->assertSame($status, $details($members[$row], $members[$column])->getStatusCode(), "{$row} {$column}");
            }
        }

        // The account also opens the user's other organizations, in which a Custom role has no say. A pending
        // invitation to another one does not count.
        $elsewhere = Membership::new($members[3]->user_uuid, $this->organization('2.other'), null);
        foreach ([Membership::STATUS_INVITED => 200, Membership::STATUS_ACCEPTED => 400, Membership::STATUS_CONFIRMED => 400, -127 => 400, -126 => 400] as $status => $expected) {
            $elsewhere->status = $status;
            $elsewhere->save();
            $details($members[4], $members[3])->assertStatus($expected);
            $details($members[1], $members[3])->assertStatus(200);
        }
        $this->putJson("/api/organizations/{$this->org}/users/{$members[3]->uuid}/recover-account", ['resetTwoFactor' => true], $this->as($members[4]))
            ->assertStatus(400)->assertJsonPath('message', "No permission to reset this user's password");
        $this->assertCount(0, $this->mail->sent);
    }

    /**
     * The V2 upgrades of account recovery stay with owners and admins, whatever the permissions.
     */
    public function test_account_recovery_upgrades_need_an_admin(): void
    {
        $custom = $this->custom(...CustomPermission::cases());
        $admin = $this->member($this->org, Membership::TYPE_ADMIN);
        foreach ([['GET', 'users/keys/pending-v2-upgrades', []], ['POST', 'users/keys/v2-upgrades', ['upgrades' => []]],
            ['POST', 'keys/organization-key-id', ['organizationKeyId' => str_repeat('ab', 16)]]] as $route) {
            $this->send($route, $custom)->assertStatus(401);
            $this->assertContains($this->send($route, $admin)->getStatusCode(), [200, 400], $route[1]);
        }
    }

    public function test_every_member_reads_the_public_key(): void
    {
        $path = "/api/organizations/{$this->org}/public-key";
        foreach ([Membership::STATUS_INVITED, Membership::STATUS_ACCEPTED, Membership::STATUS_CONFIRMED] as $status) {
            $this->get($path, $this->as($this->member($this->org, Membership::TYPE_CUSTOM, status: $status)))->assertStatus(200)->assertJsonPath('publicKey', 'public');
        }
        $unknown = $this->member($this->org, Membership::TYPE_USER);
        Membership::query()->where('uuid', $unknown->uuid)->update(['atype' => 9]);
        foreach ([$unknown, $this->member($this->org, Membership::TYPE_CUSTOM, status: -126), $this->member($this->organization('2.other'), Membership::TYPE_CUSTOM)] as $member) {
            $this->get($path, $this->as($member))->assertStatus(401);
        }
    }

    public function test_events_of_a_cipher(): void
    {
        $cipher = $this->orgCipher($this->org);
        Event::log(Event::CIPHER_CREATED, $cipher, $this->org, $this->user()->uuid, 14, '127.0.0.1');
        $events = fn (Membership $member): TestResponse => $this->get("/api/ciphers/{$cipher}/events?start=2020-01-01T00:00:00Z&end=2099-01-01T00:00:00Z", $this->as($member))->assertStatus(200);

        $reader = $this->custom(CustomPermission::AccessEventLogs);
        foreach ([$reader, $this->member($this->org, Membership::TYPE_ADMIN)] as $member) {
            $events($member)->assertJsonCount(1, 'data');
        }
        foreach ([$this->custom(CustomPermission::EditAnyCollection), $this->member($this->org, Membership::TYPE_MANAGER, accessAll: true),
            $this->member($this->org, Membership::TYPE_ADMIN, status: Membership::STATUS_ACCEPTED), $this->member($this->organization('2.other'), Membership::TYPE_OWNER)] as $member) {
            $events($member)->assertJsonCount(0, 'data');
        }

        // A client may log what it opened in the vault or in a report.
        $collect = fn (Membership $member): TestResponse => $this->postJson('/events/collect', [['type' => 1107, 'date' => '2026-12-01T00:00:00Z', 'cipherId' => $cipher]], $this->as($member))
            ->assertStatus(200);
        $collect($reader);
        $this->assertSame(1, Event::query()->count());
        $collect($this->custom(CustomPermission::EditAnyCollection));
        $this->assertSame(2, Event::query()->count());

        $this->changeVaultwardenEnvironment(['EXPERIMENTAL_CUSTOM_ROLES' => 'false']);
        $events($reader)->assertJsonCount(0, 'data');
    }

    public function test_the_profile_shows_the_permissions(): void
    {
        $member = $this->custom(CustomPermission::AccessReports);
        $permissions = fn (): array => (array) $this->get('/api/accounts/profile', $this->as($member))->assertJsonPath('organizations.0.type', 4)
            ->assertJsonPath('organizations.0.useMyItems', true)->assertJsonPath('organizations.0.limitCollectionCreation', true)->json('organizations.0.permissions');
        $this->assertSame(['accessReports'], array_keys(array_filter($permissions())));
        $this->assertCount(12, $permissions());

        $this->changeVaultwardenEnvironment(['EXPERIMENTAL_CUSTOM_ROLES' => 'false']);
        $this->assertSame([], array_filter($permissions()));
    }

    /**
     * @param  array{string, string, array<string, mixed>}  $route
     * @return TestResponse<Response>
     */
    private function send(array $route, Membership $member): TestResponse
    {
        [$method, $path, $body] = $route;
        $path = strtr($path, ['{member}' => $this->member($this->org, Membership::TYPE_USER)->uuid, '{group}' => $this->group($this->org, accessAll: false)]);

        return $this->json($method, "/api/organizations/{$this->org}/{$path}", $body, $this->as($member));
    }

    /**
     * The status of a request that leaves the database as it was, for the next one.
     *
     * @param  Closure(): TestResponse<Response>  $request
     */
    private function rolledBack(Closure $request): int
    {
        DB::beginTransaction();
        try {
            return $request()->getStatusCode();
        } finally {
            DB::rollBack();
        }
    }

    private function custom(CustomPermission ...$permissions): Membership
    {
        return $this->member($this->org, Membership::TYPE_CUSTOM, array_values($permissions));
    }

    /**
     * @return list<CustomPermission>
     */
    private static function without(CustomPermission $permission): array
    {
        return array_values(array_filter(CustomPermission::cases(), static fn (CustomPermission $other): bool => $other !== $permission));
    }

    private function group(string $orgUuid, bool $accessAll): string
    {
        $group = Group::new($orgUuid, 'Group', $accessAll, null);
        $group->save();

        return $group->uuid;
    }
}
