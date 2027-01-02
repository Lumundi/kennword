<?php

namespace Tests\Differential;

use Tests\Attributes\Parity;

/**
 * Custom roles on the pair with EXPERIMENTAL_CUSTOM_ROLES (VW_FEATURES_*): for
 * each permission what the member may do and what not.
 */
class CustomRoleTest extends DifferentialTestCase
{
    private const array PERMISSIONS = ['manageUsers', 'manageGroups', 'managePolicies', 'createNewCollections', 'editAnyCollection', 'deleteAnyCollection',
        'accessEventLogs', 'accessImportExport', 'accessReports', 'manageResetPassword'];

    #[Parity('config:EXPERIMENTAL_CUSTOM_ROLES')]
    #[Parity('route:GET /api/ciphers/organization-details/assigned')]
    #[Parity('route:GET /api/ciphers/{cipher_id}/attachment/{attachment_id}/admin')]
    public function test_each_permission(): void
    {
        $this->assertSameFlowsOn((string) getenv('VW_FEATURES_REFERENCE_URL'), (string) getenv('VW_FEATURES_SUBJECT_URL'), function (Server $server): array {
            [$owner, $ownerId] = CipherTest::session($server, 'roles-owner@example.com');
            [$custom, $customUserId] = CipherTest::session($server, 'roles-custom@example.com');
            CipherTest::session($server, 'roles-user@example.com');
            $org = $server->json('POST', '/api/organizations', OrganizationTest::org(), $owner)->jsonString('id');
            $path = "/api/organizations/{$org}";
            $customId = OrganizationTest::addMember($server, $owner, $org, 'roles-custom@example.com');
            $userId = OrganizationTest::addMember($server, $owner, $org, 'roles-user@example.com');
            $ownerMemberId = OrganizationTest::memberIds($server->send('GET', "{$path}/users", $owner))['roles-owner@example.com'];
            $collection = $server->send('GET', "{$path}/collections", $owner)->jsonString('data.0.id');
            $group = $server->json('POST', "{$path}/groups", ['name' => 'Group', 'collections' => [], 'users' => []], $owner)->jsonString('id');
            $cipher = $server->json('POST', '/api/ciphers/create', ['cipher' => OrganizationTest::note($ownerId, '2.shared', ['organizationId' => $org]),
                'collectionIds' => [$collection]], $owner)->jsonString('id');
            $attachment = $server->json('POST', "/api/ciphers/{$cipher}/attachment/v2", ['key' => '2.key', 'fileName' => '2.name', 'fileSize' => 5], $owner)->jsonString('attachmentId');
            $range = 'start=2099-01-01T00:00:00Z&end=2099-01-02T00:00:00Z';
            $steps = [];

            foreach ([[], ...array_map(static fn (string $permission): array => [$permission], self::PERMISSIONS)] as $permissions) {
                $as = $permissions[0] ?? 'none';
                $steps["{$as}: edit"] = $server->json('PUT', "{$path}/users/{$customId}", ['type' => 4, 'collections' => [], 'permissions' => array_fill_keys($permissions, true)], $owner);
                $steps["{$as}: member"] = $server->send('GET', "{$path}/users/{$customId}", $owner);
                $steps["{$as}: profile"] = $server->send('GET', '/api/accounts/profile', $custom);
                foreach ([
                    "{$path}/users", "{$path}/users/mini-details", "{$path}/users/{$userId}", "{$path}/collections", "{$path}/collections/details",
                    "{$path}/collections/{$collection}/details", "{$path}/collections/{$collection}/users", "{$path}/groups", "{$path}/groups/details", "{$path}/groups/{$group}",
                    "{$path}/groups/{$group}/details", "{$path}/groups/{$group}/users", "{$path}/policies", "{$path}/policies/2", "{$path}/events?{$range}",
                    "{$path}/users/{$userId}/events?{$range}", "{$path}/export", "{$path}/users/{$userId}/reset-password-details", "/api/ciphers/{$cipher}",
                    "/api/ciphers/{$cipher}/admin", "/api/ciphers/{$cipher}/events?{$range}", "/api/ciphers/{$cipher}/attachment/{$attachment}/admin",
                    "/api/ciphers/organization-details?organizationId={$org}", "/api/ciphers/organization-details/assigned?organizationId={$org}", '/api/ciphers',
                ] as $index => $route) {
                    $steps["{$as}: GET {$index}"] = self::withoutOrder($server->send('GET', $route, $custom));
                }
                $note = OrganizationTest::note($customUserId, '2.by-custom', ['organizationId' => $org]);
                $steps["{$as}: update cipher"] = $server->json('PUT', "/api/ciphers/{$cipher}", $note, $custom);
                $steps["{$as}: update cipher as admin"] = $server->json('PUT', "/api/ciphers/{$cipher}/admin", $note, $custom);
                $steps["{$as}: collections as admin"] = $server->json('PUT', "/api/ciphers/{$cipher}/collections-admin", ['collectionIds' => [$collection]], $custom);
                $steps["{$as}: create cipher as admin"] = $server->json('POST', '/api/ciphers/admin', ['cipher' => $note, 'collectionIds' => [$collection]], $custom);
                $steps["{$as}: trash as admin"] = $server->send('PUT', "/api/ciphers/{$cipher}/delete-admin", $custom);
                $steps["{$as}: restore as admin"] = $server->send('PUT', "/api/ciphers/{$cipher}/restore-admin", $custom);
                $steps["{$as}: create collection"] = $server->json('POST', "{$path}/collections", ['name' => "2.by-{$as}", 'groups' => [], 'users' => []], $custom);
                $steps["{$as}: bulk access"] = $server->json('POST', "{$path}/collections/bulk-access", ['collectionIds' => [$collection], 'groups' => [], 'users' => []], $custom);
                $steps["{$as}: create group"] = $server->json('POST', "{$path}/groups", ['name' => "By {$as}", 'accessAll' => true, 'externalId' => 'x', 'collections' => [], 'users' => []], $custom);
                $steps["{$as}: policy"] = $server->json('PUT', "{$path}/policies/2", ['policy' => ['enabled' => true, 'data' => null]], $custom);
                $steps["{$as}: edit user"] = $server->json('PUT', "{$path}/users/{$userId}", ['type' => 2, 'collections' => []], $custom);
                $steps["{$as}: grant a permission"] = $server->json('PUT', "{$path}/users/{$userId}", ['type' => 4, 'permissions' => ['accessReports' => true]], $custom);
                $steps["{$as}: make an admin"] = $server->json('PUT', "{$path}/users/{$userId}", ['type' => 1], $custom);
                $steps["{$as}: revoke the owner"] = $server->send('PUT', "{$path}/users/{$ownerMemberId}/revoke", $custom);
                $steps["{$as}: remove the owner"] = $server->send('DELETE', "{$path}/users/{$ownerMemberId}", $custom);
                $steps["{$as}: remove itself"] = $server->send('DELETE', "{$path}/users/{$customId}", $custom);
                $steps["{$as}: import"] = $server->json('POST', "/api/ciphers/import-organization?organizationId={$org}", ['ciphers' => [], 'collections' => [['name' => "2.import-{$as}"]],
                    'collectionRelationships' => []], $custom);
                $server->json('PUT', "{$path}/users/{$userId}", ['type' => 2, 'collections' => []], $owner);
            }

            $steps['malformed permission'] = $server->json('PUT', "{$path}/users/{$customId}", ['type' => 4, 'permissions' => ['manageUsers' => 'yes']], $owner);
            // The manager and the custom role.
            $steps['to manager'] = $server->json('PUT', "{$path}/users/{$customId}", ['type' => 3], $owner);
            $steps['manager stays'] = $server->json('PUT', "{$path}/users/{$customId}", ['type' => 4, 'permissions' => []], $owner);
            $steps['manager'] = $server->send('GET', "{$path}/users/{$customId}", $owner);
            $steps['manager to custom'] = $server->json('PUT', "{$path}/users/{$customId}", ['type' => 4, 'permissions' => ['deleteAnyCollection' => true]], $owner);
            $steps['deletes a collection'] = $server->send('DELETE', "{$path}/collections/{$collection}", $custom);

            return $steps;
        });
    }

    public function test_managing_a_collection_as_a_user(): void
    {
        $this->assertSameFlowsOn((string) getenv('VW_FEATURES_REFERENCE_URL'), (string) getenv('VW_FEATURES_SUBJECT_URL'), function (Server $server): array {
            [$owner, $ownerId] = CipherTest::session($server, 'manage-owner@example.com');
            [$user, $userUserId] = CipherTest::session($server, 'manage-user@example.com');
            $org = $server->json('POST', '/api/organizations', OrganizationTest::org(), $owner)->jsonString('id');
            $path = "/api/organizations/{$org}";
            $userId = OrganizationTest::addMember($server, $owner, $org, 'manage-user@example.com');
            $other = $server->send('GET', "{$path}/collections", $owner)->jsonString('data.0.id');
            $access = static fn (bool $readOnly, bool $hidePasswords, bool $manage): array => [['id' => $userId, 'readOnly' => $readOnly, 'hidePasswords' => $hidePasswords, 'manage' => $manage]];
            $managed = $server->json('POST', "{$path}/collections", ['name' => '2.managed', 'groups' => [], 'users' => $access(true, false, true)], $owner)->jsonString('id');
            $hidden = $server->json('POST', "{$path}/collections", ['name' => '2.hidden', 'groups' => [], 'users' => $access(false, true, false)], $owner)->jsonString('id');
            $create = static fn (string $name, string ...$collections): string => $server->json('POST', '/api/ciphers/create',
                ['cipher' => OrganizationTest::note($ownerId, $name, ['organizationId' => $org]), 'collectionIds' => $collections], $owner)->jsonString('id');
            $ciphers = ['managed' => $create('2.managed', $managed), 'hidden' => $create('2.hidden', $hidden), 'both' => $create('2.both', $managed, $hidden)];
            $steps = [];

            foreach ($ciphers as $name => $cipher) {
                $steps["{$name}: read"] = self::withoutOrder($server->send('GET', "/api/ciphers/{$cipher}", $user));
                $steps["{$name}: update"] = self::withoutOrder($server->json('PUT', "/api/ciphers/{$cipher}", OrganizationTest::note($userUserId, "2.{$name}", ['organizationId' => $org]), $user));
                $steps["{$name}: bulk collections"] = $server->json('POST', '/api/ciphers/bulk-collections', ['organizationId' => $org, 'cipherIds' => [$cipher],
                    'collectionIds' => [$hidden], 'removeCollections' => false], $user);
                $steps["{$name}: trash"] = $server->send('PUT', "/api/ciphers/{$cipher}/delete", $user);
                $steps["{$name}: restore"] = self::withoutOrder($server->send('PUT', "/api/ciphers/{$cipher}/restore", $user));
            }
            $steps['sync'] = OrganizationTest::sortedSync($server->send('GET', '/api/sync?excludeDomains=true', $user));
            $steps['collections'] = $server->send('GET', "{$path}/collections", $user);
            $steps['collections in detail'] = $server->send('GET', "{$path}/collections/details", $user);
            $steps['groups'] = $server->send('GET', "{$path}/groups", $user);
            $steps['group details'] = $server->send('GET', "{$path}/groups/details", $user);
            $steps['mini details'] = $server->send('GET', "{$path}/users/mini-details", $user);
            $steps['members'] = $server->send('GET', "{$path}/users", $user);
            $steps['edit another collection'] = $server->json('PUT', "{$path}/collections/{$other}", ['name' => '2.x', 'groups' => [], 'users' => []], $user);
            $steps['create a collection'] = $server->json('POST', "{$path}/collections", ['name' => '2.x', 'groups' => [], 'users' => []], $user);
            $steps['bulk access without collections'] = $server->json('POST', "{$path}/collections/bulk-access", ['collectionIds' => [], 'groups' => [], 'users' => []], $user);
            $steps['bulk access twice the same'] = $server->json('POST', "{$path}/collections/bulk-access", ['collectionIds' => [$managed, $managed], 'groups' => [], 'users' => []], $user);
            $steps['bulk access to another collection'] = $server->json('POST', "{$path}/collections/bulk-access", ['collectionIds' => [$managed, $other], 'groups' => [], 'users' => []], $user);
            $steps['delete it'] = $server->send('DELETE', "{$path}/collections/{$managed}", $user);
            $steps['delete it in bulk'] = $server->json('DELETE', "{$path}/collections", ['ids' => [$managed]], $user);
            $steps['edit it'] = $server->json('PUT', "{$path}/collections/{$managed}", ['name' => '2.edited', 'groups' => [], 'users' => []], $user);
            $steps['edit it again'] = $server->json('PUT', "{$path}/collections/{$managed}", ['name' => '2.x', 'groups' => [], 'users' => []], $user);

            return $steps;
        });
    }

    /**
     * Lists the databases return in no particular order, sorted by what does not differ between the servers.
     */
    private static function withoutOrder(Exchange $exchange): Exchange
    {
        return is_array($exchange->json('data')) && $exchange->json('data.0.name') !== null ? OrganizationTest::byName($exchange) : $exchange;
    }
}
