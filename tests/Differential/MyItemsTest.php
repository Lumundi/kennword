<?php

namespace Tests\Differential;

use Tests\Attributes\Parity;

/**
 * My Items, the default user collections of the organization data ownership
 * policy, and the shared folder routes, on both servers.
 */
class MyItemsTest extends DifferentialTestCase
{
    /**
     * An encrypted string, as the clients send for the name.
     */
    public const string NAME = '2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

    #[Parity('route:PUT /api/organizations/{org_id}/users/revoke-self')]
    #[Parity('route:PUT /api/ciphers/{cipher_id}/shared-folders')]
    #[Parity('route:PUT /api/ciphers/{cipher_id}/shared-folders_v2')]
    #[Parity('route:PUT /api/ciphers/{cipher_id}/shared-folders-admin')]
    #[Parity('route:POST /api/ciphers/bulk-shared-folders')]
    public function test_my_items(): void
    {
        $this->assertSameFlows(function (Server $server): array {
            [$owner, $ownerId] = CipherTest::session($server, 'myitems-owner@example.com');
            [$member, $memberUserId] = CipherTest::session($server, 'myitems-member@example.com');
            [$late] = CipherTest::session($server, 'myitems-late@example.com');
            $org = $server->json('POST', '/api/organizations', OrganizationTest::org(), $owner)->jsonString('id');
            $path = "/api/organizations/{$org}";
            $memberId = OrganizationTest::addMember($server, $owner, $org, 'myitems-member@example.com');
            $shared = $server->json('POST', "{$path}/collections", ['name' => '2.shared', 'groups' => [], 'users' => [['id' => $memberId]]], $owner)->jsonString('id');
            $policy = static fn (bool $enabled, ?string $name): array => ['policy' => ['enabled' => $enabled, 'data' => null], 'metadata' => ['defaultUserCollectionName' => $name]];
            $steps = [];

            $steps['revoke self without the policy'] = $server->send('PUT', "{$path}/users/revoke-self", $member);
            $steps['policy with a plain name'] = $server->json('PUT', "{$path}/policies/5", $policy(true, 'plain'), $owner);
            $steps['policy with a long name'] = $server->json('PUT', "{$path}/policies/5", $policy(true, str_repeat('x', 1001)), $owner);
            $steps['policy'] = $server->json('PUT', "{$path}/policies/5", $policy(true, self::NAME), $owner);
            $collections = $steps['member collections'] = OrganizationTest::byName($server->send('GET', '/api/collections', $member));
            $mine = '';
            foreach ((array) $collections->json('data') as $collection) {
                if (is_array($collection) && ($collection['type'] ?? null) === 1 && is_string($collection['id'] ?? null)) {
                    $mine = $collection['id'];
                }
            }
            $steps['owner collections'] = OrganizationTest::byName($server->send('GET', '/api/collections', $owner));
            $steps['organization collections'] = OrganizationTest::byName($server->send('GET', "{$path}/collections", $owner));
            $steps['organization collections in detail'] = OrganizationTest::byName($server->send('GET', "{$path}/collections/details", $owner));
            $steps['the member with collections'] = $server->send('GET', "{$path}/users/{$memberId}?includeCollections=true", $owner);

            // Somebody who joins later.
            $server->json('POST', "{$path}/users/invite", ['emails' => ['myitems-late@example.com'], 'groups' => [], 'type' => 2], $owner);
            $lateId = OrganizationTest::memberIds($server->send('GET', "{$path}/users", $owner))['myitems-late@example.com'];
            $steps['confirm with a plain name'] = $server->json('POST', "{$path}/users/{$lateId}/confirm", ['key' => '4.k', 'defaultUserCollectionName' => 'plain'], $owner);
            $steps['confirm'] = $server->json('POST', "{$path}/users/{$lateId}/confirm", ['key' => '4.k', 'defaultUserCollectionName' => self::NAME], $owner);
            $steps['late collections'] = $server->send('GET', '/api/collections', $late);

            $steps['member creates'] = $created = $server->json('POST', '/api/ciphers/create', ['cipher' => OrganizationTest::note($memberUserId, '2.mine', ['organizationId' => $org]),
                'collectionIds' => [$mine]], $member);
            $cipher = $created->jsonString('id');
            $steps['owner creates in them'] = $server->json('POST', '/api/ciphers/create', ['cipher' => OrganizationTest::note($ownerId, '2.x', ['organizationId' => $org]), 'collectionIds' => [$mine]], $owner);
            $steps['owner creates in them as admin'] = $server->json('POST', '/api/ciphers/admin', ['cipher' => OrganizationTest::note($ownerId, '2.x', ['organizationId' => $org]), 'collectionIds' => [$mine]], $owner);
            $steps['member sync'] = OrganizationTest::sortedSync($server->send('GET', '/api/sync?excludeDomains=true', $member));
            $steps['owner sync'] = OrganizationTest::sortedSync($server->send('GET', '/api/sync?excludeDomains=true', $owner));
            $steps['owner reads'] = $server->send('GET', "/api/ciphers/{$cipher}", $owner);
            $steps['owner reads as admin'] = $server->send('GET', "/api/ciphers/{$cipher}/admin", $owner);
            $steps['organization details'] = $server->send('GET', "/api/ciphers/organization-details?organizationId={$org}", $owner);
            $steps['organization details with member items'] = $server->send('GET', "/api/ciphers/organization-details?organizationId={$org}&includeMemberItems=true", $owner);
            $steps['export'] = $server->send('GET', "{$path}/export", $owner);
            $steps['owner shares it'] = $server->json('PUT', "/api/ciphers/{$cipher}/shared-folders-admin", ['sharedFolderIds' => [$shared]], $owner);
            $steps['owner shares it in bulk'] = $server->json('POST', '/api/ciphers/bulk-shared-folders', ['organizationId' => $org, 'cipherIds' => [$cipher],
                'sharedFolderIds' => [$shared], 'removeSharedFolders' => false], $owner);

            $steps['edit'] = $server->json('PUT', "{$path}/collections/{$mine}", ['name' => '2.x', 'groups' => [], 'users' => []], $owner);
            $steps['delete'] = $server->send('DELETE', "{$path}/collections/{$mine}", $owner);
            $steps['bulk delete'] = $server->json('DELETE', "{$path}/collections", ['ids' => [$shared, $mine]], $owner);
            $steps['bulk access'] = $server->json('POST', "{$path}/collections/bulk-access", ['collectionIds' => [$mine], 'groups' => [], 'users' => []], $owner);
            $steps['invite into them'] = $server->json('POST', "{$path}/users/invite", ['emails' => ['myitems-new@example.com'], 'groups' => [], 'type' => 2, 'collections' => [['id' => $mine]]], $owner);

            $steps['member moves it out'] = $server->json('PUT', "/api/ciphers/{$cipher}/shared-folders", ['sharedFolderIds' => [$shared]], $member);
            $steps['and back'] = $server->json('PUT', "/api/ciphers/{$cipher}/shared-folders_v2", ['sharedFolderIds' => [$shared, $mine]], $member);
            $steps['and back in bulk'] = $server->json('POST', '/api/ciphers/bulk-shared-folders', ['organizationId' => $org, 'cipherIds' => [$cipher],
                'sharedFolderIds' => [$mine], 'removeSharedFolders' => false], $member);
            $steps['out of everything'] = $server->json('PUT', "/api/ciphers/{$cipher}/shared-folders_v2", ['sharedFolderIds' => []], $member);
            $server->json('POST', '/api/ciphers/create', ['cipher' => OrganizationTest::note($memberUserId, '2.again', ['organizationId' => $org]), 'collectionIds' => [$mine]], $member);

            $steps['revoke self'] = $server->send('PUT', "{$path}/users/revoke-self", $member);
            $steps['revoke self again'] = $server->send('PUT', "{$path}/users/revoke-self", $member);
            $steps['owner revokes itself'] = $server->send('PUT', "{$path}/users/revoke-self", $owner);
            $steps['remove the member'] = $server->send('DELETE', "{$path}/users/{$memberId}", $owner);
            $steps['former items'] = OrganizationTest::byName($server->send('GET', "{$path}/collections", $owner));
            $steps['rename them'] = $server->json('PUT', "{$path}/collections/{$mine}", ['groups' => [], 'users' => []], $owner);
            $steps['owner sync at last'] = OrganizationTest::sortedSync($server->send('GET', '/api/sync?excludeDomains=true', $owner));

            return $steps;
        });
    }
}
