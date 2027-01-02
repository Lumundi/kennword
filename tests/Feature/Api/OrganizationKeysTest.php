<?php

namespace Tests\Feature\Api;

use App\Auth\AuthMethod;
use App\Auth\Jwt;
use App\Auth\LoginClaims;
use App\Models\Device;
use App\Models\Event;
use App\Models\Membership;
use App\Models\Organization;
use App\Models\User;
use App\Support\Random;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Attributes\Parity;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\Support\EncryptionFixtures;
use Tests\TestCase;

/**
 * The organization's keys and the account recovery V2 upgrade
 * (src/api/core/organizations.rs).
 */
class OrganizationKeysTest extends TestCase
{
    use UsesVaultwardenDatabase;

    private const string TOKEN = '{"wrappedUserKey1":"7.one","wrappedUserKey2":"2.two"}';

    private Organization $org;

    /**
     * @var array<string, string>
     */
    private array $owner;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000', 'ORG_EVENTS_ENABLED' => 'true'];
    }

    #[DataProvider('drivers')]
    #[Parity('route:POST /api/organizations/{org_id}/keys/organization-key-id')]
    public function test_the_id_of_the_organization_key(string $driver): void
    {
        $this->createOrganization($driver);
        $path = "/api/organizations/{$this->org->uuid}/keys/organization-key-id";
        [, $member] = $this->member('user@example.com', Membership::TYPE_USER);

        $this->get('/api/sync', $this->owner)->assertJsonPath('profile.organizations.0.organizationKeyId', null);
        $this->postJson($path, ['organizationKeyId' => EncryptionFixtures::KEY_ID], $member)->assertStatus(401);
        $this->postJson($path, ['organizationKeyId' => 'x'], $this->owner)->assertStatus(422);
        $this->postJson($path, ['organizationKeyId' => EncryptionFixtures::KEY_ID], $this->owner)->assertStatus(200)->assertContent('');
        $this->postJson($path, ['organizationKeyId' => EncryptionFixtures::KEY_ID], $this->owner)->assertStatus(200);
        $this->postJson($path, ['organizationKeyId' => EncryptionFixtures::NEW_KEY_ID], $this->owner)
            ->assertStatus(409)->assertJsonPath('message', 'Organization key id is already set.');
        $this->get('/api/sync', $this->owner)->assertJsonPath('profile.organizations.0.organizationKeyId', EncryptionFixtures::KEY_ID);

        // A copy read earlier does not put the old id back.
        $this->org->name = '2.renamed';
        $this->org->save();
        $stored = Organization::findByUuid($this->org->uuid);
        $this->assertSame(['2.renamed', EncryptionFixtures::KEY_ID], [$stored?->name, $stored?->key_id]);
    }

    #[Parity('route:GET /api/organizations/{org_id}/private-key')]
    public function test_the_private_key(): void
    {
        $this->createOrganization('sqlite');
        [, $member] = $this->member('user@example.com', Membership::TYPE_USER);
        $this->get("/api/organizations/{$this->org->uuid}/private-key", $this->owner)->assertStatus(200)
            ->assertExactJson(['object' => 'organizationPrivateKey', 'privateKey' => '2.org-private']);
        $this->get("/api/organizations/{$this->org->uuid}/private-key", $member)->assertStatus(401);
    }

    #[Parity('route:GET /api/organizations/{org_id}/public-key')]
    #[Parity('route:GET /api/organizations/{org_id}/keys')]
    public function test_the_public_key_is_for_members(): void
    {
        $this->createOrganization('sqlite');
        [$revoked, $auth] = $this->member('revoked@example.com', Membership::TYPE_USER);
        [$invited, $joining] = $this->member('invited@example.com', Membership::TYPE_USER);
        $invited->status = Membership::STATUS_INVITED;
        $invited->save();

        foreach (['public-key', 'keys'] as $name) {
            $path = "/api/organizations/{$this->org->uuid}/{$name}";
            $this->get($path, $auth)->assertStatus(200)->assertExactJson(['object' => 'organizationPublicKey', 'publicKey' => 'org-public']);
            $this->get($path, $joining)->assertStatus(200);
            $this->get($path)->assertStatus(401);
        }
        $revoked->revoke();
        $revoked->save();
        $this->getJson("/api/organizations/{$this->org->uuid}/public-key", $auth)
            ->assertStatus(401)->assertJsonPath('message', 'You need to be a Member of the Organization to call this endpoint');

        // An SSO user without keys gets one for the organization that stands in for none, always the same.
        $fake = '/api/organizations/00000000-01dc-01dc-01dc-000000000000/public-key';
        $key = $this->get($fake, $auth)->assertStatus(200)->json('publicKey');
        $this->assertIsString($key);
        $this->assertNotFalse(openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n".chunk_split($key, 64, "\n").'-----END PUBLIC KEY-----'));
        $this->assertSame($key, $this->get($fake, $joining)->json('publicKey'));
        $user = User::findByUuid($revoked->user_uuid);
        $this->assertNotNull($user);
        $user->private_key = '2.private';
        $user->save();
        $this->getJson($fake, $auth)->assertStatus(401);
    }

    #[DataProvider('drivers')]
    #[Parity('route:GET /api/organizations/{org_id}/users/keys/pending-v2-upgrades')]
    #[Parity('route:POST /api/organizations/{org_id}/users/keys/v2-upgrades')]
    public function test_the_account_recovery_upgrade(string $driver): void
    {
        $this->createOrganization($driver);
        $users = "/api/organizations/{$this->org->uuid}/users/keys";
        [, $admin] = $this->member('admin@example.com', Membership::TYPE_ADMIN);
        [, $user] = $this->member('user@example.com', Membership::TYPE_USER);
        [$first] = $this->member('first@example.com', Membership::TYPE_USER, self::TOKEN);
        [$second] = $this->member('second@example.com', Membership::TYPE_USER, 'broken');
        $second->revoke();
        $second->save();
        [$otherOwner] = $this->member('owner2@example.com', Membership::TYPE_OWNER, self::TOKEN);
        // Not accepted yet.
        [$invited] = $this->member('invited@example.com', Membership::TYPE_USER, self::TOKEN);
        $invited->status = Membership::STATUS_INVITED;
        $invited->save();

        $this->get("{$users}/pending-v2-upgrades", $user)->assertStatus(401);
        $pending = $this->get("{$users}/pending-v2-upgrades", $admin)->assertStatus(200)->assertJsonPath('object', 'list')->assertJsonPath('continuationToken', null)
            ->assertJsonCount(2, 'data');
        $data = array_column((array) $pending->json('data'), null, 'organizationUserId');
        $this->assertEquals(['object' => 'organizationUserPendingV2Upgrade', 'organizationUserId' => $first->uuid, 'userKeyId' => EncryptionFixtures::KEY_ID,
            'accountRecoveryKey' => '4.reset', 'v2UpgradeToken' => ['wrappedUserKey1' => '7.one', 'wrappedUserKey2' => '2.two']], $data[$first->uuid] ?? null);
        $this->assertNull(((array) ($data[$second->uuid] ?? null))['v2UpgradeToken'] ?? null);
        $this->get("{$users}/pending-v2-upgrades", $this->owner)->assertJsonCount(3, 'data');
        $this->get("{$users}/pending-v2-upgrades?continuationToken=".max($first->uuid, $second->uuid), $admin)->assertJsonCount(0, 'data');

        $upgrade = static fn (Membership $member, ?string $key = '4.bmV3', string $keyId = EncryptionFixtures::KEY_ID): array => [
            'organizationUserId' => $member->uuid, 'userKeyId' => $keyId, 'accountRecoveryKey' => $key];
        foreach ([
            [400, 'The field Upgrades must contain between 1 and 100 entries.', []],
            [400, 'The field Upgrades must contain between 1 and 100 entries.', array_fill(0, 101, $upgrade($first))],
            [400, 'An organization user can only be upgraded once per request.', [$upgrade($first), $upgrade($first)]],
            [400, 'The field AccountRecoveryKey is not a valid encrypted string.', [$upgrade($first, '2.bmV3')]],
            // One that an admin may not recover stops all of them.
            [404, 'Resource not found.', [$upgrade($first), $upgrade($otherOwner)]],
            [404, 'Resource not found.', [$upgrade($first), [...$upgrade($second), 'organizationUserId' => Random::uuid()]]],
        ] as [$status, $message, $upgrades]) {
            $this->postJson("{$users}/v2-upgrades", ['upgrades' => $upgrades], $admin)->assertStatus($status)->assertJsonPath('message', $message);
        }
        $this->postJson("{$users}/v2-upgrades", ['upgrades' => [$upgrade($first)]], $user)->assertStatus(401);
        // Rotated again since the read: stays pending.
        $this->postJson("{$users}/v2-upgrades", ['upgrades' => [$upgrade($first, keyId: EncryptionFixtures::NEW_KEY_ID)]], $admin)->assertStatus(200);
        $this->assertSame(['4.reset', self::TOKEN], $this->recovery($first));

        $this->postJson("{$users}/v2-upgrades", ['upgrades' => [$upgrade($first), $upgrade($second, null)]], $admin)->assertStatus(200)->assertContent('');
        $this->assertSame(['4.bmV3', null], $this->recovery($first));
        $this->assertSame([null, null], $this->recovery($second));
        $this->assertSame([$second->uuid], Event::query()->where('event_type', Event::ORGANIZATION_USER_RESET_PASSWORD_WITHDRAW)->pluck('org_user_uuid')->all());
        // The token is used up.
        $this->postJson("{$users}/v2-upgrades", ['upgrades' => [$upgrade($first, '4.b3RoZXI=')]], $admin)->assertStatus(200);
        $this->assertSame(['4.bmV3', null], $this->recovery($first));
        $this->postJson("{$users}/v2-upgrades", ['upgrades' => [$upgrade($otherOwner)]], $this->owner)->assertStatus(200);
        $this->assertSame(['4.bmV3', null], $this->recovery($otherOwner));
    }

    public function test_the_pending_upgrades_come_in_pages(): void
    {
        $this->createOrganization('sqlite');
        for ($i = 0; $i < 101; $i++) {
            $this->member("user{$i}@example.com", Membership::TYPE_USER, self::TOKEN);
        }
        $path = "/api/organizations/{$this->org->uuid}/users/keys/pending-v2-upgrades";
        $page = $this->get($path, $this->owner)->assertJsonCount(100, 'data');
        $after = $page->json('continuationToken');
        $this->assertIsString($after);
        $page->assertJsonPath('data.99.organizationUserId', $after);
        $this->get("{$path}?continuationToken={$after}", $this->owner)->assertJsonCount(1, 'data')->assertJsonPath('continuationToken', null);
    }

    /**
     * @return array{?string, ?string}
     */
    private function recovery(Membership $member): array
    {
        $stored = Membership::findByUuid($member->uuid);

        return [$stored?->reset_password_key, $stored?->v2_upgrade_token];
    }

    private function createOrganization(string $driver): void
    {
        $this->useDatabase($driver);
        $this->org = Organization::new('2.org', 'billing@example.com', '2.org-private', 'org-public');
        $this->org->save();
        [, $this->owner] = $this->member('owner@example.com', Membership::TYPE_OWNER);
    }

    /**
     * @return array{Membership, array<string, string>}
     */
    private function member(string $email, int $type, ?string $upgradeToken = null): array
    {
        $user = User::new($email);
        $user->key_id = EncryptionFixtures::KEY_ID;
        $user->save();
        $member = Membership::new($user->uuid, $this->org->uuid, null);
        $member->status = Membership::STATUS_CONFIRMED;
        $member->atype = $type;
        $member->akey = '4.org-key';
        $member->reset_password_key = $upgradeToken === null ? null : '4.reset';
        $member->v2_upgrade_token = $upgradeToken;
        $member->save();

        $device = Device::new(Random::uuid(), $user->uuid, 'cli', 25);
        $device->save();
        $jwt = $this->app->make(Jwt::class);

        return [$member, ['Authorization' => 'Bearer '.LoginClaims::default($device, $user, AuthMethod::Password, 'cli', $jwt)->token($jwt)]];
    }
}
