<?php

namespace Tests\Feature\Api;

use App\Auth\AuthMethod;
use App\Auth\Jwt;
use App\Auth\LoginClaims;
use App\Mail\Transport;
use App\Models\Device;
use App\Models\Event;
use App\Models\Membership;
use App\Models\Send;
use App\Models\User;
use App\Support\Random;
use Illuminate\Http\UploadedFile;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Attributes\Parity;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\Fakes\MailTransportFake;
use Tests\TestCase;

/**
 * The organization event log with ORG_EVENTS_ENABLED (src/api/core/events.rs).
 */
class EventTest extends TestCase
{
    use UsesVaultwardenDatabase;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000', 'ORG_EVENTS_ENABLED' => 'true'];
    }

    public function test_events_are_logged_and_listed(): void
    {
        $this->useDatabase('sqlite');
        $owner = User::new('owner@example.com');
        $owner->setPassword('hash', 'user-key', false, null);
        $owner->save();
        $device = Device::new(Random::uuid(), $owner->uuid, 'cli', 8);
        $device->save();
        $jwt = $this->app->make(Jwt::class);
        $auth = ['Authorization' => 'Bearer '.LoginClaims::default($device, $owner, AuthMethod::Password, 'cli', $jwt)->token($jwt)];

        $org = $this->postJson('/api/organizations', ['billingEmail' => 'billing@example.com', 'collectionName' => '2.first',
            'key' => '4.owner-key', 'name' => '2.org', 'planType' => 0], $auth)->json('id');
        $this->assertIsString($org);
        $collection = $this->postJson("/api/organizations/{$org}/collections", ['name' => '2.second', 'groups' => [], 'users' => []], $auth)->json('id');
        $this->assertIsString($collection);
        $cipher = $this->postJson('/api/ciphers/create', ['cipher' => ['type' => 2, 'name' => '2.note', 'encryptedFor' => $owner->uuid, 'secureNote' => ['type' => 0],
            'organizationId' => $org], 'collectionIds' => [$collection]], $auth)->json('id');
        $this->assertIsString($cipher);
        $this->put("/api/ciphers/{$cipher}/delete", [], $auth)->assertStatus(200);

        $range = 'start=2000-01-01T00:00:00Z&end=2100-01-01T00:00:00Z';
        $events = $this->get("/api/organizations/{$org}/events?{$range}", $auth)->assertStatus(200)->assertJsonPath('continuationToken', null);
        $this->assertSame([Event::CIPHER_SOFT_DELETED, Event::CIPHER_CREATED, Event::COLLECTION_CREATED], array_column((array) $events->json('data'), 'type'));
        $events->assertJsonPath('data.0.cipherId', $cipher)->assertJsonPath('data.0.actingUserId', $owner->uuid)->assertJsonPath('data.0.deviceType', 8);
        $this->get("/api/organizations/{$org}/events?start=nope&end=x", $auth)->assertStatus(400)->assertJsonPath('message', 'Invalid start date');
        $this->get("/api/organizations/{$org}/events", $auth)->assertStatus(404);

        // Clients log only some events, for ciphers they reach.
        $date = '2099-01-01T00:00:00Z';
        $this->call('POST', '/events/collect', server: ['CONTENT_TYPE' => 'application/json', 'HTTP_AUTHORIZATION' => $auth['Authorization']],
            content: (string) json_encode([['type' => 1107, 'cipherId' => $cipher, 'date' => $date], ['type' => 1100, 'cipherId' => $cipher, 'date' => $date],
                ...array_fill(0, 29, ['type' => 1111, 'cipherId' => $cipher, 'date' => $date])]))->assertStatus(200);
        $this->call('POST', '/events/collect', server: ['CONTENT_TYPE' => 'text/plain', 'HTTP_AUTHORIZATION' => $auth['Authorization']], content: '[]')->assertStatus(404);
        $page = $this->get("/api/ciphers/{$cipher}/events?{$range}", $auth)->assertJsonCount(30, 'data');
        // The next page starts strictly before the token; the events of the same time are not repeated.
        $token = $this->string($page->json('continuationToken'));
        $next = $this->get("/api/ciphers/{$cipher}/events?{$range}&continuationToken={$token}", $auth)->assertStatus(200)->assertJsonPath('continuationToken', null);
        $this->assertSame([Event::CIPHER_SOFT_DELETED, Event::CIPHER_CREATED], array_column((array) $next->json('data'), 'type'));
        $this->get("/api/ciphers/{$cipher}/events?{$range}&continuationToken=x", $auth)->assertStatus(400)->assertJsonPath('message', 'Invalid end date');
        $this->assertSame(0, Event::query()->where('event_type', 1100)->where('device_type', 8)->whereNull('act_user_uuid')->count());

        // Vaultwarden 79ee29d5: HTTP auth released (1133), not what follows.
        $this->call('POST', '/events/collect', server: ['CONTENT_TYPE' => 'application/json', 'HTTP_AUTHORIZATION' => $auth['Authorization']],
            content: (string) json_encode([['type' => 1133, 'cipherId' => $cipher, 'date' => $date], ['type' => 1134, 'cipherId' => $cipher, 'date' => $date]]))->assertStatus(200);
        $this->assertSame([1, 0], [Event::query()->where('event_type', Event::CIPHER_CLIENT_HTTP_AUTH_RELEASED)->count(), Event::query()->where('event_type', 1134)->count()]);
    }

    #[DataProvider('drivers')]
    #[Parity('route:GET /api/organizations/{org_id}/sends/{send_id}/events')]
    public function test_send_events(string $driver): void
    {
        $this->useDatabase($driver);
        $this->app->instance(Transport::class, new MailTransportFake);
        $this->changeVaultwardenEnvironment(['SMTP_HOST' => 'localhost', 'SMTP_FROM' => 'vault@example.com']);
        [$owner, $auth] = $this->account('owner@example.com');
        [, $stranger] = $this->account('stranger@example.com');
        $org = $this->string($this->postJson('/api/organizations', ['billingEmail' => 'billing@example.com', 'collectionName' => '2.first',
            'key' => '4.owner-key', 'name' => '2.org', 'planType' => 0], $auth)->json('id'));
        $member = $this->string(Membership::query()->where('org_uuid', $org)->value('uuid'));
        $text = ['type' => 0, 'authType' => 2, 'key' => '2.k', 'name' => '2.n', 'text' => ['text' => '2.t'], 'disabled' => false,
            'deletionDate' => gmdate('Y-m-d\TH:i:s\Z', time() + 86400)];
        $file = [...$text, 'type' => 1, 'text' => null, 'file' => ['fileName' => '2.f'], 'fileLength' => 5];
        $range = 'start=2000-01-01T00:00:00Z&end=2100-01-01T00:00:00Z';
        $events = fn (string $path): array => (array) $this->get("/api/organizations/{$org}/{$path}events?{$range}", $auth)->assertStatus(200)->json('data');
        $access = function (string $sendId, string $path = ''): void {
            $token = $this->string($this->call('POST', '/identity/connect/token', server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'],
                content: http_build_query(['grant_type' => 'send_access', 'client_id' => 'send', 'send_id' => Send::findByUuid($sendId)?->accessId()]))->json('access_token'));
            $this->post("/api/sends/access{$path}", [], ['Authorization' => "Bearer {$token}", 'Device-Type' => '10'])->assertStatus(200);
        };

        $id = $this->string($this->postJson('/api/sends', $text, $auth)->json('id'));
        $this->putJson("/api/sends/{$id}", [...$text, 'authType' => 1, 'password' => 'pw'], $auth)->assertStatus(200);
        $this->put("/api/sends/{$id}/remove-password", [], $auth)->assertStatus(200);
        $access($id);
        $this->delete("/api/sends/{$id}", [], $auth)->assertStatus(200);
        $listed = $events("sends/{$id}/");
        $this->assertSame([Event::SEND_DELETED_TEXT, Event::SEND_ACCESSED_TEXT, Event::SEND_EDITED_TEXT, Event::SEND_EDITED_TEXT, Event::SEND_CREATED_TEXT], array_column($listed, 'type'));
        $this->assertSame([$owner->uuid, null, $owner->uuid, $owner->uuid, $owner->uuid], array_column($listed, 'actingUserId'));
        $this->assertSame([8, 10, 8, 8, 8], array_column($listed, 'deviceType'));
        $this->assertSame(array_fill(0, 5, $id), array_column($listed, 'sendId'));
        $this->assertSame(array_fill(0, 5, $owner->uuid), array_column($listed, 'userId'));
        $this->assertSame(array_fill(0, 5, $org), array_column($listed, 'organizationId'));
        $this->assertSame(array_fill(0, 5, null), array_column($listed, 'organizationUserId'));
        // One without an organization each, which credits the owner with the access, too.
        $this->assertSame(5, Event::query()->where('send_uuid', $id)->whereNull('org_uuid')->where('act_user_uuid', $owner->uuid)->count());
        // The member's list has what they did, not who opened their Sends.
        $this->assertNotContains(Event::SEND_ACCESSED_TEXT, array_column($events("users/{$member}/"), 'type'));
        $this->assertContains(Event::SEND_DELETED_TEXT, array_column($events("users/{$member}/"), 'type'));

        foreach ([[['authType' => 1, 'password' => 'pw'], 2502, 2505], [['authType' => 0, 'emails' => 'a@example.com'], 2501, 2504]] as [$protection, $textType, $fileType]) {
            $id = $this->string($this->postJson('/api/sends', [...$text, ...$protection], $auth)->json('id'));
            $this->assertSame([$textType], array_column($events("sends/{$id}/"), 'type'));
            $id = $this->string($this->postJson('/api/sends/file/v2', [...$file, ...$protection], $auth)->json('sendResponse.id'));
            $this->assertSame([$fileType], array_column($events("sends/{$id}/"), 'type'));
        }

        $upload = fn (string $url, string $content): TestResponse => $this->call('POST', "/api{$url}", [], [], ['data' => UploadedFile::fake()->createWithContent('2.f', $content)],
            $this->transformHeadersToServerVars([...$auth, 'Content-Type' => 'multipart/form-data; boundary=x']));
        $created = $this->postJson('/api/sends/file/v2', $file, $auth);
        $id = $this->string($created->json('sendResponse.id'));
        $upload($this->string($created->json('url')), 'hello')->assertStatus(200);
        $access($id);
        $access($id, '/file/'.$this->string($created->json('sendResponse.file.id')));
        $this->putJson("/api/sends/{$id}", [...$file, 'file' => null], $auth)->assertStatus(200);
        $this->assertSame([Event::SEND_EDITED_FILE, Event::SEND_ACCESSED_FILE, Event::SEND_CREATED_FILE], array_column($events("sends/{$id}/"), 'type'));
        $created = $this->postJson('/api/sends/file/v2', $file, $auth);
        $upload($this->string($created->json('url')), 'hello world')->assertStatus(400);
        $this->assertSame([Event::SEND_DELETED_FILE, Event::SEND_CREATED_FILE], array_column($events("sends/{$this->string($created->json('sendResponse.id'))}/"), 'type'));

        // Only for those who may read the event log of this organization.
        $this->get("/api/organizations/{$org}/sends/{$id}/events?{$range}", $stranger)->assertStatus(401);
        $this->get("/api/organizations/{$org}/sends/{$id}/events", $auth)->assertStatus(404);
        $own = $this->string($this->postJson('/api/organizations', ['billingEmail' => 'b@example.com', 'collectionName' => '2.c', 'key' => '4.k', 'name' => '2.own', 'planType' => 0], $stranger)->json('id'));
        $this->get("/api/organizations/{$own}/sends/{$id}/events?{$range}", $stranger)->assertStatus(200)->assertJsonPath('data', []);

        $this->changeVaultwardenEnvironment(['ORG_EVENTS_ENABLED' => 'false']);
        $count = Event::query()->count();
        $this->postJson('/api/sends', $text, $auth)->assertStatus(200);
        $this->assertSame($count, Event::query()->count());
        $this->assertSame([], $events("sends/{$id}/"));
    }

    public function test_cipher_events_are_for_owners_and_admins(): void
    {
        $this->useDatabase('sqlite');
        [$owner, $auth] = $this->account('owner@example.com');
        [$member, $memberAuth] = $this->account('member@example.com');
        $org = $this->string($this->postJson('/api/organizations', ['billingEmail' => 'billing@example.com', 'collectionName' => '2.first',
            'key' => '4.owner-key', 'name' => '2.org', 'planType' => 0], $auth)->json('id'));
        $cipher = $this->string($this->postJson('/api/ciphers/create', ['cipher' => ['type' => 2, 'name' => '2.note', 'encryptedFor' => $owner->uuid, 'secureNote' => ['type' => 0],
            'organizationId' => $org], 'collectionIds' => []], $auth)->json('id'));
        $this->postJson("/api/organizations/{$org}/users/invite", ['emails' => ['member@example.com'], 'groups' => [], 'type' => 2], $auth)->assertStatus(200);
        $membership = Membership::query()->where('user_uuid', $member->uuid)->firstOrFail();
        // An event of the cipher in another organization stays there.
        Event::logImpl(Event::CIPHER_UPDATED, $cipher, Random::uuid(), $owner->uuid, 8, null, '127.0.0.1');
        $count = function (array $headers) use ($cipher): int {
            return count((array) $this->get("/api/ciphers/{$cipher}/events?start=2000-01-01T00:00:00Z&end=2100-01-01T00:00:00Z", $headers)->assertStatus(200)->json('data'));
        };

        $this->assertSame(1, $count($auth));
        foreach ([[Membership::TYPE_ADMIN, Membership::STATUS_CONFIRMED, 1], [Membership::TYPE_ADMIN, Membership::STATUS_ACCEPTED, 0],
            [Membership::TYPE_MANAGER, Membership::STATUS_CONFIRMED, 0], [Membership::TYPE_USER, Membership::STATUS_CONFIRMED, 0]] as [$type, $status, $expected]) {
            Membership::query()->where('uuid', $membership->uuid)->update(['atype' => $type, 'status' => $status]);
            $this->assertSame($expected, $count($memberAuth));
        }
    }

    public function test_revocations_by_policy_have_events_of_their_own(): void
    {
        $this->useDatabase('sqlite');
        [$owner, $auth] = $this->account('owner@example.com');
        [$member, $memberAuth] = $this->account('member@example.com');
        $create = fn (array $session): string => $this->string($this->postJson('/api/organizations', ['billingEmail' => 'billing@example.com', 'collectionName' => '2.first',
            'key' => '4.owner-key', 'name' => '2.org', 'planType' => 0], $session)->assertStatus(200)->json('id'));
        $create($memberAuth);
        $twoFactorOrg = $create($auth);
        $singleOrg = $create($auth);
        foreach ([$twoFactorOrg, $singleOrg] as $org) {
            $this->postJson("/api/organizations/{$org}/users/invite", ['emails' => ['member@example.com'], 'groups' => [], 'type' => 2], $auth)->assertStatus(200);
            $memberId = $this->string(Membership::query()->where('org_uuid', $org)->where('user_uuid', $member->uuid)->value('uuid'));
            $this->postJson("/api/organizations/{$org}/users/{$memberId}/confirm", ['key' => '4.member-key'], $auth)->assertStatus(200);
        }

        $this->putJson("/api/organizations/{$twoFactorOrg}/policies/0", ['policy' => ['enabled' => true, 'data' => null]], $auth)->assertStatus(200);
        $this->putJson("/api/organizations/{$singleOrg}/policies/3", ['policy' => ['enabled' => true, 'data' => null]], $auth)->assertStatus(200);

        $types = fn (string $org): array => Event::query()->where('org_uuid', $org)->where('act_user_uuid', $owner->uuid)->pluck('event_type')->all();
        $this->assertContains(Event::ORGANIZATION_USER_REVOKED_TWO_FACTOR_NON_COMPLIANCE, $types($twoFactorOrg));
        $this->assertContains(Event::ORGANIZATION_USER_REVOKED_SINGLE_ORGANIZATION_NON_COMPLIANCE, $types($singleOrg));
        $this->assertNotContains(Event::ORGANIZATION_USER_REVOKED, [...$types($twoFactorOrg), ...$types($singleOrg)]);
        $this->assertNotContains(Event::ORGANIZATION_USER_REMOVED, $types($singleOrg));
    }

    /**
     * @return array{User, array<string, string>}
     */
    private function account(string $email): array
    {
        $user = User::new($email);
        $user->setPassword('hash', 'user-key', false, null);
        $user->save();
        $device = Device::new(Random::uuid(), $user->uuid, 'cli', 8);
        $device->save();
        $jwt = $this->app->make(Jwt::class);

        return [$user, ['Authorization' => 'Bearer '.LoginClaims::default($device, $user, AuthMethod::Password, 'cli', $jwt)->token($jwt)]];
    }

    private function string(mixed $value): string
    {
        $this->assertIsString($value);

        return $value;
    }
}
