<?php

namespace Tests\Feature\Api;

use App\Auth\AuthMethod;
use App\Auth\Jwt;
use App\Auth\JwtIssuer;
use App\Auth\LoginClaims;
use App\Auth\MasterPasswordPolicy;
use App\Config\Config;
use App\Http\Controllers\TwoFactor\TwoFactorController;
use App\Mail\Transport;
use App\Models\Device;
use App\Models\Membership;
use App\Models\OrgPolicy;
use App\Models\User;
use App\Support\Random;
use Illuminate\Testing\TestResponse;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\Fakes\MailTransportFake;
use Tests\TestCase;

/**
 * Organization policies (src/api/core/organizations.rs, src/db/models/org_policy.rs).
 */
class PolicyTest extends TestCase
{
    use UsesVaultwardenDatabase;

    /**
     * @var array<string, string>
     */
    private array $owner;

    /**
     * @var array<string, string>
     */
    private array $member;

    private User $memberUser;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000'];
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->useDatabase('sqlite');

        [, $this->owner] = $this->login('owner@example.com');
        [$this->memberUser, $this->member] = $this->login('member@example.com');
    }

    public function test_reading_and_setting_policies(): void
    {
        $org = $this->createOrganization();
        $policies = "/api/organizations/{$org}/policies";

        // Only the Send controls policy, derived from the legacy ones until it is saved.
        $this->get($policies, $this->owner)->assertJsonPath('object', 'list')->assertJsonPath('continuationToken', null)
            ->assertJsonCount(1, 'data')->assertJsonPath('data.0.type', 21)->assertJsonPath('data.0.enabled', false);
        $this->get("{$policies}/8", $this->owner)->assertJsonPath('enabled', false)->assertJsonPath('data', null)->assertJsonPath('canToggleState', true);
        $this->get("{$policies}/4", $this->owner)->assertStatus(400)->assertJsonPath('message', 'Invalid or unsupported policy type');
        $this->get("{$policies}/+02", $this->owner)->assertStatus(200)->assertJsonPath('type', 2);
        $this->get("{$policies}/2147483648", $this->owner)->assertStatus(404);
        $this->putJson("{$policies}/nope", ['policy' => ['enabled' => true]], $this->owner)->assertStatus(422);
        $this->putJson("{$policies}/2", ['policy' => []], $this->owner)->assertStatus(422);

        // The data is stored as serde writes it: keys sorted, none as null.
        $this->putJson("{$policies}/2", ['policy' => ['enabled' => true, 'data' => ['useUpper' => true, 'minLength' => 12]]], $this->owner)
            ->assertStatus(200)->assertJsonPath('data', ['minLength' => 12, 'useUpper' => true])->assertJsonPath('enabled', true);
        $policy = OrgPolicy::findByOrgAndType($org, 2);
        $this->assertSame('{"minLength":12,"useUpper":true}', $policy?->data);
        $this->putJson("{$policies}/2", ['policy' => ['enabled' => false]], $this->owner)->assertJsonPath('id', $policy->uuid);
        $this->assertSame('null', OrgPolicy::findByOrgAndType($org, 2)?->data);
        $this->assertSame(1, OrgPolicy::query()->count());

        $this->get($policies, $this->owner)->assertJsonCount(2, 'data');
        // Autotype GA has no logic of its own.
        $this->putJson("{$policies}/23", ['policy' => ['enabled' => true, 'data' => null]], $this->owner)->assertStatus(200)->assertJsonPath('type', 23);
        $this->get("{$policies}/master-password", $this->owner)->assertJsonPath('type', 1)->assertJsonPath('enabled', false);
        $this->get('/api/organizations/00000000-01DC-01DC-01DC-000000000000/policies/master-password')
            ->assertJsonPath('organizationId', '00000000-01DC-01DC-01DC-000000000000');
    }

    public function test_enabling_policies_revokes_excluded_members(): void
    {
        $org = $this->createOrganization();
        $memberId = $this->addMember($org);
        // The member owns another organization.
        $this->postJson('/api/organizations', ['billingEmail' => 'b@example.com', 'collectionName' => '2.c', 'key' => '4.k', 'name' => '2.own', 'planType' => 0], $this->member)
            ->assertStatus(200);

        $this->putJson("/api/organizations/{$org}/policies/3", ['policy' => ['enabled' => true, 'data' => null]], $this->owner)->assertStatus(200);
        $this->assertSame(Membership::STATUS_CONFIRMED - 128, Membership::findByUuid($memberId)?->status);
        $this->put("/api/organizations/{$org}/users/{$memberId}/restore", [], $this->owner)
            ->assertStatus(400)->assertJsonPath('message', "Cannot restore because the organization policy forbids being part of other organization (membership {$memberId})");

        // Owners are exempt from the 2FA policy.
        $this->putJson("/api/organizations/{$org}/policies/0", ['policy' => ['enabled' => true, 'data' => null]], $this->owner)->assertStatus(200);
        $this->get("/api/organizations/{$org}/users", $this->owner)->assertJsonPath('data.0.status', Membership::STATUS_CONFIRMED);
    }

    /**
     * enforce_2fa_policy and enforce_2fa_policy_for_org: who loses access, and that no mail server keeps them in.
     */
    public function test_the_two_factor_policy_revokes_members_without_a_method(): void
    {
        $mails = new MailTransportFake;
        $mails->failure = 'Mail server down';
        $org = $this->createOrganization();
        $memberId = $this->addMember($org);
        $this->app->instance(Transport::class, $mails);
        $this->changeVaultwardenEnvironment(['SMTP_HOST' => 'localhost', 'SMTP_FROM' => 'vault@example.com']);
        $status = static function (int $status) use ($memberId): void {
            Membership::query()->where('uuid', $memberId)->update(['status' => $status]);
        };
        $current = static fn (): ?int => Membership::findByUuid($memberId)?->status;
        $policy = fn (bool $enabled) => $this->putJson("/api/organizations/{$org}/policies/0", ['policy' => ['enabled' => $enabled, 'data' => null]], $this->owner)->assertStatus(200);

        foreach ([Membership::STATUS_CONFIRMED, Membership::STATUS_ACCEPTED] as $joined) {
            $status($joined);
            $policy(true);
            $this->assertSame($joined - 128, $current());
            $policy(false);
        }
        $status(Membership::STATUS_INVITED);
        $policy(true);
        $this->assertSame(Membership::STATUS_INVITED, $current());

        // At a login an accepted member may still set up a method, a confirmed one is out.
        $login = fn () => $this->call('POST', '/identity/connect/token', server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'], content: http_build_query([
            'grant_type' => 'password', 'username' => 'member@example.com', 'password' => 'hash', 'scope' => 'api offline_access', 'client_id' => 'cli',
            'device_identifier' => Random::uuid(), 'device_name' => 'linux', 'device_type' => '25']))->assertStatus(200);
        $status(Membership::STATUS_ACCEPTED);
        $login();
        $this->assertSame(Membership::STATUS_ACCEPTED, $current());
        $status(Membership::STATUS_CONFIRMED);
        $login();
        $this->assertSame(Membership::STATUS_CONFIRMED - 128, $current());

        // Removing the last method takes an accepted member out as well.
        $status(Membership::STATUS_ACCEPTED);
        TwoFactorController::check2faState($this->memberUser, 14, '127.0.0.1');
        $this->assertSame(Membership::STATUS_ACCEPTED - 128, $current());

        $mails->failure = null;
        $status(Membership::STATUS_CONFIRMED);
        TwoFactorController::check2faState($this->memberUser, 14, '127.0.0.1');
        $this->assertSame('Your access to 2.org has been revoked.', $mails->last('member@example.com')['subject']);
    }

    /**
     * api::master_password_policy: flags may be missing or null, and a policy without any option does not replace SSO's.
     */
    public function test_the_master_password_policy_of_a_login(): void
    {
        $this->changeVaultwardenEnvironment(['SSO_ENABLED' => 'true', 'SSO_AUTHORITY' => 'https://sso.example.com', 'SSO_CLIENT_ID' => 'id', 'SSO_CLIENT_SECRET' => 'secret',
            'SSO_MASTER_PASSWORD_POLICY' => '{"minLength":20}']);
        $policy = OrgPolicy::new($org = $this->createOrganization(), OrgPolicy::TYPE_MASTER_PASSWORD, true, 'null');
        $this->addMember($org);
        $merged = function (string $data) use ($policy): array {
            $policy->data = $data;
            $policy->save();

            return MasterPasswordPolicy::forUser($this->memberUser, $this->app->make(Config::class));
        };

        $flags = ['enforceOnLogin' => false, 'requireLower' => true, 'requireNumbers' => false, 'requireSpecial' => false, 'requireUpper' => false];
        $this->assertEquals([...$flags, 'minLength' => 12, 'minComplexity' => null, 'Object' => 'masterPasswordPolicy'], $merged('{"minLength":12,"requireLower":true,"requireUpper":null}'));
        foreach (['{}', '{"minLength":null,"requireLower":false}', 'null', '{"requireLower":"yes"}'] as $data) {
            $this->assertSame(['Object' => 'masterPasswordPolicy', 'minLength' => 20], $merged($data));
        }
    }

    public function test_the_fill_assist_policy(): void
    {
        $org = $this->createOrganization();
        $put = fn (int $type, bool $enabled, mixed $data): TestResponse => $this->putJson("/api/organizations/{$org}/policies/{$type}",
            ['policy' => ['enabled' => $enabled, 'data' => $data]], $this->owner);

        $put(22, true, ['rulesUrl' => 'https://rules.example'])->assertStatus(400)
            ->assertJsonPath('message', 'Turn on the Single organization policy because it is required for the Activate fill assist policy.');
        $put(22, false, ['rulesUrl' => 5])->assertStatus(400)->assertJsonPath('message', 'Invalid data for FillAssist policy: rulesUrl has an invalid value.');
        $put(3, true, null)->assertStatus(200);

        $put(22, true, null)->assertStatus(400)->assertJsonPath('message', 'The RulesUrl field is required.');
        $put(22, true, ['rulesUrl' => " \u{3000}"])->assertStatus(400)->assertJsonPath('message', 'The RulesUrl field is required.');
        $put(22, true, ['rulesUrl' => 'https://a.example', 'RulesUrl' => 'https://b.example'])->assertStatus(400)
            ->assertJsonPath('message', 'Invalid data for FillAssist policy: rulesUrl has an invalid value.');
        $put(22, true, 'https://rules.example')->assertStatus(400)->assertJsonPath('message', 'Invalid data for FillAssist policy: rulesUrl has an invalid value.');
        $put(22, true, [])->assertStatus(400)->assertJsonPath('message', 'Invalid data for FillAssist policy: rulesUrl has an invalid value.');
        $put(22, true, ['rulesUrl' => 'mailto:rules@example.com'])->assertStatus(400)
            ->assertJsonPath('message', 'The RulesUrl field is not a valid fully-qualified http, https, or ftp URL.');
        $put(22, true, ['RulesUrl' => 'ftp://rules.example'])->assertStatus(400)->assertJsonPath('message', 'RulesUrl must use HTTPS.');
        // Like any derived struct, the data may be a sequence of its fields.
        $put(22, true, ['https://rules.example'])->assertStatus(200)->assertJsonPath('data', ['https://rules.example']);
        $put(22, true, ['RulesUrl' => 'https://rules.example/feed'])->assertStatus(200)->assertJsonPath('enabled', true);

        $put(3, false, null)->assertStatus(400)->assertJsonPath('message', 'Turn off the Activate fill assist policy because it requires the Single organization policy.');
        $put(22, false, null)->assertStatus(200);
        $put(3, false, null)->assertStatus(200);
        $this->assertSame([false, false], [OrgPolicy::findByOrgAndType($org, 3)?->enabled, OrgPolicy::findByOrgAndType($org, 22)?->enabled]);
    }

    public function test_send_controls_are_checked_when_saved(): void
    {
        $org = $this->createOrganization();
        $put = fn (int $type, mixed $data, bool $enabled = true): TestResponse => $this->putJson("/api/organizations/{$org}/policies/{$type}",
            ['policy' => ['enabled' => $enabled, 'data' => $data]], $this->owner);
        $invalid = 'Invalid Send controls policy data: ';

        foreach ([
            [[true], 'Invalid policy data'],
            ['text', 'Invalid policy data'],
            [['disableSend' => null], $invalid.'invalid type: null, expected a boolean'],
            [['disableSend' => 'x"y'], $invalid.'invalid type: string "x\\"y", expected a boolean'],
            [['whoCanAccess' => 1.5], $invalid.'invalid type: floating point `1.5`, expected i32'],
            [['deletionHours' => 2_147_483_648], $invalid.'invalid value: integer `2147483648`, expected i32'],
            [['allowedDomains' => 5], $invalid.'invalid type: integer `5`, expected a string'],
            [['allowedSendTypes' => true], $invalid.'invalid type: boolean `true`, expected a sequence'],
            [['allowedSendTypes' => [0, null]], $invalid.'invalid type: null, expected i32'],
            [['DisableSend' => true, 'disableSend' => true], $invalid.'duplicate field `disableSend`'],
            [['whoCanAccess' => 3], 'Invalid Send controls access type'],
            [['whoCanAccess' => 1, 'allowedDomains' => 'example.com'], 'Allowed domains can only be set when the required access type is set to specific people'],
            [['deletionHours' => 0], 'The maximum lifetime of a Send has to be at least one hour'],
            [['allowedSendTypes' => []], 'The allowed Send types have to include Text or File'],
            [['allowedSendTypes' => [2]], 'The allowed Send types have to include Text or File'],
            [['allowedSendTypes' => [0, 3]], 'The allowed Send types have to include Text or File'],
            [['whoCanAccess' => 2, 'allowedDomains' => 'example.com, localhost'], 'Invalid allowed Send domain: "localhost". Specify a DNS name with at least two labels.'],
            [['whoCanAccess' => 2, 'allowedDomains' => '10.0.0.1'], 'Invalid allowed Send domain: "10.0.0.1". Specify a DNS name with at least two labels.'],
            [['whoCanAccess' => 2, 'allowedDomains' => 'ex%61mple.com'], 'Invalid allowed Send domain: "ex%61mple.com". Specify a DNS name with at least two labels.'],
            [['whoCanAccess' => 2, 'allowedDomains' => '@example.com'], 'Invalid allowed Send domain: "@example.com". Specify a DNS name with at least two labels.'],
            [['whoCanAccess' => 2], "Email is disabled on this server, so Sends with email verification can't be required"],
        ] as [$data, $message]) {
            $put(21, $data)->assertStatus(400)->assertJsonPath('message', $message);
        }
        $put(7, ['disableHideEmail' => 'yes'])->assertStatus(400)->assertJsonPath('message', 'Invalid data for SendOptions policy.');
        $put(6, [1])->assertStatus(400)->assertJsonPath('message', 'Invalid policy data');
        $this->assertSame(0, OrgPolicy::query()->count());

        // Without mail, specific people cannot be required, but the policy can be saved turned off.
        $put(21, ['whoCanAccess' => 2, 'allowedDomains' => 'Example.com., ,'], false)->assertStatus(200)->assertJsonPath('data.allowedDomains', 'Example.com., ,');
        $put(21, ['DisableHideEmail' => true, 'deletionHours' => 48, 'allowedSendTypes' => [0, 2], 'other' => 1])->assertStatus(200)
            ->assertJsonPath('enabled', true)
            ->assertJsonPath('data', ['allowedDomains' => null, 'allowedSendTypes' => [0, 2], 'deletionHours' => 48, 'disableHideEmail' => true, 'disableSend' => false, 'whoCanAccess' => null]);
    }

    public function test_send_policies_mirror_each_other(): void
    {
        $org = $this->createOrganization();
        $put = fn (int $type, bool $enabled, mixed $data = null): TestResponse => $this->putJson("/api/organizations/{$org}/policies/{$type}",
            ['policy' => ['enabled' => $enabled, 'data' => $data]], $this->owner)->assertStatus(200);
        $state = static function (int $type) use ($org): array {
            $policy = OrgPolicy::findByOrgAndType($org, $type);

            return [$policy?->enabled, $policy === null ? null : json_decode($policy->data, true)];
        };

        // Rows of an older version, without Send controls: what is enforced shows, and a stored but disabled option does not.
        OrgPolicy::new($org, OrgPolicy::TYPE_SEND_OPTIONS, false, '{"disableHideEmail":true}')->save();
        $this->get("/api/organizations/{$org}/policies/21", $this->owner)->assertJsonPath('enabled', false)->assertJsonPath('data.disableHideEmail', false);
        OrgPolicy::new($org, OrgPolicy::TYPE_DISABLE_SEND, true, 'null')->save();
        $this->get("/api/organizations/{$org}/policies/21", $this->owner)->assertJsonPath('enabled', true)
            ->assertJsonPath('data', ['allowedDomains' => null, 'allowedSendTypes' => null, 'deletionHours' => null, 'disableHideEmail' => false, 'disableSend' => true, 'whoCanAccess' => null]);
        $this->get("/api/organizations/{$org}/policies", $this->owner)->assertJsonCount(3, 'data')->assertJsonPath('data.2.type', 21)->assertJsonPath('data.2.enabled', true);
        $this->assertNull(OrgPolicy::findByOrgAndType($org, 21));

        // Send controls to the legacy ones.
        $put(21, true, ['disableHideEmail' => true, 'whoCanAccess' => 1]);
        $this->assertSame([false, null], $state(6));
        $this->assertSame([true, ['disableHideEmail' => true]], $state(7));
        $put(21, false, ['disableHideEmail' => true, 'disableSend' => true, 'whoCanAccess' => 1]);
        $this->assertSame([false, null], $state(6));
        $this->assertSame([false, ['disableHideEmail' => true]], $state(7));

        // And back: the rest of Send controls stays, and turning a legacy one off does not turn it off.
        $put(6, true);
        $this->assertSame([true, ['disableSend' => true, 'disableHideEmail' => false, 'whoCanAccess' => 1, 'allowedDomains' => null, 'deletionHours' => null, 'allowedSendTypes' => null]], $state(21));
        $put(7, true, ['disableHideEmail' => true]);
        $put(6, false);
        $this->assertSame([true, ['disableSend' => false, 'disableHideEmail' => true, 'whoCanAccess' => 1, 'allowedDomains' => null, 'deletionHours' => null, 'allowedSendTypes' => null]], $state(21));
        $put(7, false, ['disableHideEmail' => true]);
        $this->assertTrue($state(21)[0]);
        $this->get("/api/organizations/{$org}/policies", $this->owner)->assertJsonCount(3, 'data');

        // Other policies mirror nothing.
        $put(2, true);
        $this->assertSame(4, OrgPolicy::query()->count());
    }

    public function test_policies_by_invitation_token(): void
    {
        $org = $this->createOrganization();
        $this->putJson("/api/organizations/{$org}/policies/2", ['policy' => ['enabled' => true, 'data' => ['minLength' => 10]]], $this->owner)->assertStatus(200);
        $this->putJson("/api/organizations/{$org}/policies/8", ['policy' => ['enabled' => false, 'data' => null]], $this->owner)->assertStatus(200);
        $this->postJson("/api/organizations/{$org}/users/invite", ['emails' => ['new@example.com'], 'groups' => [], 'type' => 2], $this->owner)->assertStatus(200);
        $invited = Membership::findByEmailAndOrg('new@example.com', $org);
        $this->assertNotNull($invited);
        $jwt = $this->app->make(Jwt::class);
        $token = fn (string $orgId, ?string $memberId = null, ?string $userId = null): string => $jwt->encode(['nbf' => time(), 'exp' => time() + 60,
            'iss' => $jwt->issuer(JwtIssuer::Invite), 'sub' => $userId ?? $invited->user_uuid, 'email' => 'new@example.com', 'org_id' => $orgId,
            'member_id' => $memberId ?? $invited->uuid, 'invited_by_email' => null]);
        $policies = fn (string $token): TestResponse => $this->get("/api/organizations/{$org}/policies/token?token={$token}");

        // Only the policies that are on.
        $policies($token($org))->assertStatus(200)->assertJsonCount(1, 'data')->assertJsonPath('data.0.data.minLength', 10);
        $this->get("/api/organizations/{$org}/policies/token?token=".$token(Random::uuid()))
            ->assertStatus(400)->assertJsonPath('message', "Token doesn't match request organization");

        // Only for a pending invitation of the token's user.
        $policies($token($org, memberId: Random::uuid()))->assertStatus(400)->assertJsonPath('message', 'Organization not found');
        $policies($token($org, userId: Random::uuid()))->assertStatus(400)->assertJsonPath('message', 'Organization not found');
        $invited->status = Membership::STATUS_ACCEPTED;
        $invited->save();
        $policies($token($org))->assertStatus(400)->assertJsonPath('message', 'Organization not found');
        $invited->status = Membership::STATUS_INVITED;
        $invited->save();
        $this->delete("/api/organizations/{$org}/users/{$invited->uuid}", [], $this->owner)->assertStatus(200);
        $policies($token($org))->assertStatus(400)->assertJsonPath('message', 'Organization not found');

        $this->get('/api/organizations/00000000-0000-0000-0000-000000000000/policies/token?token='.$token('00000000-0000-0000-0000-000000000000'))
            ->assertStatus(200)->assertContent('{}');
        // Without a token, the next route answers: its guard first, then no type "token".
        $this->get("/api/organizations/{$org}/policies/token", ['Accept' => 'application/json'])->assertStatus(401);
        $this->get("/api/organizations/{$org}/policies/token", $this->owner)->assertStatus(404);
    }

    private function createOrganization(): string
    {
        $id = $this->postJson('/api/organizations', ['billingEmail' => 'billing@example.com', 'collectionName' => '2.first',
            'key' => '4.owner-key', 'name' => '2.org', 'planType' => 0], $this->owner)->assertStatus(200)->json('id');
        $this->assertIsString($id);

        return $id;
    }

    private function addMember(string $orgId): string
    {
        $this->postJson("/api/organizations/{$orgId}/users/invite", ['emails' => ['member@example.com'], 'groups' => [], 'type' => 2], $this->owner)->assertStatus(200);
        $memberId = Membership::query()->where('user_uuid', $this->memberUser->uuid)->value('uuid');
        $this->assertIsString($memberId);
        $this->postJson("/api/organizations/{$orgId}/users/{$memberId}/confirm", ['key' => '4.member-key'], $this->owner)->assertStatus(200);

        return $memberId;
    }

    /**
     * @return array{User, array<string, string>}
     */
    private function login(string $email): array
    {
        $user = User::new($email);
        $user->setPassword('hash', 'user-key', false, null);
        $user->save();
        $device = Device::new(Random::uuid(), $user->uuid, 'cli', 25);
        $device->save();
        $jwt = $this->app->make(Jwt::class);

        return [$user, ['Authorization' => 'Bearer '.LoginClaims::default($device, $user, AuthMethod::Password, 'cli', $jwt)->token($jwt)]];
    }
}
