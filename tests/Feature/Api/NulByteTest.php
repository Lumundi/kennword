<?php

namespace Tests\Feature\Api;

use App\Auth\AuthMethod;
use App\Auth\Jwt;
use App\Auth\LoginClaims;
use App\Database\PostgresConnection;
use App\Mail\Transport;
use App\Models\Device;
use App\Models\EmergencyAccess;
use App\Models\Folder;
use App\Models\Invitation;
use App\Models\Membership;
use App\Models\SsoUser;
use App\Models\User;
use App\Support\EmailAddress;
use App\Support\Random;
use Illuminate\Database\QueryException;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Response;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\Fakes\MailTransportFake;
use Tests\TestCase;

/**
 * Values with a NUL byte. PDO hands strings to PostgreSQL as text, which
 * ends at that byte, and MySQL's and MariaDB's collations skip it. An
 * address or SSO identity with one matches no account on any database,
 * and PostgreSQL refuses what holds one, as it does for Vaultwarden.
 */
class NulByteTest extends TestCase
{
    use UsesVaultwardenDatabase;

    private const array ADDRESSES = ["kim@example.com\0junk", "ki\0m@example.com", "kim@example.com\0", "\0kim@example.com"];

    private MailTransportFake $mails;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000', 'SMTP_HOST' => 'localhost', 'SMTP_FROM' => 'vault@example.com'];
    }

    #[DataProvider('drivers')]
    public function test_an_address_or_identity_with_a_nul_byte_matches_no_account(string $driver): void
    {
        $this->useDatabase($driver);
        $this->mails = new MailTransportFake;
        $this->app->instance(Transport::class, $this->mails);
        $kim = User::new('kim@example.com');
        $kim->setPassword('client-hash', 'user-key', false, null);
        $kim->password_hint = 'the usual one';
        $kim->save();
        SsoUser::new($kim->uuid, 'https://idp.example.com/SubKim')->save();
        Invitation::new('kim.invited@example.com')->save();

        foreach (self::ADDRESSES as $address) {
            $this->assertNull(User::findByMail($address), $address);
            $this->assertNull(SsoUser::findByMail($address), $address);
            $this->assertNull(Invitation::findByMail(str_replace('@example', '.invited@example', $address)), $address);
            $this->login($address)->assertStatus(400)->assertJsonPath('message', 'Username or password is incorrect. Try again');
        }
        $this->assertNull(SsoUser::findByIdentifier("https://idp.example.com/SubKim\0zz"));
        $this->assertSame($kim->uuid, SsoUser::findByIdentifier('https://idp.example.com/SubKim')[0]->uuid ?? null);

        // The login trims like Rust's str::trim: Unicode white space, but no NUL byte.
        $this->login("\u{2003}kim@example.com\u{00A0}\n")->assertStatus(200);

        // The hint goes nowhere, as for an unknown address.
        $this->mails->sent = [];
        $this->postJson('/api/accounts/password-hint', ['email' => "kim@example.com\0zz"])->assertStatus(200);
        $this->assertSame([], $this->mails->sent);

        // Invitations make no member or emergency contact of the account.
        [$owner] = $this->account('owner@example.com');
        $org = $this->postJson('/api/organizations', ['billingEmail' => 'billing@example.com', 'collectionName' => '2.first', 'key' => '4.owner-key',
            'name' => '2.org', 'planType' => 0], $owner)->assertStatus(200)->json('id');
        $this->assertIsString($org);
        $this->postJson("/api/organizations/{$org}/users/invite", ['emails' => ["kim@example.com\0zz"], 'groups' => [], 'type' => 2], $owner)
            ->assertStatus(400)->assertJsonPath('message', 'User email kim@example.com\\0zz is not a valid email address');
        $this->postJson('/api/emergency-access/invite', ['email' => "kim@example.com\0zz", 'type' => 0, 'waitTimeDays' => 2], $owner)
            ->assertStatus(400)->assertJsonPath('message', 'User email kim@example.com\\0zz is not a valid email address');
        $this->assertFalse(Membership::query()->where('user_uuid', $kim->uuid)->exists());
        $this->assertSame(0, EmergencyAccess::query()->count());
        $this->assertSame(2, User::query()->count());
    }

    /**
     * PostgreSQL takes no NUL byte in text. Vaultwarden's statements fail
     * there, and so do ours, instead of storing or comparing a string cut
     * short; SQLite and MySQL store such a value whole, for both.
     */
    #[DataProvider('drivers')]
    public function test_postgresql_refuses_strings_with_a_nul_byte(string $driver): void
    {
        $connection = $this->useDatabase($driver);
        [$session, $user] = $this->account('folders@example.com');

        $response = $this->postJson('/api/folders', ['name' => "2.f\0zz"], $session);
        if ($driver === 'pgsql') {
            $this->assertInstanceOf(PostgresConnection::class, $connection);
            $response->assertStatus(400)->assertJsonPath('message', 'Error saving folder');
            $this->assertSame(0, Folder::query()->count());
            $this->expectException(QueryException::class);
            $connection->table('users')->where('email', "{$user->email}\0zz")->exists();
        } else {
            $response->assertStatus(200)->assertJsonPath('name', "2.f\0zz");
            $this->assertSame("2.f\0zz", Folder::query()->sole()->name);
        }
    }

    /**
     * util::is_valid_email (the email_address crate): a quoted local part
     * holds no control character but the tab, and a backslash only escapes
     * a visible character.
     */
    public function test_quoted_local_parts_hold_no_control_characters(): void
    {
        foreach (['"kim lee"@example.com' => true, "\"kim\tlee\"@example.com" => true, '"kim\\"lee"@example.com' => true,
            "\"kim\0lee\"@example.com" => false, "\"kim\x01lee\"@example.com" => false, "\"kim\x7Flee\"@example.com" => false,
            "\"kim\\\0lee\"@example.com" => false, '"kim\\ lee"@example.com' => false] as $email => $valid) {
            $this->assertSame($valid, EmailAddress::isValid((string) $email), (string) $email);
        }
    }

    /**
     * @return TestResponse<Response>
     */
    private function login(string $username): TestResponse
    {
        return $this->call('POST', '/identity/connect/token', server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'], content: http_build_query([
            'grant_type' => 'password', 'username' => $username, 'password' => 'client-hash', 'scope' => 'api offline_access', 'client_id' => 'web',
            'device_identifier' => '0b7f4e5c-1d2a-4b3c-8d9e-0f1a2b3c4d5e', 'device_name' => 'firefox', 'device_type' => '10',
        ]));
    }

    /**
     * @return array{array<string, string>, User}
     */
    private function account(string $email): array
    {
        $user = User::new($email);
        $user->setPassword('client-hash', 'user-key', false, null);
        $user->save();
        $device = Device::new(Random::uuid(), $user->uuid, 'cli', 25);
        $device->save();
        $jwt = $this->app->make(Jwt::class);

        return [['Authorization' => 'Bearer '.LoginClaims::default($device, $user, AuthMethod::Password, 'cli', $jwt)->token($jwt)], $user];
    }
}
