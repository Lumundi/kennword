<?php

namespace Tests\Feature\Http;

use App\Auth\AuthMethod;
use App\Auth\Jwt;
use App\Auth\LoginClaims;
use App\Http\Data\Body;
use App\Http\Data\MultipartBody;
use App\Http\Data\UploadData;
use App\Http\HttpStatus;
use App\Models\Attachment;
use App\Models\Device;
use App\Models\User;
use App\Support\Random;
use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use RequestParseBodyException;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\TestCase;

/**
 * Multipart bodies that PHP left unread (enable_post_data_reading = Off) are parsed when a handler asks
 * for them, after its request guards. Tests run without a request body, so a stand-in parser returns
 * what request_parse_body() would.
 */
class MultipartBodyTest extends TestCase
{
    use UsesVaultwardenDatabase;

    private const array MULTIPART = ['CONTENT_TYPE' => 'multipart/form-data; boundary=x'];

    private int $parsed = 0;

    protected function vaultwardenEnvironment(): array
    {
        return ['PASSWORD_ITERATIONS' => '100000'];
    }

    protected function tearDown(): void
    {
        MultipartBody::$parser = null;
        parent::tearDown();
    }

    public function test_an_upload_is_read_only_after_the_login_check(): void
    {
        $this->useDatabase('sqlite');
        $user = User::new('multipart@example.com');
        $user->save();
        $device = Device::new(Random::uuid(), $user->uuid, 'cli', 25);
        $device->save();
        $jwt = $this->app->make(Jwt::class);
        $auth = ['HTTP_AUTHORIZATION' => 'Bearer '.LoginClaims::default($device, $user, AuthMethod::Password, 'cli', $jwt)->token($jwt)];
        $cipherId = $this->postJson('/api/ciphers', ['type' => 2, 'name' => '2.note', 'encryptedFor' => $user->uuid, 'secureNote' => ['type' => 0]], ['Authorization' => $auth['HTTP_AUTHORIZATION']])->json('id');
        $this->assertIsString($cipherId);
        $this->parseInto(['key' => '2.attachment-key'], 'hello world', '2.iv/name|mac==');

        $this->call('POST', "/api/ciphers/{$cipherId}/attachment", server: self::MULTIPART)->assertStatus(401);
        $this->assertSame(0, $this->parsed(), 'Without a login the body stays unread.');

        $this->call('POST', "/api/ciphers/{$cipherId}/attachment", server: [...self::MULTIPART, ...$auth])->assertStatus(200);
        $this->assertSame(1, $this->parsed());
        $attachment = Attachment::query()->where('cipher_uuid', $cipherId)->sole();
        $this->assertInstanceOf(Attachment::class, $attachment);
        $this->assertSame('2.iv/name|mac==', $attachment->file_name);
        $this->assertSame('2.attachment-key', $attachment->akey);
        $this->assertSame(11, $attachment->file_size);
    }

    public function test_the_body_is_read_once_and_only_for_a_multipart_post(): void
    {
        $this->parseInto(['grant_type' => 'password'], 'data', 'name');

        $request = Request::create('/identity/connect/token', 'POST', server: self::MULTIPART);
        $this->assertSame(['grant_type' => ['password']], Body::form($request));
        $this->assertSame('name', UploadData::fromRequest($request)->rawName());
        $this->assertSame(1, $this->parsed());

        // PHP reads only the body of a POST; other bodies are not forms.
        MultipartBody::$parser = fn (): never => $this->fail('Only a multipart POST is read.');
        foreach ([Request::create('/upload', 'PUT', server: self::MULTIPART), Request::create('/upload', 'POST', server: ['CONTENT_TYPE' => 'application/json'])] as $other) {
            MultipartBody::load($other);
            $this->assertSame([], $other->request->all());
        }
    }

    public function test_a_body_that_cannot_be_read_is_left_out(): void
    {
        // As PHP leaves out a body above post_max_size: the form has no fields.
        MultipartBody::$parser = static fn (): never => throw new RequestParseBodyException('Request body size exceeds post_max_size');

        try {
            UploadData::fromRequest(Request::create('/upload', 'POST', server: self::MULTIPART));
            $this->fail('A form without its file is refused.');
        } catch (HttpStatus $status) {
            $this->assertSame(422, $status->status);
        }
    }

    /**
     * How often the stand-in parser ran.
     */
    private function parsed(): int
    {
        return $this->parsed;
    }

    /**
     * Let the stand-in parser return these fields and a file in `data`.
     *
     * @param  array<string, string>  $fields
     */
    private function parseInto(array $fields, string $content, string $name): void
    {
        $path = "{$this->dataFolder}/upload-".bin2hex(random_bytes(4));
        file_put_contents($path, $content);
        MultipartBody::$parser = function () use ($fields, $path, $name): array {
            $this->parsed++;

            // request_parse_body() returns the file in $_FILES' shape; one marked as a test upload can be moved.
            return [$fields, ['data' => new UploadedFile($path, $name, 'application/octet-stream', null, true)]];
        };
    }
}
