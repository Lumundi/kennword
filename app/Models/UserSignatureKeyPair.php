<?php

namespace App\Models;

use App\Http\ApiError;
use App\Http\Json;
use App\Models\Casts\NaiveDateTime;
use App\Support\Dates;
use App\Support\Random;
use DateTimeImmutable;
use Illuminate\Database\QueryException;

/**
 * src/db/models/user_signature_key_pair.rs: the signature key pair of a V2
 * account, one per user at most.
 *
 * @property string $uuid
 * @property string $user_uuid
 * @property int $signature_algorithm
 * @property string $signing_key The private key, wrapped by the user key
 * @property string $verifying_key The public key, COSE-encoded
 * @property DateTimeImmutable $created_at
 * @property DateTimeImmutable $updated_at
 */
final class UserSignatureKeyPair extends Model
{
    /**
     * SignatureAlgorithm, by the names the clients send.
     */
    public const array ALGORITHMS = ['ed25519' => 0, 'mldsa44' => 1];

    protected $table = 'user_signature_key_pairs';

    protected $primaryKey = 'uuid';

    protected function casts(): array
    {
        return [
            'signature_algorithm' => 'integer',
            'created_at' => NaiveDateTime::class,
            'updated_at' => NaiveDateTime::class,
        ];
    }

    public static function new(string $userUuid): self
    {
        $now = Dates::now();

        return new self([
            'uuid' => Random::uuid(),
            'user_uuid' => $userUuid,
            'signature_algorithm' => self::ALGORITHMS['ed25519'],
            'signing_key' => '',
            'verifying_key' => '',
            'created_at' => $now,
            'updated_at' => $now,
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    public function toApi(): array
    {
        return Json::sorted([
            'wrappedSigningKey' => $this->signing_key,
            'verifyingKey' => $this->verifying_key,
            'object' => 'signatureKeyPair',
        ]);
    }

    /**
     * @param  array<string, mixed>  $options
     *
     * @throws ApiError
     */
    public function save(array $options = []): bool
    {
        $this->updated_at = Dates::now();
        $this->upsertRow(['user_uuid'], 'Error saving user signature key pair');

        return true;
    }

    public static function findByUser(string $userUuid): ?self
    {
        return self::query()->where('user_uuid', $userUuid)->first();
    }

    /**
     * @throws ApiError
     */
    public static function deleteAllByUser(string $userUuid): void
    {
        try {
            self::query()->where('user_uuid', $userUuid)->delete();
        } catch (QueryException) {
            throw ApiError::message('Error deleting user signature key pairs');
        }
    }
}
