<?php

namespace App\Http\Data;

use App\Http\ApiError;
use App\Http\HttpStatus;
use App\Models\User;

/**
 * KDFData in src/api/core/accounts.rs.
 */
final readonly class KdfData
{
    public function __construct(
        public int $kdf,
        public int $kdfIterations,
        public ?int $kdfMemory,
        public ?int $kdfParallelism,
    ) {}

    /**
     * @throws HttpStatus
     */
    public static function fromFields(Fields $fields): self
    {
        return new self(
            $fields->int('kdf', 'kdfType'),
            $fields->int('kdfIterations', 'iterations'),
            $fields->optionalInt('kdfMemory', 'memory'),
            $fields->optionalInt('kdfParallelism', 'parallelism'),
        );
    }

    public function equals(self $other): bool
    {
        return $this == $other;
    }

    /**
     * KDFData::validate_parameters: the parameters must fit the KDF.
     *
     * @throws ApiError
     */
    public function validateParameters(): void
    {
        $present = [$this->kdfMemory !== null, $this->kdfParallelism !== null];
        $error = match (true) {
            $this->kdf === 0 => $present === [false, false] ? null : 'KdfMemory and KdfParallelism must be null for PBKDF2_SHA256',
            $this->kdf === 1 => $present === [true, true] ? null : 'KdfMemory and KdfParallelism must have values for Argon2id',
            default => 'Invalid KdfType',
        };
        if ($error !== null) {
            throw ApiError::message($error);
        }
    }

    public function matchesUser(User $user): bool
    {
        return $this->kdf === $user->client_kdf_type
            && $this->kdfIterations === $user->client_kdf_iter
            && $this->kdfMemory === $user->client_kdf_memory
            && $this->kdfParallelism === $user->client_kdf_parallelism;
    }
}
