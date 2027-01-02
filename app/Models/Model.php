<?php

namespace App\Models;

use App\Database\Transaction;
use App\Http\ApiError;
use Illuminate\Database\Eloquent\Model as EloquentModel;
use Illuminate\Database\QueryException;
use RuntimeException;

/**
 * A row of one of Vaultwarden's tables. Keys are UUID strings, timestamps are
 * managed like Vaultwarden does, and saving writes every column with an
 * upsert, like Diesel's `insert_into(...).on_conflict(...).do_update()`.
 */
abstract class Model extends EloquentModel
{
    public $timestamps = false;

    public $incrementing = false;

    protected $keyType = 'string';

    protected $guarded = [];

    /**
     * Insert the row, or update all its columns when the key exists.
     *
     * @param  list<string>  $uniqueBy
     * @param  int  $tries  util::retry: attempts, 500 ms apart
     *
     * @throws ApiError With $errorMessage, like map_res()
     */
    protected function upsertRow(array $uniqueBy, string $errorMessage, int $tries = 1): void
    {
        $tries = Transaction::maxTries($tries);
        for ($attempt = 1; ; $attempt++) {
            try {
                static::query()->upsert([$this->rowForSaving()], $uniqueBy, array_values(array_diff(array_keys($this->getAttributes()), $this->insertOnlyColumns())));

                break;
            } catch (QueryException) {
                if ($attempt >= $tries) {
                    throw ApiError::message($errorMessage);
                }
                usleep(500_000);
            }
        }

        $this->exists = true;
        $this->syncOriginal();
    }

    /**
     * util::retry with ten attempts, 500 ms apart; only one in a transaction.
     *
     * @template T
     *
     * @param  callable(): T  $query
     * @return T
     *
     * @throws ApiError With $errorMessage, like map_res()
     */
    protected static function retry(callable $query, string $errorMessage): mixed
    {
        $tries = Transaction::maxTries(10);
        for ($attempt = 1; ; $attempt++) {
            try {
                return $query();
            } catch (QueryException) {
                if ($attempt >= $tries) {
                    throw ApiError::message($errorMessage);
                }
                usleep(500_000);
            }
        }
    }

    /**
     * Columns holding bytes; they are bound as LOBs, so that SQLite stores a BLOB and PostgreSQL a bytea.
     *
     * @return list<string>
     */
    protected function binaryColumns(): array
    {
        return [];
    }

    /**
     * Columns that saving an existing row leaves alone (`#[diesel(skip_update)]`).
     *
     * @return list<string>
     */
    protected function insertOnlyColumns(): array
    {
        return [];
    }

    /**
     * Bytes as a stream, which is bound as a LOB.
     *
     * @return resource
     */
    protected static function binaryStream(string $value): mixed
    {
        $stream = fopen('php://memory', 'r+b');
        if ($stream === false) {
            throw new RuntimeException('Cannot open a memory stream.');
        }
        fwrite($stream, $value);
        rewind($stream);

        return $stream;
    }

    /**
     * @return array<string, mixed>
     */
    private function rowForSaving(): array
    {
        $row = $this->getAttributes();
        foreach ($this->binaryColumns() as $column) {
            $value = $this->getAttribute($column);
            if (is_string($value)) {
                $row[$column] = self::binaryStream($value);
            }
        }

        return $row;
    }
}
