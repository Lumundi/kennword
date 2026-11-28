<?php

namespace App\Database;

use Illuminate\Database\PostgresConnection as LaravelPostgresConnection;
use Override;
use PDOException;

/**
 * PostgreSQL with string parameters as Diesel sends them. PDO hands them to
 * libpq as text, which ends at the first NUL byte, so a value holding one
 * would be compared or stored cut short. Diesel sends every parameter with
 * its length, and PostgreSQL refuses a NUL byte in text; a statement with
 * such a value fails here the same way instead of running with less.
 */
final class PostgresConnection extends LaravelPostgresConnection
{
    /**
     * @param  \PDOStatement  $statement
     * @param  array<array-key, mixed>  $bindings
     */
    #[Override]
    public function bindValues($statement, $bindings)
    {
        foreach ($bindings as $value) {
            if (is_string($value) && str_contains($value, "\0")) {
                throw new PDOException('A string parameter holds a NUL byte, which PostgreSQL does not take in text.');
            }
        }

        parent::bindValues($statement, $bindings);
    }
}
