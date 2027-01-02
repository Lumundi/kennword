<?php

namespace App\Database;

use App\Http\ApiError;
use App\Models\User;
use Closure;
use Illuminate\Support\Facades\DB;
use PDOException;

/**
 * DbConn::transaction of src/db/mod.rs: everything an operation writes, or
 * nothing of it. The revisions of users whose clients must sync are written
 * once per user after the commit, so that no client syncs a change that is not
 * stored yet, and not at all after a rollback. Notifications, mails and events
 * belong after it, too.
 */
final class Transaction
{
    private static bool $open = false;

    /**
     * The users to touch after the commit, each once.
     *
     * @var array<string, string>
     */
    private static array $revisions = [];

    /**
     * An operation inside another one's transaction is part of that.
     *
     * @template T
     *
     * @param  Closure(): T  $operation
     * @return T
     *
     * @throws ApiError
     */
    public static function run(Closure $operation): mixed
    {
        if (self::$open) {
            return $operation();
        }

        $connection = DB::connection();
        try {
            $connection->beginTransaction();
        } catch (PDOException) {
            throw ApiError::message('Error starting database transaction');
        }
        self::$open = true;
        $committed = false;
        try {
            $result = $operation();
            try {
                $connection->commit();
            } catch (PDOException) {
                throw ApiError::message('Error committing database transaction');
            }
            $committed = true;
        } finally {
            $users = array_values(self::$revisions);
            self::$open = false;
            self::$revisions = [];
            if (! $committed) {
                self::rollBack();
            }
        }
        User::updateUuidRevisions($users);

        return $result;
    }

    /**
     * DbConn::defer_revisions: false outside a transaction, where the caller
     * writes the revisions itself.
     *
     * @param  list<string>  $userUuids
     */
    public static function deferRevisions(array $userUuids): bool
    {
        if (! self::$open) {
            return false;
        }
        self::$revisions += array_combine($userUuids, $userUuids);

        return true;
    }

    /**
     * DbConn::max_tries: a failed statement may have ended the transaction
     * (MySQL rolls back on a deadlock), so it must not be tried on its own.
     */
    public static function maxTries(int $tries): int
    {
        return DB::connection()->transactionLevel() > 0 ? 1 : $tries;
    }

    /**
     * The error that ended the operation matters, not one of the rollback:
     * the database gives up the transaction with the connection.
     */
    private static function rollBack(): void
    {
        try {
            DB::connection()->rollBack();
        } catch (PDOException $error) {
            logger()->error("Failed to roll back a database transaction: {$error->getMessage()}");
            DB::connection()->disconnect();
        }
    }
}
