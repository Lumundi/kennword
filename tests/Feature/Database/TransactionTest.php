<?php

namespace Tests\Feature\Database;

use App\Database\Transaction;
use App\Http\ApiError;
use App\Models\Folder;
use App\Models\User;
use DateTimeImmutable;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\TestCase;

/**
 * DbConn::transaction of src/db/mod.rs, with the revisions after the commit.
 */
class TransactionTest extends TestCase
{
    use UsesVaultwardenDatabase;

    #[DataProvider('drivers')]
    public function test_everything_is_stored_or_nothing(string $driver): void
    {
        $this->useDatabase($driver);
        $user = $this->user();
        $before = $this->revision($user);

        try {
            Transaction::run(static function () use ($user): void {
                Folder::new($user->uuid, '2.folder')->save();
                User::updateUuidRevision($user->uuid);

                throw ApiError::message('Refused');
            });
        } catch (ApiError $error) {
            $this->assertSame('Refused', $error->getMessage());
        }
        $this->assertCount(0, Folder::findByUser($user->uuid));
        $this->assertEquals($before, $this->revision($user));
        $this->assertSame(0, DB::connection()->transactionLevel());

        $result = Transaction::run(function () use ($user, $before): string {
            Folder::new($user->uuid, '2.folder')->save();
            // An operation of its own joins in.
            Transaction::run(static fn () => User::updateUuidRevisions([$user->uuid]));
            $user->updateRevision();
            $this->assertEquals($before, $this->revision($user));

            return 'done';
        });
        $this->assertSame('done', $result);
        $this->assertCount(1, Folder::findByUser($user->uuid));
        $this->assertGreaterThan($before, $this->revision($user));
        $this->assertFalse(Transaction::deferRevisions([$user->uuid]));
    }

    public function test_failed_statements_are_not_retried_in_a_transaction(): void
    {
        $this->useDatabase('sqlite');

        $this->assertSame(10, Transaction::maxTries(10));
        Transaction::run(function (): void {
            $this->assertSame(1, Transaction::maxTries(10));
        });
    }

    public function test_sqlite_takes_the_write_lock_first(): void
    {
        $connection = $this->useDatabase('sqlite');
        $this->assertSame('IMMEDIATE', $connection->getConfig('transaction_mode'));

        $file = "{$this->dataFolder}/lock.sqlite3";
        touch($file);
        config(['database.connections.first' => ['driver' => 'sqlite', 'database' => $file, 'prefix' => '', 'busy_timeout' => 0, 'transaction_mode' => 'IMMEDIATE']]);
        config(['database.connections.second' => config('database.connections.first')]);
        [$first, $second] = [DB::connection('first'), DB::connection('second')];
        $this->assertInstanceOf(Connection::class, $first);
        $first->statement('CREATE TABLE probe (id INTEGER)');

        $first->beginTransaction();
        try {
            $second->insert('INSERT INTO probe VALUES (1)');
            $this->fail('The first connection has the write lock.');
        } catch (\PDOException $error) {
            $this->assertStringContainsString('database is locked', $error->getMessage());
        }
        $first->rollBack();
    }

    private function user(): User
    {
        $user = User::new('user@example.com');
        $user->save();
        DB::table('users')->update(['updated_at' => '2020-01-01 00:00:00']);

        return $user;
    }

    private function revision(User $user): DateTimeImmutable
    {
        $stored = User::findByUuid($user->uuid);
        $this->assertNotNull($stored);

        return $stored->updated_at;
    }
}
