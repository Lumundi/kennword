<?php

namespace Tests\Unit\Database;

use App\Config\Config;
use App\Config\ConfigException;
use App\Config\SettingType;
use App\Database\DatabaseUrl;
use Illuminate\Container\Container;
use Illuminate\Database\Connectors\ConnectionFactory;
use Illuminate\Database\QueryException;
use Pdo\Mysql;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionMethod;
use SensitiveParameter;
use Tests\Attributes\Parity;

#[Parity('config:DATABASE_URL')]
class DatabaseUrlTest extends TestCase
{
    private string $base;

    protected function setUp(): void
    {
        $this->base = sys_get_temp_dir().'/vw-dburl-'.bin2hex(random_bytes(6));
        mkdir($this->base.'/data', recursive: true);
    }

    protected function tearDown(): void
    {
        exec('rm -rf '.escapeshellarg($this->base));
    }

    #[Parity('config:ENABLE_DB_WAL')]
    #[Parity('config:DATABASE_CONN_INIT')]
    public function test_sqlite_behaves_like_vaultwarden(): void
    {
        $this->assertSame([
            'driver' => 'sqlite',
            'database' => "{$this->base}/data/db.sqlite3",
            'prefix' => '',
            'mask_bindings_in_exception_messages' => true,
            'foreign_key_constraints' => true,
            'busy_timeout' => 5000,
            'synchronous' => 'normal',
            'journal_mode' => 'wal',
            'transaction_mode' => 'IMMEDIATE',
        ], DatabaseUrl::connection($this->config()));

        $custom = DatabaseUrl::connection($this->config(['DATABASE_URL' => 'sqlite:///var/lib/vw.db', 'DATABASE_CONN_INIT' => 'PRAGMA cache_size = 100;', 'ENABLE_DB_WAL' => 'false']));
        $this->assertSame('/var/lib/vw.db', $custom['database']);
        $this->assertNull($custom['busy_timeout']);
        $this->assertNull($custom['synchronous']);
        $this->assertNull($custom['journal_mode']);
    }

    public function test_a_bare_path_must_be_an_existing_sqlite_file(): void
    {
        touch("{$this->base}/data/existing.db");
        $this->assertSame('sqlite', DatabaseUrl::type('data/existing.db', $this->config()));

        $this->expectException(ConfigException::class);
        DatabaseUrl::type('data/missing.db', $this->config());
    }

    public function test_an_unknown_scheme_does_not_show_the_password(): void
    {
        try {
            DatabaseUrl::type('mysq://dbuser:S3cr3t:Pass@db.example.com/vw', $this->config());
            $this->fail('An unknown scheme is refused.');
        } catch (ConfigException $exception) {
            $this->assertStringContainsString("found at 'mysq://dbuser:***@db.example.com/vw'", $exception->getMessage());
            $this->assertStringNotContainsString('S3cr3t', $exception->getMessage());
        }
        $this->assertSame('data/missing.db', DatabaseUrl::withoutPassword('data/missing.db'));
        $this->assertSame('mysql://user@host/db', DatabaseUrl::withoutPassword('mysql://user@host/db'));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function mistypedUrls(): iterable
    {
        $pw = 'Zq9Secr3tPw';

        // Misspelled schemes and quoting accidents.
        yield 'misspelled scheme' => ["mysq://root:{$pw}@db/vw", 'mysq://root:***@db/vw'];
        yield 'capitals' => ["MySQL://root:{$pw}@db/vw", 'MySQL://root:***@db/vw'];
        yield 'mariadb' => ["mariadb://root:{$pw}@db/vw", 'mariadb://root:***@db/vw'];
        yield 'leading space' => [" mysql://root:{$pw}@db/vw", ' mysql://root:***@db/vw'];
        yield 'quoted' => ["\"mysql://root:{$pw}@db/vw\"", '"mysql://root:***@db/vw"'];
        yield 'name of the variable' => ["DATABASE_URL=mysql://root:{$pw}@db/vw", 'DATABASE_URL=mysql://root:***@db/vw'];
        yield 'driver suffix' => ["mysql+pymysql://root:{$pw}@db/vw", 'mysql+pymysql://root:***@db/vw'];
        yield 'IPv6 host' => ["mysqli://root:{$pw}@[::1]/vw", 'mysqli://root:***@[::1]/vw'];
        // Without a scheme, or with a broken one.
        yield 'no scheme' => ["root:{$pw}@db.example.com/vw", 'root:***@db.example.com/vw'];
        yield 'slashes only' => ["//root:{$pw}@db/vw", '//root:***@db/vw'];
        yield 'colon missing' => ["mysql//root:{$pw}@db/vw", 'mysql//root:***@db/vw'];
        yield 'one slash' => ["mysql:/root:{$pw}@db/vw", 'mysql:***@db/vw'];
        yield 'one slash, misspelled' => ["mysq:/root:{$pw}@db/vw", 'mysq:***@db/vw'];
        yield 'no slashes' => ["mysq:root:{$pw}@db/vw", 'mysq:***@db/vw'];
        yield 'two schemes' => ["jdbc:mysql://root:{$pw}@db/vw", 'jdbc:***@db/vw'];
        yield 'text before the URL' => ["http//x mysql://root:{$pw}@db/vw", 'http//x mysql://root:***@db/vw'];
        // Passwords and user names that are not percent-encoded.
        yield 'slash in the password' => ["mariadb://root:{$pw}/x@db/vw", 'mariadb://root:***@db/vw'];
        yield 'question mark in the password' => ["mariadb://root:{$pw}?x@db/vw", 'mariadb://root:***@db/vw'];
        yield 'hash in the password' => ["mariadb://root:{$pw}#x@db/vw", 'mariadb://root:***@db/vw'];
        yield 'at sign in the password' => ["mariadb://root:p@{$pw}@db/vw", 'mariadb://root:***@db/vw'];
        yield 'colon in the password' => ["mariadb://root:{$pw}:x@db/vw", 'mariadb://root:***@db/vw'];
        yield 'password starting with a slash' => ["mysql://root:/{$pw}@db/vw", 'mysql://root:***@db/vw'];
        yield 'password starting with a slash, no scheme' => ["root:/{$pw}@db/vw", 'root:***@db/vw'];
        yield 'encoded at sign in the password' => ["mariadb://root:{$pw}%40x@db/vw", 'mariadb://root:***@db/vw'];
        yield 'slash in the user name' => ["mariadb://ro/ot:{$pw}@db/vw", 'mariadb://ro/ot:***@db/vw'];
        yield 'at sign in the query' => ["mysq://root:{$pw}@db/vw?ssl_ca=/a@b", 'mysq://root:***@b'];
        // Passwords as parameters.
        yield 'password in the query' => ["mariadb://db/vw?user=root&password={$pw}", 'mariadb://db/vw?user=root&password=***'];
        yield 'password as the first parameter' => ["mariadb://root@db/vw?password={$pw}", 'mariadb://root@db/vw?password=***'];
        yield 'password in the query, without a host' => ["postgres:///vw?user=root&password={$pw}", 'postgres:///vw?user=root&password=***'];
        yield 'at sign before the password parameter' => ["mysq://db/vw?user=a@b&password={$pw}", 'mysq://db/vw?user=a@b&password=***'];
        yield 'key=value pairs' => ["host=db user=root password={$pw} dbname=vw", 'host=db user=root password=*** dbname=vw'];
        yield 'quoted value' => ["host=db password='{$pw} x' dbname=vw", 'host=db password=*** dbname=vw'];
        yield 'pairs with semicolons' => ["mysq:host=db;pwd={$pw};dbname=vw", 'mysq:host=db;pwd=***;dbname=vw'];
    }

    #[DataProvider('mistypedUrls')]
    public function test_a_mistyped_url_does_not_show_the_password(string $url, string $masked): void
    {
        $this->assertSame($masked, DatabaseUrl::withoutPassword($url));

        try {
            $type = DatabaseUrl::type($url, $this->config());
        } catch (ConfigException $exception) {
            $this->assertStringContainsString("found at '{$masked}'", $exception->getMessage());
            $this->assertStringNotContainsString('Secr3t', $exception->getMessage());
            $this->assertUrlNotInTrace($exception);

            return;
        }
        // Only a URL that starts with a known scheme gets past the check (and fails when it connects).
        $this->assertContains($type, ['mysql', 'postgresql'], $url);
    }

    public function test_the_url_stays_out_of_stack_traces(): void
    {
        $url = 'mysql://root:Zq9Secr3tPw@db.example.com/vw';
        $this->assertSensitive(new ReflectionMethod(DatabaseUrl::class, 'type'), 'url');
        foreach ((new ReflectionClass(DatabaseUrl::class))->getMethods() as $method) {
            foreach ($method->getParameters() as $parameter) {
                if ($parameter->getName() === 'url') {
                    $this->assertSensitive($method, 'url');
                }
            }
        }
        $this->assertSensitive(new ReflectionMethod(SettingType::class, 'parse'), 'value');
        $this->assertSensitive(new ReflectionMethod(SettingType::class, 'accepts'), 'value');

        // A NUL byte names no file, as in Rust's Path::exists, instead of an error that would carry the URL.
        try {
            DatabaseUrl::type("root:Zq9Secr3tPw@db\0", $this->config());
            $this->fail('A mistyped URL is refused.');
        } catch (ConfigException $exception) {
            $this->assertStringNotContainsString('Zq9', $exception->getMessage());
            $this->assertUrlNotInTrace($exception);
        }
        $this->assertSame('mysql', DatabaseUrl::type($url, $this->config()));
    }

    /**
     * The frames of DatabaseUrl show no argument with the URL (with zend.exception_ignore_args they show none).
     */
    private function assertUrlNotInTrace(ConfigException $exception): void
    {
        $frames = array_filter($exception->getTrace(), static fn (array $frame): bool => ($frame['class'] ?? null) === DatabaseUrl::class);
        $this->assertNotSame([], $frames);
        foreach ($frames as $frame) {
            foreach ($frame['args'] ?? [] as $argument) {
                $this->assertFalse(is_string($argument) && str_contains($argument, 'Zq9'), "{$frame['function']}()");
            }
        }
        $this->assertStringNotContainsString('DatabaseUrl::type(\'', $exception->getTraceAsString());
    }

    private function assertSensitive(ReflectionMethod $method, string $name): void
    {
        foreach ($method->getParameters() as $parameter) {
            if ($parameter->getName() === $name) {
                $this->assertNotSame([], $parameter->getAttributes(SensitiveParameter::class), "{$method->getName()}(\${$name})");

                return;
            }
        }
        $this->fail("{$method->getName()} has no parameter \${$name}.");
    }

    public function test_mysql_url(): void
    {
        $connection = DatabaseUrl::connection($this->config([
            'DATABASE_URL' => 'mysql://vault%40user:p%40ss%3Aword@db.example:3307/vault?ssl_mode=VERIFY_IDENTITY&ssl_ca=/etc/ca.pem',
        ]));

        $this->assertSame('mysql', $connection['driver']);
        $this->assertSame('db.example', $connection['host']);
        $this->assertSame(3307, $connection['port']);
        $this->assertSame('vault', $connection['database']);
        $this->assertSame('vault@user', $connection['username']);
        $this->assertSame('p@ss:word', $connection['password']);
        $this->assertSame('+00:00', $connection['timezone']);
        $this->assertSame([Mysql::ATTR_SSL_CA => '/etc/ca.pem', Mysql::ATTR_SSL_VERIFY_SERVER_CERT => true], $connection['options']);
        $this->assertTrue($connection['mask_bindings_in_exception_messages']);
    }

    public function test_mariadb_url(): void
    {
        $connection = DatabaseUrl::connection($this->config(['DATABASE_URL' => 'mariadb://vault:pass@db.example:3307/vault']));

        $this->assertSame(['mysql', 'db.example', 3307, 'vault', 'vault', 'pass'],
            [$connection['driver'], $connection['host'], $connection['port'], $connection['database'], $connection['username'], $connection['password']]);
    }

    public function test_mysql_socket_url(): void
    {
        $connection = DatabaseUrl::connection($this->config(['DATABASE_URL' => 'mysql://vault@/vault?unix_socket=/run/mysqld/mysqld.sock']));

        $this->assertSame('/run/mysqld/mysqld.sock', $connection['unix_socket']);
        $this->assertSame('vault', $connection['database']);
        $this->assertSame('vault', $connection['username']);
    }

    public function test_postgresql_url(): void
    {
        foreach (['postgresql', 'postgres'] as $scheme) {
            $connection = DatabaseUrl::connection($this->config(['DATABASE_URL' => "{$scheme}://vault:secret@pg.example/vaultwarden?sslmode=require"]));

            $this->assertSame('pgsql', $connection['driver']);
            $this->assertSame('pg.example', $connection['host']);
            $this->assertNull($connection['port']);
            $this->assertSame('vaultwarden', $connection['database']);
            $this->assertSame('require', $connection['sslmode']);
            $this->assertSame('UTC', $connection['timezone']);
            $this->assertTrue($connection['mask_bindings_in_exception_messages']);
        }
    }

    /**
     * Query errors are logged, so their messages must not carry the bound
     * values: tokens, two-factor secrets and password hashes.
     */
    public function test_query_errors_do_not_show_the_bound_values(): void
    {
        touch("{$this->base}/data/errors.db");
        $connection = new ConnectionFactory(new Container)->make(DatabaseUrl::connection($this->config(['DATABASE_URL' => "sqlite://{$this->base}/data/errors.db"])), 'vaultwarden');
        $connection->statement('CREATE TABLE devices (refresh_token TEXT UNIQUE)');
        $connection->insert('INSERT INTO devices VALUES (?)', ['secret-refresh-token']);

        try {
            $connection->insert('INSERT INTO devices VALUES (?)', ['secret-refresh-token']);
            $this->fail('The insert should fail.');
        } catch (QueryException $error) {
            $this->assertStringContainsString('INSERT INTO devices VALUES (?)', $error->getMessage());
            $this->assertStringNotContainsString('secret-refresh-token', $error->getMessage());
        }
    }

    /**
     * @param  array<string, string>  $env
     */
    private function config(array $env = []): Config
    {
        return Config::load(static fn (string $key): ?string => $env[$key] ?? null, $this->base, validate: false);
    }
}
