# Installation

Kennword is an ordinary Laravel application: PHP runs `public/index.php` for every request, and
the data lives in a database and a data folder. This guide sets it up on a server of your own or on a
hosting package that gives you PHP 8.5 and a shell, with Composer or from a
[release archive](#installing-from-a-release-archive) that needs no Composer.

> [!IMPORTANT]
> Kennword has not been independently audited. Before you put real data into it, read its
> [security status](../README.md#security-status), set up [backups](#backups) and keep the
> [way back to Vaultwarden](migrating-from-vaultwarden.md#going-back) in mind.

## Requirements

- PHP 8.5.12 or newer (earlier 8.5 releases have security issues in the URL parser that Kennword
  uses), as PHP-FPM or an Apache module, with the extensions `openssl`, `sodium` and
  `mbstring`, the ones Laravel needs (`ctype`, `filter`, `hash`, `session`, `tokenizer`) and one of
  `pdo_sqlite`, `pdo_mysql` or `pdo_pgsql`; `phar`, `zlib` and `allow_url_fopen` to download the web
  vault (a release archive brings it along)
- [Composer](https://getcomposer.org), unless you install from a release archive
- SQLite, MySQL/MariaDB or PostgreSQL
- A web server with HTTPS. The Bitwarden clients need HTTPS for everything but `localhost`.

## Installing it

Composer installs Kennword with everything it needs in one step, into a new folder:

```bash
composer create-project --no-dev lumundi/kennword kennword
cd kennword
```

This takes the latest [release](https://github.com/Lumundi/kennword/releases); add
`dev-main` after the folder for the current state of `main`. After the PHP dependencies, Composer sets
up:

1. `.env`, copied from `.env.example` and readable by your user only, with a new application key
   (`php artisan key:generate`)
2. the database schema, in SQLite at `data/db.sqlite3` (`php artisan kennword:migrate`)
3. the web vault in `web-vault/` (`php artisan kennword:web-vault`, see [below](#web-vault))

If a step fails, Composer stops there and names it; the folder and what was done stay. Fix the cause
and run the remaining steps by hand, in the order above.

From a Git checkout, the same steps are:

```bash
git clone https://github.com/Lumundi/kennword.git
cd kennword
composer install --no-dev --optimize-autoloader
cp .env.example .env
chmod 600 .env
php artisan key:generate
php artisan kennword:migrate
php artisan kennword:web-vault
```

## Installing from a release archive

For hosts without Composer, the releases on [GitHub](https://github.com/Lumundi/kennword/releases)
come as archives that hold everything: the code, its PHP dependencies in `vendor/` and the web vault in
`web-vault/`. Take `kennword-<version>.tar.gz`, or `kennword-<version>.zip` if your host
unpacks only zip files, and check it against `kennword-<version>.sha256` next to it:

```bash
sha256sum --check --ignore-missing kennword-1.0.0.sha256
```

(On macOS: `shasum -a 256 --check --ignore-missing kennword-1.0.0.sha256`.) You can also build the
archive of any commit [yourself](#building-an-archive).

1. Unpack the archive on the server, or unpack it on your computer and upload the folder
   `kennword-<version>` it holds (by SFTP, FTP or the host's file manager). Rename the folder as you
   like, `kennword` below. Only its `public` folder is served: keep the folder itself out of the
   document root and point the document root at `public` (see [Web server](#web-server)). If your host
   cannot do that, read [When the host serves the whole folder](#when-the-host-serves-the-whole-folder).
2. Let the user PHP runs as write to `data/`, `storage/` and `bootstrap/cache/` (see
   [Permissions](#permissions)). Uploaded by FTP, the files usually belong to that user already.
3. Copy `.env.example` to `.env` and set at least `DOMAIN` (see [Configuring it](#configuring-it), also
   for `DATABASE_URL`). Only the user PHP runs as should be able to read it: that user owns it, with
   `chmod 600 .env` or the FTP client's permission setting.
4. In a shell on the server, in the folder, create the application key and the database schema:

   ```bash
   php artisan key:generate
   php artisan kennword:migrate
   ```

   Use the PHP command line of the same version as the web server; many hosts name it `php8.5`. If the
   host gives you no shell, run each command once as a cron job, as for the
   [scheduled jobs](#scheduled-jobs).

The web vault needs no download: `php artisan kennword:web-vault` finds it installed. To update,
see [Updating](#updating).

### Building an archive

`php artisan release:build` builds the archives in a Git checkout with Composer, the way the release
workflow (`.github/workflows/release.yml`) does for every tag:

```bash
php artisan release:build v1.0.0
```

It takes a tag, branch or commit (the last one by default; changes that are not committed stay out),
clones it, installs the dependencies with `composer install --no-dev --optimize-autoloader`, installs
the web vault with `php artisan kennword:web-vault`, leaves out what only development needs (the
tests, the CI files, the parity matrix and schema snapshots, the tool settings) and writes
`build/kennword-<version>.tar.gz`, `.zip` and `.sha256`. The version is the tag without its `v`, or
the first 8 characters of the commit. Next to them it puts the source of the web vault, which the GPL-3.0
asks to go along with it: GitHub's archives of the tags that `web_vault_source` in `parity/reference.json`
pins, as `web-vault-<version>-source-*.tar.gz` (see [NOTICE.md](../NOTICE.md#web-vault)); the `.sha256`
covers them too. The archives are reproducible: entries sorted, every file with the
time of the commit, no owners, and modes reduced to 0644 and 0755. The same commit built with the same
Composer version (the workflow uses 2.10.3) gives the same bytes, so a release can be checked by
building it again.

## Configuring it

Open `.env`. The upper part holds Laravel's own settings, already set up for a server
(`APP_ENV=production`, `APP_DEBUG=false`); only for development switch them to `local` and `true`.

Vaultwarden's settings go into the same file (or into real environment variables) under Vaultwarden's
names; `.env.example` lists the most important ones. At least set the public address:

```dotenv
DOMAIN=https://vault.example.com
```

The database is SQLite in `data/db.sqlite3` unless you set `DATABASE_URL`, for example
`mysql://user:password@localhost:3306/vaultwarden` or `postgresql://user:password@localhost/vaultwarden`.
[Configuration](configuration.md) explains the settings and where they differ from Vaultwarden.

The installation created the schema in SQLite. After setting `DATABASE_URL`, create it in that database
(and delete the unused `data/db.sqlite3`):

```bash
php artisan kennword:migrate
```

## Web vault

The Bitwarden web vault is not part of this repository. Kennword serves the one Vaultwarden's
Docker images ship: Vaultwarden's build of it ([bw_web_builds](https://github.com/dani-garcia/bw_web_builds)),
in the version and image that Vaultwarden's Dockerfile pins (`web_vault` and `web_vault_digest` in
[`parity/reference.json`](../parity/reference.json)). The installation puts it into `WEB_VAULT_FOLDER`
(`web-vault/` by default), and the release archives hold it there already; to do that again, for
example after an update:

```bash
php artisan kennword:web-vault
```

If the folder holds that version already, the command leaves it alone (`--force` installs it anyway).
Otherwise it downloads about 75 MB:

1. an anonymous token and the image from the GitHub container registry
   (`ghcr.io/dani-garcia/bw_web_builds`), or, if anything fails there, from Docker Hub
   (`docker.io/vaultwarden/web-vault`),
2. checks the image and each of its parts against the pinned digest and refuses anything else,
3. unpacks the image's `web-vault` folder next to `WEB_VAULT_FOLDER`, then puts it in place of the
   old one.

PHP needs to write to the folder that holds `WEB_VAULT_FOLDER`. If the server cannot download the image,
run the command on another computer and copy the `web-vault` folder over, or take it from the image with
Docker:

```bash
docker create --name web-vault --platform linux/amd64 docker.io/vaultwarden/web-vault@sha256:632375471c7c06a799335cd74dfeaef63f92f45f9cd322c337ae7ad70081e48a
docker cp web-vault:/web-vault ./web-vault
docker rm web-vault
```

PHP serves its files, with the same headers as Vaultwarden, and adds `/css/vaultwarden.css`, which hides
what the server does not offer (built from the templates `scss/vaultwarden.scss.hbs` and
`scss/user.vaultwarden.scss.hbs`, which you may override in `data/templates`). `WEB_VAULT_ENABLED=false`
leaves the web vault out, as in Vaultwarden; `kennword:web-vault` then installs nothing.

## Permissions

Run Composer and Artisan as the user PHP runs as, or give that user the files afterwards. It must be
able to write to:

- `data/`: the database (with SQLite), the RSA key that signs the login tokens, attachments and Sends
- `storage/`: logs and the cache that holds the rate limits
- `bootstrap/cache/`

Nothing else needs to be writable. Keep `data/` out of the web root; the default layout does that,
because only `public/` is served.

Some files hold secrets: `.env`, the RSA key (`data/rsa_key.pem`; whoever reads it can sign login tokens
for every account), `data/config.json` with the admin token, and the SQLite database. Kennword creates
the last three readable and writable by their owner only (mode 600), whatever the umask, and so are
backups of the database made in the admin panel. Files you copy from elsewhere, such as Vaultwarden's
data folder, keep their modes: `php artisan kennword:check` names those that other users can read, and
`chmod 600` fixes them.

Everything else follows the umask of PHP's user, which usually lets every user of the server read it:
attachments and Sends in `data/`, and the log, `storage/logs/laravel.log`, which records e-mail
addresses and IP addresses of logins, failed attempts and admin sessions. Close both folders to other
users:

```bash
chmod 700 data storage
```

### When the host serves the whole folder

Some shared hosts serve a fixed folder and cannot point the document root at `public/`. Serving the
installation folder itself would expose `.env`, the database, the RSA key that signs every login token,
`config.json` and the logs. With Apache or LiteSpeed, three `.htaccess` files that come with Kennword
prevent that: the one in the installation folder sends every request on to `public/`, and those in
`data/` and `storage/` refuse every request. They need `AllowOverride All` (or at least `FileInfo` and
`AuthConfig`), which such hosts usually allow. Check it after installing: `https://<your host>/data/.htaccess`
must answer 403, and `https://<your host>/composer.json` must not show the file.

nginx and other servers ignore `.htaccess` files. With them, never serve the installation folder: point
the document root at `public/`, or install Kennword elsewhere.

## PHP settings

Vaultwarden accepts attachments and Sends up to 525 MB. Let PHP accept them as well:

```ini
upload_max_filesize = 525M
post_max_size = 526M             ; the file and the rest of its form
max_input_time = 300             ; slow uploads of large files
max_file_uploads = 2             ; the clients send one file per request
expose_php = Off                 ; Vaultwarden sends no X-Powered-By header
display_errors = Off             ; errors belong in the log, not in responses
zend.exception_ignore_args = On  ; stack traces in the log without the values of arguments
enable_post_data_reading = Off   ; Kennword reads request bodies itself
```

With `enable_post_data_reading = Off`, Kennword reads a request body only for a route that takes one,
after checking the login, like Vaultwarden. Otherwise PHP reads the body of every POST request before
Kennword sees it, whoever sends it and to whichever address, and stores the files of a multipart request
in `upload_tmp_dir`. Either way the file of an upload waits there until Kennword stores it: keep
`upload_tmp_dir` on a disk with room for a few uploads rather than in memory.

Only these routes take large bodies, multipart forms with a file of up to 525 MB:

- `POST /api/ciphers/<id>/attachment`, `/attachment-admin`, `/attachment/<attachment id>` and
  `/attachment/<attachment id>/share`
- `POST /api/sends/<id>/file/<file id>`

Every other request stays below 20 MB: Kennword refuses JSON bodies above 20 MB and forms above 32 KiB
with 413, like Vaultwarden. The web server examples below keep to that, so that only the uploads accept
large bodies: 20 MB for every request, 526 MB for multipart forms to these routes (a file of 525 MB
arrives with a few hundred bytes of form around it). With a path in `DOMAIN`, put it in front of `/api`
in their patterns.

## Web server

The document root is the `public` folder. Serve Kennword from the root of a (sub)domain of its own,
such as `vault.example.com`. A path in `DOMAIN` (`https://example.com/vault`) mounts every route below
it, as in Vaultwarden; the web server then has to pass `/vault/...` to `public/index.php` without
stripping the prefix.

### nginx with PHP-FPM

```nginx
server {
    listen 443 ssl;
    server_name vault.example.com;
    root /var/www/kennword/public;

    # ssl_certificate ...;
    # Browsers then use HTTPS only for this host, for a year.
    add_header Strict-Transport-Security "max-age=31536000" always;
    # No version of nginx in the Server header and on its error pages.
    server_tokens off;

    # Request bodies up to 20 MB; the uploads below take more.
    client_max_body_size 20m;

    location / {
        try_files $uri /index.php?$query_string;
    }

    location = /index.php {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
        # The client's address, in place of an X-Real-IP header the client sent itself.
        fastcgi_param HTTP_X_REAL_IP $remote_addr;
        fastcgi_pass unix:/run/php/php8.5-fpm.sock;
        fastcgi_hide_header X-Powered-By;
    }

    # Attachments and Sends: multipart forms up to 526 MB. Other requests to these paths go on to
    # the location above, with its limit.
    location ~ ^/api/(ciphers/[^/]+/attachment(-admin|/[^/]+(/share)?)?|sends/[^/]+/file/[^/]+)$ {
        client_max_body_size 526m;
        if ($content_type !~* "^multipart/form-data") {
            rewrite ^ /index.php last;
        }
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root/index.php;
        fastcgi_param SCRIPT_NAME /index.php;
        fastcgi_param HTTP_X_REAL_IP $remote_addr;
        fastcgi_pass unix:/run/php/php8.5-fpm.sock;
        fastcgi_hide_header X-Powered-By;
    }

    location ~ /\.(?!well-known) {
        deny all;
    }
}
```

Kennword takes the client's address from the `X-Real-IP` header (`IP_HEADER`) when the request comes from
a local address (`IP_HEADER_TRUSTED_PROXIES=local`), such as a client in the same network. nginx passes
the headers of a request on to PHP, so the example replaces that one with the address nginx sees.

### Apache

Point the document root at `public` and allow its `.htaccess`, which needs `mod_rewrite`:

```apache
<VirtualHost *:443>
    ServerName vault.example.com
    DocumentRoot /var/www/kennword/public

    <Directory /var/www/kennword/public>
        AllowOverride All
        Require all granted
    </Directory>

    # Request bodies up to 20 MB, and multipart forms up to 526 MB to the routes of attachments and
    # Sends, like client_max_body_size for nginx (needs mod_rewrite). LimitRequestBody does not apply
    # to the requests that mod_proxy_fcgi hands to PHP-FPM, so the headers of the request decide; a
    # body without a length (chunked) is taken only for the uploads. THE_REQUEST, the request line,
    # stays the same when the .htaccess hands the request on to index.php.
    RewriteEngine On
    RewriteCond expr "%{HTTP:Content-Length} -gt 20971520 || -n %{HTTP:Transfer-Encoding}"
    RewriteCond expr "%{HTTP:Content-Length} -gt 551550976 || ! %{HTTP:Content-Type} =~ m#^multipart/form-data#i || ! %{THE_REQUEST} =~ m#^POST /api/(ciphers/[^/?]+/attachment(-admin|/[^/?]+(/share)?)?|sends/[^/?]+/file/[^/?]+)[? ]#"
    RewriteRule ^ - [R=413,L]

    # SSLEngine on ...
    # Browsers then use HTTPS only for this host, for a year (needs mod_headers).
    Header always set Strict-Transport-Security "max-age=31536000"
    # The client's address, in place of an X-Real-IP header the client sent itself, as for nginx.
    RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"
</VirtualHost>
```

The `.htaccess` also passes the `Authorization` header on to PHP, which the clients' tokens need. In the
main configuration, `ServerTokens Prod` and `ServerSignature Off` keep the version of Apache out of the
`Server` header and its error pages.

### Behind a reverse proxy

If another proxy sits in front of nginx or Apache, the examples above hand PHP the proxy's address for
every client. Let the web server take the client's address from the proxy instead, and from that proxy
only, so that the rate limits and logs see it. With nginx's realip module, in the `server` block:

```nginx
set_real_ip_from 192.0.2.10;   # the proxy's address
real_ip_header X-Real-IP;      # the header the proxy sets
```

With Apache's `mod_remoteip`, in the `VirtualHost`:

```apache
RemoteIPHeader X-Real-IP
RemoteIPInternalProxy 192.0.2.10
```

`$remote_addr` and `REMOTE_ADDR` then hold the client's address, and the examples pass it on. Where the
proxy talks to PHP without such a web server in between, set `IP_HEADER` and `IP_HEADER_TRUSTED_PROXIES`
as for Vaultwarden instead. The default, `local`, covers a proxy on the same host or in a private network;
one at any other address must be listed ([Configuration](configuration.md#differences-from-vaultwarden)).

### Access log

Kennword does not log requests itself; the web server's access log does. Vaultwarden's own request log
leaves out the values of the query (since
[dani-garcia/vaultwarden#7929](https://github.com/dani-garcia/vaultwarden/pull/7929), after 1.37.5),
because they can hold secrets: the access code of a login with another device, the token of an
attachment download, the code of an SSO login, or the access token a client sends to
`/notifications/hub`. The access logs of nginx and Apache keep the query. To log the path alone,
define a format in nginx's `http` block:

```nginx
map $request_uri $request_path {
    ~^(?<path>[^?]*) $path;
}
log_format kennword '$remote_addr - $remote_user [$time_local] "$request_method $request_path $server_protocol" '
                    '$status $body_bytes_sent "$http_referer" "$http_user_agent"';
```

and use it in the `server` block with `access_log /var/log/nginx/kennword.log kennword;`. With Apache,
inside the `VirtualHost`:

```apache
LogFormat "%h %l %u %t \"%m %U %H\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"" kennword
CustomLog /var/log/apache2/kennword.log kennword
```

## Things not to do

- Do not run `php artisan optimize`, `config:cache` or `route:cache`. With a cached configuration
  Laravel stops reading `.env`, and the routes depend on `DOMAIN`.
- Do not change Laravel's cache, session or queue drivers to a database: Kennword shares its
  database with Vaultwarden and adds no tables of its own.

## Scheduled jobs

Vaultwarden runs jobs on a schedule: it purges expired Sends, the trash (with `TRASH_AUTO_DELETE_DAYS`),
old events (with `EVENTS_DAYS_RETAIN`) and unfinished logins, mails users about two-step logins that
were not completed, and grants and reminds of emergency access requests. Kennword runs them with
Artisan, as the user PHP runs as. Either keep the scheduler running as a service, like Vaultwarden's
own scheduler, which checks every `JOB_POLL_INTERVAL_MS` (30 seconds by default):

```bash
php artisan kennword:schedule
```

for example with a systemd unit:

```ini
[Unit]
Description=Kennword scheduled jobs
After=network.target

[Service]
User=www-data
WorkingDirectory=/var/www/kennword
ExecStart=/usr/bin/php artisan kennword:schedule
Restart=always

[Install]
WantedBy=multi-user.target
```

It stops between two checks on `SIGTERM` or `SIGINT` (with PHP's `pcntl` extension). Or, where only
cron is available, check once a minute:

```cron
* * * * * cd /var/www/kennword && php artisan kennword:schedule --once
```

`--once` keeps the time of the previous run in Laravel's cache and skips a run while the previous one
is still busy. The first run, like the service's first check, only notes the time.

The schedules are Vaultwarden's settings (`SEND_PURGE_SCHEDULE`, `TRASH_PURGE_SCHEDULE`, ...): cron
expressions with seconds, always in UTC. A job runs at most once per check, so with cron at most once a
minute. A blank schedule turns a job off, `JOB_POLL_INTERVAL_MS=0` all of them. To run one job right
away, whatever its schedule:

```bash
php artisan kennword:job trash_purge
```

## Live notifications

The Bitwarden clients keep a WebSocket open to `/notifications/hub`, through which Vaultwarden tells them
at once when something changed on another device; a device that logs in with the help of another one
waits on `/notifications/anonymous-hub` for the approval. PHP-FPM cannot keep such connections open, so
a small daemon serves both hubs:

```bash
php artisan kennword:notifications
```

It listens on `127.0.0.1:3012` (`--listen=address:port` to change that) and needs PHP's `pcntl`
extension to stop cleanly. The web requests hand their notifications to it through the Unix socket
`notifications.sock` in the data folder, which only the daemon's user and group may use; every message
is signed with a key derived from the RSA key both read, carries its time and is accepted only once.
Where Unix sockets are not available, or the data folder's path is too long for one (about
100 characters), set a TCP address for both sides in `.env`:

```dotenv
NOTIFICATIONS_SOCKET=tcp://127.0.0.1:3013
```

The daemon listens there only on a loopback address (or `localhost`) or another address that is not
reachable from the internet; it refuses `0.0.0.0`, `[::]` and public addresses.

Without the daemon, or with `ENABLE_WEBSOCKET=false` (the daemon then refuses to start), Kennword
behaves like Vaultwarden with WebSockets turned off: the clients see changes at their next sync.

Run it as a service, as the user PHP runs as (so that it can read the RSA key and the database, in which
it looks up the account and device of each client that connects, and the web requests can reach its
socket, which is open to the daemon's user and group only), for example with systemd:

```ini
[Unit]
Description=Kennword live notifications
After=network.target

[Service]
User=www-data
WorkingDirectory=/var/www/kennword
ExecStart=/usr/bin/php artisan kennword:notifications
Restart=always

[Install]
WantedBy=multi-user.target
```

Then let the web server pass everything below `/notifications/` to the daemon, with the path unchanged
(below the path of `DOMAIN`, if it has one). With nginx, inside the `server` block:

```nginx
location /notifications/ {
    proxy_pass http://127.0.0.1:3012;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 1h;
}
```

With Apache 2.4.47 or newer, `mod_proxy` and `mod_proxy_http`:

```apache
ProxyPass /notifications/ http://127.0.0.1:3012/notifications/ upgrade=websocket
```

The `RequestHeader` line of the `VirtualHost` [above](#apache) hands the daemon the client's address too.

The daemon reads the client's address from `IP_HEADER` like Vaultwarden (`X-Real-IP` from a local proxy
by default); the anonymous hub allows 25 connections per address and 200 in all. It is a single PHP
process, so it holds at most 800 connections at a time (PHP's `stream_select()` handles about a
thousand), drops a client that leaves more than 256 KB unread and keeps what all connections hold below
32 MB. PHP's default `memory_limit` of 128M is enough for that.

### Push notifications for the mobile apps

The mobile apps are notified through Bitwarden's push relay, as with Vaultwarden. Request an
installation id and key at <https://bitwarden.com/host> and set:

```dotenv
PUSH_ENABLED=true
PUSH_INSTALLATION_ID=...
PUSH_INSTALLATION_KEY=...
# For installations registered in the EU region:
# PUSH_RELAY_URI=https://api.bitwarden.eu
# PUSH_IDENTITY_URI=https://identity.bitwarden.eu
```

This needs no daemon: the web requests send the notifications themselves, once their response is out.

`PUT /api/devices/identifier/<id>/clear-token` needs no login, as with Bitwarden's server and
Vaultwarden, because the clients call it after they have dropped their tokens. Anyone who knows a
device's identifier can therefore stop push notifications to that device until it logs in again.

## Backups

Back up regularly, and before every update:

- **The database.** With SQLite, *Backup database* in the admin panel writes a consistent copy next to
  `db.sqlite3`; or stop Kennword (with the scheduler and the notifications daemon) and copy `db.sqlite3`
  with its `-wal` and `-shm` files. With MySQL or PostgreSQL, use `mysqldump` or `pg_dump`.
- **The `data` folder:** the RSA key, attachments, Sends and `config.json`. The icon cache can be left out.
- **The settings:** `.env`, or wherever the environment variables are set.

A backup holds the same secrets as the server (the RSA key signs login tokens for every account), so keep
it as well protected, and somewhere else. Try a restore once, into a separate folder and database.

## Updating

1. Back up the database and the `data` folder ([Backups](#backups)).
2. Fetch the new version and its dependencies. In a Git checkout:

   ```bash
   git pull
   composer install --no-dev --optimize-autoloader
   ```

   An installation made with `composer create-project` has nothing to pull from. Install the new version
   next to it without the setup steps, move the settings, the data and the web vault over, and swap the
   folders:

   ```bash
   composer create-project --no-dev --no-scripts lumundi/kennword kennword-new
   rm -r kennword-new/data
   mv kennword/.env kennword/data kennword/web-vault kennword-new/
   mv kennword kennword-old
   mv kennword-new kennword
   cd kennword
   ```

   From a release archive, replace the code and keep `.env` and `data/`: unpack the new archive next to
   the installation, move the two over (in place of the new, empty `data`), and swap the folders, so
   that the document root keeps its path. The new archive brings its own web vault; leave the old one
   behind. With a file manager or FTP client, do the same by renaming and moving:

   ```bash
   tar -xzf kennword-1.1.0.tar.gz
   rm -r kennword-1.1.0/data
   mv kennword/.env kennword/data kennword-1.1.0/
   mv kennword kennword-old
   mv kennword-1.1.0 kennword
   cd kennword
   ```

   If `DATA_FOLDER` points outside the installation, only `.env` moves. Do not unpack the new archive
   over the old folder: files that the new version no longer has would stay behind.

3. Apply new schema migrations:

   ```bash
   php artisan kennword:migrate
   ```

4. Install the web vault of the new version. Unless it pins another one, or it came with the release
   archive, nothing happens:

   ```bash
   php artisan kennword:web-vault
   ```

5. Restart the scheduler and the notifications daemon, if you use them, so that they load the new code.

The [releases](https://github.com/Lumundi/kennword/releases) list what changed; `main` is
the current state between them.
