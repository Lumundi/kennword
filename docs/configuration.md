# Configuration

Kennword takes Vaultwarden's settings, under the same names, with the same defaults and the same
validation. Vaultwarden's documentation therefore applies:

- [`.env.template`](https://github.com/dani-garcia/vaultwarden/blob/d9c15a57f626348db121e48341e2a4c6b56b5547/.env.template)
  of the pinned commit lists every setting with its description
- the [Vaultwarden wiki](https://github.com/dani-garcia/vaultwarden/wiki) explains them in depth

This page covers where the settings come from and where Kennword differs.

## Where settings come from

Like Vaultwarden, in this order:

1. **Environment variables**, either real ones (set by the web server, PHP-FPM or the shell) or lines
   in `.env`. Real environment variables win over `.env`.
2. **`<NAME>_FILE`** instead of `<NAME>` reads the value from a file, for secrets such as
   `ADMIN_TOKEN_FILE` or `DATABASE_URL_FILE`.
3. **`config.json`** in the data folder (or at `CONFIG_FILE`) overrides the environment. The admin panel
   writes it, in Vaultwarden's format, so either implementation reads what the other saved.
4. **Defaults** for everything not set.

Invalid values and combinations are refused with Vaultwarden's error messages.

## Laravel's settings

The upper part of `.env` belongs to Laravel. Leave it as `.env.example` has it, set up for a server
(`APP_ENV=production`, `APP_DEBUG=false`), except:

- `APP_KEY`: created by `php artisan key:generate`
- `APP_ENV=local` and `APP_DEBUG=true` for development only
- `LOG_CHANNEL` and `LOG_STACK` if you want the log somewhere other than `storage/logs/laravel.log`

Keep the cache, session and queue drivers on `file` and `sync`. Laravel's `DB_*` variables are not
used; the database is configured with Vaultwarden's `DATABASE_URL`.

## Which settings take effect

Every setting is read and validated, and nearly all of them work as in Vaultwarden. These have no
effect:

- the database pool settings (see below)
- `TMP_FOLDER`: uploads wait in PHP's own temporary folder (`upload_tmp_dir`) until they are stored
- `DNS_PREFER_IPV6`: outgoing requests take the addresses in the order the system's resolver gives them
- `SMTP_DEBUG`, which makes Vaultwarden log the SMTP conversation; `SSO_DEBUG_TOKENS` only switches
  what is logged about the user who logged in with SSO, not the provider's tokens and answers

The `config:` items in [PARITY.md](../PARITY.md) show the state of each setting and how it is tested.

## Differences from Vaultwarden

- **Relative paths** (`DATA_FOLDER`, `DATABASE_URL` with SQLite, ...) are relative to the installation
  folder. Vaultwarden takes them relative to its working directory.
- **Storage** is a local folder. `ATTACHMENTS_FOLDER`, `SENDS_FOLDER` and `ICON_CACHE_FOLDER` take
  paths only; the `s3://` URLs that Vaultwarden builds with the `s3` feature accept are not supported.
- **Rocket's settings** (`ROCKET_ADDRESS`, `ROCKET_PORT`, `ROCKET_TLS` and the other `ROCKET_*`
  variables) do not exist: the web server and PHP take over their jobs. Upload limits are PHP's
  ([Installation](installation.md#php-settings)).
- **The database pool settings** `DATABASE_MAX_CONNS`, `DATABASE_MIN_CONNS`, `DATABASE_IDLE_TIMEOUT`,
  `DATABASE_TIMEOUT` and `DB_CONNECTION_RETRIES` are validated but have no effect: PHP opens one
  connection per request.
- **Logging** goes through Laravel's log (`storage/logs/laravel.log`, or wherever `LOG_CHANNEL` sends
  it), not to standard output. `LOG_LEVEL` takes Vaultwarden's values and sets the level of every
  channel: `trace` and `debug` become Laravel's `debug`, `warn` becomes `warning`, and `off` turns the
  log off. Levels for single modules, as in `info,vaultwarden::api::icons=debug`, are checked like
  Vaultwarden does, but only the first level counts. The lines look like Vaultwarden's
  (`EXTENDED_LOGGING`, `LOG_TIMESTAMP_FORMAT`), with `kennword` where Vaultwarden names its Rust
  module. `LOG_FILE` adds a file and `USE_SYSLOG` the syslog (as `vaultwarden`, facility user), as in
  Vaultwarden; a file is not reopened on `SIGHUP`, which PHP does not need. Requests themselves are
  not logged: the web server's access log takes the place of Vaultwarden's line for each request, and
  should leave out the values of the query as Vaultwarden does ([Installation](installation.md#access-log)).
- **Scheduled jobs** run in a process of their own (`php artisan kennword:schedule`) or from cron
  (`--once`), not inside the web server ([Installation](installation.md#scheduled-jobs)).
  `JOB_POLL_INTERVAL_MS` sets how often the process checks; with cron, cron decides, but `0` still
  turns all jobs off.
- **Live notifications** over WebSocket come from a daemon of their own (`php artisan
  kennword:notifications`), to which the web server passes `/notifications/`
  ([Installation](installation.md#live-notifications)). Requests reach it through a socket in the data
  folder, or at `NOTIFICATIONS_SOCKET`, a setting of Kennword's (`unix:///path` or
  `tcp://host:port`, on a loopback or other non-public address) for both sides. `ENABLE_WEBSOCKET=false`
  keeps the daemon from starting.
- **Push notifications** (`PUSH_*`) go to Bitwarden's relay like Vaultwarden's. The relay's access token
  is kept in Laravel's cache, shared by all PHP workers, for half of its lifetime. Every call to the
  relay goes out after the response, each with a timeout of ten seconds, so a relay that does not answer
  holds neither a login nor a request. Vaultwarden waits for device registrations and unregistrations
  and fails the request when the relay refuses them; here such a failure is only logged.
- **Rate limits** live in Laravel's cache (`storage/framework/cache`) instead of in memory, so all PHP
  workers share them. Vaultwarden keeps them per process. All addresses of an IPv6 /64 count as one, as in
  Vaultwarden's `main` since 31b1abac; 1.37.5 counts each address on its own.
- **SMTP timeout.** `SMTP_TIMEOUT` is how long one wait for the server may take (connecting, a reply, a
  write). Sending one mail, from connecting to the end of the conversation, may take four times that
  in all (60 seconds with the default of 15); a server that answers a few bytes at a time would otherwise
  hold the PHP worker for as long as it liked. The mail then fails with a timeout error.
- **Icon downloads** stop after twice `ICON_DOWNLOAD_TIMEOUT` in all. Each request has
  `ICON_DOWNLOAD_TIMEOUT`, as in Vaultwarden, so an icon that does not answer still gives way to the next;
  but the page and every icon tried also share that deadline. A PHP worker waits for the download, and a
  site that does not answer would otherwise hold it for minutes. A download that runs out of time is
  remembered like any failure (`ICON_CACHE_NEGTTL`).
- **Icon download limit.** The icon route needs no login and every download holds a PHP worker, so one
  address may start 60 downloads a minute (a burst of 60, then one more every second; a fixed limit, not a
  setting). Icons that are cached and failures that are remembered cost nothing. Over the limit the route
  answers with the fallback icon, which clients may not cache, and downloads nothing. Vaultwarden has no such
  limit.
- **Live notifications per account.** The daemon holds 800 connections in all; one account may hold 50,
  and past that its oldest connection makes way. Vaultwarden has no such limit.
- **Waiting on purpose.** Where Vaultwarden waits a second so that unknown addresses cannot be told
  apart by timing (the password hint, registration), a PHP worker waits with it; Vaultwarden's task
  waits without holding anything. The rate limits bound how many workers one address can keep busy.
- **The server's name.** Where Vaultwarden names itself to the clients (the `server` object of
  `/api/config`), Kennword names itself and links to its own repository, so that users find the
  source of the server they use and report problems in the right place.
- **SSO** works like Vaultwarden's ([setup guide](sso.md)), except that `SSO_DEBUG_TOKENS` logs none
  of the provider's tokens. The discovered provider is cached for `SSO_CLIENT_CACHE_EXPIRATION` seconds in Laravel's
  cache, so all PHP workers share it.
- **The admin diagnostics** name Kennword, with the Vaultwarden release it follows, and look for
  newer versions in Kennword's repository (its latest release, or the latest commit for an
  installation from a branch). The installed version is what Composer recorded when it last installed
  the checkout, so run `composer install` after updating. The page shows PHP's version and server API
  where Vaultwarden shows Rust's runtime.
- **Settings take effect at once.** Vaultwarden reads `config.json` when it starts and when its admin
  panel saves; PHP reads the configuration for every request. Setting or removing `ADMIN_TOKEN` in
  `config.json` therefore opens or closes the admin panel right away, where Vaultwarden needs a restart.
- **The id of the user key.** Clients since 2026.10 record the id of the account's user key once
  (`POST /api/accounts/key-management/user-key-id`) and send it with new items. Vaultwarden 1.37.5 keeps
  it when the account key is rotated and then refuses the items encrypted by the new key ("Invalid key
  cipher", reported as [dani-garcia/vaultwarden#7927](https://github.com/dani-garcia/vaultwarden/issues/7927)). Kennword, like Bitwarden's server, takes the id of the new key from the rotation
  (`newUserKeyId`), and drops the old one when the request names none, as the web vault's does, so that
  the clients record the new one. An account whose key Kennword rotated has no id or the new one,
  which Vaultwarden reads like any other.
- **Stricter checks.** A few checks and headers are stricter than Vaultwarden 1.37.5's:
  - The share routes (`PUT /api/ciphers/{id}/share`, `PUT /api/ciphers/share`) only take the user's
    own ciphers, as Bitwarden's server and Vaultwarden's `main` since 5ad0c6d4 do. This comes with
    the next pin anyway.
  - `POST /api/ciphers/bulk-collections` asks for what `PUT /api/ciphers/{id}/collections` asks for:
    write access with visible passwords, or manage. Vaultwarden only asks for write access, so a
    member whose passwords are hidden in one collection could add the item to another where they are
    not. Items that fail the check are skipped, like Vaultwarden skips items without write access.
  - A personal item that moves into an organization brings its attachments under
    `ORG_ATTACHMENT_LIMIT`. The clients upload the attachments again while the item is still
    personal, so Vaultwarden never checks the organization's limit.
  - The download link of a file Send stops working when the Send is disabled, expires or is due for
    deletion. Vaultwarden keeps it valid for its two minutes.
  - The live notifications hub (`/notifications/hub`) checks the access token like every other route
    does: its device and account must exist and its security stamp must be current. A token whose
    session ended with a logout, a password change or a deleted device or account opens no connection.
    An open connection is closed once its token expires, and the clients connect again with a new one.
    Vaultwarden checks the token's signature and expiry when the connection opens, and keeps it open.
  - Rotating an organization's API key ends the access tokens the old key got for the public API.
    The public API refuses a token issued before the key's last rotation (`revision_date`), to the
    second, so a token issued in the second of the rotation still works. Vaultwarden takes them
    until they expire, an hour after they were issued.
  - With `SSO_ENABLED` and `SSO_ONLY`, the personal API key (`client_credentials` with a `user.`
    client ID, as `bw login --apikey` sends it) is refused like the master password, with
    `SSO sign-in is required`. Organization API keys keep working. Vaultwarden refuses only the
    master password.
  - Failed checks count per account, from whatever address they come: the master password hash
    (the password login, `/api/two-factor/send-email-login` and every route that takes the hash or a
    mailed code as proof) and the codes typed at a two-factor login (authenticator app, email,
    YubiKey, recovery code). After 10 failures within 15 minutes, the account answers 429
    (`Too many failed attempts. Try again later.`) to all of them, the right password included, until
    the oldest failure is 15 minutes old. Nothing locks an account for good, and a successful check
    does not clear the failures. A login for an address without an account counts against that
    address, so the answer does not tell which addresses have one. The counts live in Laravel's cache
    like the rate limits. Someone who knows an address can hold its account back this way for as
    long as they keep failing; the limits per address still apply to them. Vaultwarden limits per
    address only.
  - An import or bulk action carries at most as many items as Bitwarden's servers take: a personal
    import 7000 items, as many folder assignments and 2000 folders; an organization import 40000
    items, twice as many collection and folder assignments and 2000 collections and folders; a bulk
    delete, restore, move, share, archive or unarchive 500 items, as many as the web vault selects.
    Larger requests are refused with Bitwarden's messages, such as "You cannot import this much data at
    once." The limit of bulk actions also covers lists that Bitwarden's server takes at any length,
    as far as the web vault selects them: the items and collections of
    `POST /api/ciphers/bulk-collections`, the collections that an item is created or shared into, the
    collections of a bulk delete or bulk access change (`You can only select up to 500 collections at
    a time.`), and the members of a bulk action on members: confirm, reinvite, revoke, restore, remove,
    and the public keys fetched before a confirmation (`You can only revoke up to 500 members at a
    time.`). `IMPORT_ITEM_LIMIT`, `ORG_IMPORT_ITEM_LIMIT` and `BULK_ITEM_LIMIT`, settings of Kennword's,
    change the numbers of items (the assignments follow them, folders and collections stay at 2000);
    `0` lifts a limit. Vaultwarden and Bitwarden's self-hosted server have no such limits.
  - A list of an organization's collections, groups or members in a request about access (an
    invitation, a member, a group, a collection, a bulk access change) names at most as many of them
    as the organization has. A longer list names one twice or one of another organization; it is
    refused before anything is written, with the message for an unknown one (`Invalid collection` and
    the like). Vaultwarden writes each entry as often as it is sent.
  - An invitation (`POST /api/organizations/{id}/users/invite`) names at most 20 addresses, as on all
    of Bitwarden's servers, its self-hosted one included; more are refused with `You can only submit
    up to 20 emails at a time.` The number follows no setting, and `BULK_ITEM_LIMIT=0` lifts it too.
    Vaultwarden takes any number.
  - A directory import through the public API (`POST /api/public/organization/import`, as the
    Directory Connector sends it) carries at most 2000 groups and 2000 members that are not marked
    deleted, as Bitwarden's cloud takes them unless the request says `largeImport`; Kennword applies
    this whatever `largeImport` says, and also takes at most 2000 members marked deleted and 20000
    member ids of all groups together. Larger imports are refused with `You cannot import this much
    data at once.` `DIRECTORY_IMPORT_ITEM_LIMIT`, a setting of Kennword's, changes the numbers of
    groups and members (the member ids of groups follow at ten times as many); a larger directory
    needs it raised, and `0` lifts the limit. Vaultwarden and Bitwarden's self-hosted server have no
    such limits.
  - The session cookie of the admin panel is marked `Secure` whenever `DOMAIN` is an `https://`
    address, also behind a proxy that does not send `X-Forwarded-Proto: https`. Vaultwarden marks it
    only when the request says it came over HTTPS (that header, or TLS of its own).
  - Every response carries `Vary: Origin`: the CORS headers depend on the origin of the request, and
    caches must not hand the answer for one origin to another.
  - `IP_HEADER_TRUSTED_PROXIES=local`, the default, accepts the client IP header only from addresses
    where a proxy in front of Kennword can run: loopback (`127.0.0.0/8`, `::1`), the private networks
    (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local addresses
    (`169.254.0.0/16`, `fe80::/10`) and the shared address space of carrier-grade NAT and overlay
    networks such as Tailscale (`100.64.0.0/10`). Vaultwarden accepts it from every address that is not
    globally reachable, which also takes in prefixes that clients anywhere connect from, such as 6to4
    (`2002::/16`), Teredo (`2001::/32`) and local-use NAT64 (`64:ff9b:1::/48`). Vaultwarden expects a
    reverse proxy in front that sets the header itself; in front of Kennword the web server is often the
    only one and passes the client's own header on to PHP. A proxy at another address that is not global
    (in the benchmarking range `198.18.0.0/15`, for example) must be listed.
  - Mail takes lettre 0.11.24's checks of what the SMTP server sends, as Vaultwarden's `main` does since
    4a0acc33: with `SMTP_SECURITY=starttls`, a session ends with `Unable to connect with STARTTLS: the
    server sent unexpected data before the TLS handshake.` when anything follows the reply to `STARTTLS`
    before the TLS handshake, and one reply may take 100,000 bytes. Vaultwarden 1.37.5 uses lettre
    0.11.23. This comes with the next pin anyway.
  - The SSO login matches the provider's identity (issuer and subject) exactly, byte for byte, and the
    address it links an existing account by exactly apart from case. Vaultwarden compares in the
    database, and MySQL and MariaDB compare with the column's collation, which by default ignores case
    and accents; there a provider account whose subject differs from another user's only in that way, or
    whose verified address differs only in accents, can be taken for that user's. A login whose identity
    or address the collation still takes for another user's is refused (`Existing user with a similar
    identity or email`, or `Existing SSO user with a similar identity` once it is linked) instead of
    being linked or signed up. PostgreSQL and SQLite compare exactly anyway.
  - Below the admin panel's path no response carries CORS headers, so no other origin passes the
    preflight that the panel's JSON requests need. With SSO, the provider's origin (`SSO_AUTHORITY`) is
    allowed without `Access-Control-Allow-Credentials`: none of the login's steps sends a request with
    credentials from the provider's pages. Vaultwarden allows that origin with credentials on every path,
    the admin panel included, which matters when the provider runs on the same site as the vault.
  - The SSO login checks the client's PKCE verifier against the stored challenge itself, also with
    `SSO_PKCE=true`, where the verifier goes to the provider as well. Vaultwarden checks it only with
    `SSO_PKCE=false` and otherwise relies on the provider, which may ignore PKCE.
  - Duo keys of a user's own (`PUT /api/two-factor/duo`) must name one of Duo's API hosts,
    `api-….duosecurity.com` or `api-….duofederal.com`, without port or path, as Bitwarden's server asks,
    or the host of `DUO_HOST`; others are refused with `Host is invalid.` before anything is sent to
    them. A Duo method stored with another host, by Vaultwarden for example, is neither offered at login
    nor listed; an account whose only method it is answers like one whose methods the server cannot
    check, until the user or the admin panel removes it. The global keys of `DUO_HOST` are not checked.
    Vaultwarden takes any host.
  - The policies an invitation shows before the invited person has an account
    (`/api/organizations/{id}/policies/token`) are only those that are on, and only for a pending
    invitation of the user the token names (otherwise `Organization not found`), as in Vaultwarden's
    `main` since b12874bd. Vaultwarden 1.37.5 shows all of them to any invitation token of the
    organization until it expires, also after the invitation was revoked.
  - An account that an SSO identity is linked to cannot be registered (`Registration not allowed or
    user already exists`), also while it has no master password yet, as in Vaultwarden's `main` since
    edcbb6a2. Its owner sets the master password after logging in with SSO. Vaultwarden 1.37.5 lets
    anyone with a verification token for the address register such an account and set its master
    password.
  - Changing a member's role in the admin panel also sets their access to all collections, as in
    Vaultwarden 1.38.0: Owners and Admins get it, a Manager keeps it only if they were a Manager with
    it before, Users never have it. An owner who is not confirmed can be changed even when no other
    confirmed owner exists. Vaultwarden 1.37.5 only changes the role.
  - Account recovery needs a member who accepted the invitation (`Organization user must accept the
    invitation for password reset functionality`), a recovery asks for at least one action, and
    `auto-enroll-status` answers only for the user's own organizations (404 otherwise), as in
    Vaultwarden 1.38.0.
  - An address with a NUL byte matches no account, on every database, and an SSO login whose identity
    or address from the provider holds one is refused (`The identity or the email from the provider
    contains a NUL byte`). Vaultwarden finds no account for such an address on PostgreSQL, which
    refuses the byte, but MySQL's and MariaDB's collations skip it, so that `ki\0m@example.com` is
    taken for `kim@example.com` there, and on SQLite an SSO identity with the byte is signed up.
  - The password hint (`POST /api/accounts/password-hint`) is mailed to the account's address as
    stored. Vaultwarden mails it to the address in the request, which on MySQL and MariaDB may differ
    from the account's: their collations ignore case and accents, so that `kim@exämple.com` finds the
    account of `kim@example.com` and gets its hint.
- **Development routes.** Vaultwarden's debug builds serve static files from the source tree at
  `/vw_static/`; release builds do not, and neither does Kennword.
- **Caches.** Do not cache Laravel's configuration or routes (see
  [Installation](installation.md#things-not-to-do)).
