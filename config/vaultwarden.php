<?php

// Vaultwarden's own settings (DATA_FOLDER, DOMAIN, ...) are not Laravel
// configuration; they are read like Vaultwarden reads them, see
// App\Config\Config.

return [

    /*
    |--------------------------------------------------------------------------
    | Upstream versions
    |--------------------------------------------------------------------------
    |
    | The Vaultwarden release and web vault build this implementation mirrors
    | (see parity/reference.json). Templates compare the release through the
    | "vwver" helper; "webver" compares the version of the installed web vault
    | (App\Support\WebVault), like Vaultwarden.
    |
    */

    'version' => '1.37.5',

    'web_vault_version' => '2026.10.1',

    /*
    |--------------------------------------------------------------------------
    | Notifications daemon
    |--------------------------------------------------------------------------
    |
    | Where requests hand their live notifications to the daemon
    | (php artisan kennword:notifications) and where it listens for them:
    | unix:///path/to/socket or tcp://127.0.0.1:port. Null means the Unix
    | socket notifications.sock in DATA_FOLDER.
    |
    */

    'notifications_socket' => env('NOTIFICATIONS_SOCKET'),

    /*
    |--------------------------------------------------------------------------
    | Item limits
    |--------------------------------------------------------------------------
    |
    | How many items one import or bulk action may carry (App\Support\ItemLimits):
    | a personal import (7000 unless set), an organization import (40000) and
    | a bulk delete, restore, move, share, archive or unarchive (500), as on
    | Bitwarden's servers; the bulk limit also counts the collections and
    | members one request selects. A directory import through the public API
    | takes 2000 groups and as many members. 0 lifts a limit.
    |
    */

    'item_limits' => [
        'import' => env('IMPORT_ITEM_LIMIT'),
        'org_import' => env('ORG_IMPORT_ITEM_LIMIT'),
        'bulk' => env('BULK_ITEM_LIMIT'),
        'directory_import' => env('DIRECTORY_IMPORT_ITEM_LIMIT'),
    ],

];
