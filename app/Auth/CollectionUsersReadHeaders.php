<?php

namespace App\Auth;

/**
 * auth::CollectionUsersReadHeaders: the collection's /users route, narrower than /details.
 */
final readonly class CollectionUsersReadHeaders extends CollectionHeaders
{
    protected static function action(): CollectionAction
    {
        return CollectionAction::ReadAccess;
    }
}
