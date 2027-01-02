<?php

namespace App\Auth;

/**
 * auth::CollectionReadHeaders: who may read the collection and its access.
 */
final readonly class CollectionReadHeaders extends CollectionHeaders
{
    protected static function action(): CollectionAction
    {
        return CollectionAction::Read;
    }
}
