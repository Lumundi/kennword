<?php

namespace App\Auth;

/**
 * auth::CollectionDeleteHeaders: who may delete the collection.
 */
final readonly class CollectionDeleteHeaders extends CollectionHeaders
{
    protected static function action(): CollectionAction
    {
        return CollectionAction::Delete;
    }
}
