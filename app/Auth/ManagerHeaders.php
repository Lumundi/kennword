<?php

namespace App\Auth;

/**
 * auth::ManagerHeaders: who may manage the collection of the request.
 */
final readonly class ManagerHeaders extends CollectionHeaders
{
    protected static function action(): CollectionAction
    {
        return CollectionAction::Edit;
    }
}
