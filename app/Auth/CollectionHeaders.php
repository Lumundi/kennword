<?php

namespace App\Auth;

use App\Config\Config;
use App\Http\Data\Query;
use App\Http\HttpStatus;
use App\Http\Unauthorized;
use App\Support\Uuid;
use Illuminate\Http\Request;

/**
 * auth::collection_headers!: a confirmed member who may do what the route does
 * with the collection of the request, the fourth path segment below /api or
 * the collectionId query field. Others get a 404, like in Bitwarden: the web
 * vault logs the user out on a 401.
 */
abstract readonly class CollectionHeaders extends OrgHeaders
{
    abstract protected static function action(): CollectionAction;

    /**
     * @throws HttpStatus|Unauthorized
     */
    final protected function check(Request $request): void
    {
        if (! $this->isConfirmed()) {
            throw new Unauthorized('You need to be a confirmed member of the organization to call this endpoint');
        }

        $segment = self::pathSegment($request, app(Config::class), 3);
        $query = Query::first($request, 'collectionId');
        $collectionId = match (true) {
            $segment !== null && Uuid::isValid($segment) => $segment,
            $query !== null && Uuid::isValid($query) => $query,
            default => throw new Unauthorized('Error getting the collection id'),
        };

        if (! static::action()->allowedFor($this->membership, $collectionId)) {
            throw new HttpStatus(404, "Collection not found. The current user isn't a manager for this collection");
        }
    }
}
