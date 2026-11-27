<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static \Ixbox\EdgeIdentity\Identity|null identity(?string $guard = null)
 * @method static \Illuminate\Http\RedirectResponse logoutResponse()
 *
 * @see \Ixbox\LaravelEdgeIdentity\EdgeIdentity
 */
class EdgeIdentity extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return \Ixbox\LaravelEdgeIdentity\EdgeIdentity::class;
    }
}
