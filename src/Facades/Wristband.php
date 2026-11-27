<?php

declare(strict_types=1);

namespace Ixbox\LaravelWristband\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static \Ixbox\Wristband\Identity|null identity(?string $guard = null)
 * @method static \Illuminate\Http\RedirectResponse logoutResponse()
 *
 * @see \Ixbox\LaravelWristband\Wristband
 */
class Wristband extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return \Ixbox\LaravelWristband\Wristband::class;
    }
}
