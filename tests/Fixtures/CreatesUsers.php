<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity\Tests\Fixtures;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Ixbox\EdgeIdentity\Identity;
use Ixbox\LaravelEdgeIdentity\Contracts\UserProvisioner;

final class CreatesUsers implements UserProvisioner
{
    public function provision(Identity $identity, UserProvider $provider): ?Authenticatable
    {
        if ($identity->email() === null || !str_ends_with($identity->email(), '@example.com')) {
            return null;
        }

        return User::create(['email' => $identity->email(), 'name' => $identity->username() ?? $identity->sub()]);
    }
}
