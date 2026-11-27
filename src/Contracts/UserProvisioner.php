<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Ixbox\EdgeIdentity\Identity;

/**
 * Creates an application user for a verified identity that has no user yet.
 * Register the class in config('edge-identity.auto_provision').
 */
interface UserProvisioner
{
    /**
     * Return the new user, or null to leave the request unauthenticated.
     */
    public function provision(Identity $identity, UserProvider $provider): ?Authenticatable;
}
