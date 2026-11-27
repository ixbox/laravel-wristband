<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity\Events;

use Ixbox\EdgeIdentity\Identity;

/**
 * The edge authenticated the person, but no application user matches
 * (and auto provisioning did not create one). Use it to show a
 * "you have no account" page instead of a login loop.
 */
final class UserNotFound
{
    public function __construct(
        public readonly string $guard,
        public readonly Identity $identity,
    ) {
    }
}
