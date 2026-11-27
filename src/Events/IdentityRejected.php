<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity\Events;

use Ixbox\EdgeIdentity\Exception\AuthenticationException;

/**
 * A credential was present but rejected (bad signature, expired, wrong
 * signer, untrusted peer, unverified email...). Not fired when no
 * credential was sent at all.
 */
final class IdentityRejected
{
    public function __construct(
        public readonly string $guard,
        public readonly AuthenticationException $exception,
    ) {
    }
}
