<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity\Exceptions;

use Ixbox\EdgeIdentity\Exception\AuthenticationException;

/** The IdP reported email_verified = false while users are identified by email. */
final class EmailNotVerifiedException extends AuthenticationException
{
}
