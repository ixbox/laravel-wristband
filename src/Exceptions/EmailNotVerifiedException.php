<?php

declare(strict_types=1);

namespace Ixbox\LaravelWristband\Exceptions;

use Ixbox\Wristband\Exception\AuthenticationException;

/** The IdP reported email_verified = false while users are identified by email. */
final class EmailNotVerifiedException extends AuthenticationException
{
}
