<?php

declare(strict_types=1);

namespace Ixbox\LaravelWristband\Http\Middleware;

use Closure;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Http\Request;
use Ixbox\LaravelWristband\WristbandGuard;
use Symfony\Component\HttpFoundation\Response;

/**
 * Requires every listed scope on the token of the current wristband guard.
 *
 *     Route::post('/orders', ...)->middleware(['auth:m2m', 'wristband.scopes:orders/write']);
 *
 * 401 when there is no verified identity, 403 when a scope is missing.
 */
final class RequireScopes
{
    public function __construct(
        private readonly AuthFactory $auth,
    ) {
    }

    public function handle(Request $request, Closure $next, string ...$scopes): Response
    {
        $guard = $this->auth->guard();
        $identity = $guard instanceof WristbandGuard ? $guard->identity() : null;
        if ($identity === null) {
            throw new AuthenticationException('Unauthenticated.');
        }
        foreach ($scopes as $scope) {
            if (!$identity->hasScope($scope)) {
                throw new AuthorizationException('The token lacks the scope "' . $scope . '".');
            }
        }

        /** @var Response */
        return $next($request);
    }
}
