<?php

declare(strict_types=1);

namespace Ixbox\LaravelWristband\Tests\Feature;

use Illuminate\Auth\Events\Authenticated;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Ixbox\Wristband\Clock\FrozenClock;
use Ixbox\Wristband\Exception\ClaimInvalidException;
use Ixbox\Wristband\Jwks\JwksProviderInterface;
use Ixbox\Wristband\Jwks\StaticJwksProvider;
use Ixbox\Wristband\Request\ProxyRequest;
use Ixbox\Wristband\Testing\JwtTokenFactory;
use Ixbox\LaravelWristband\ClientUser;
use Ixbox\LaravelWristband\Events\IdentityRejected;
use Ixbox\LaravelWristband\SourceFactory;
use Ixbox\LaravelWristband\Testing\InteractsWithWristband;
use Ixbox\LaravelWristband\Tests\Fixtures\User;
use Ixbox\LaravelWristband\Tests\TestCase;
use Ixbox\LaravelWristband\WristbandGuard;

final class M2mTest extends TestCase
{
    use InteractsWithWristband;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('auth.guards.m2m', [
            'driver' => 'wristband',
            'mode' => 'client',
            'source' => 'bearer',
            'bearer' => [
                'token_use' => 'access',
                'required_scopes' => ['orders/read'],
            ],
        ]);
    }

    protected function defineRoutes($router): void
    {
        parent::defineRoutes($router);
        Route::get('/m2m/whoami', static function () {
            $user = Auth::guard('m2m')->user();

            return [
                'class' => $user !== null ? $user::class : null,
                'id' => $user?->getAuthIdentifier(),
                'scopes' => $user instanceof ClientUser ? $user->scopes() : null,
            ];
        });
        Route::get('/m2m/orders', static fn () => ['ok' => true])->middleware(['auth:m2m', 'wristband.scopes:orders/read']);
        Route::post('/m2m/orders', static fn () => ['ok' => true])->middleware(['auth:m2m', 'wristband.scopes:orders/write']);
    }

    public function testClientModeAuthenticatesWithoutAUserProvider(): void
    {
        Event::fake([Authenticated::class]);

        $this->actingAsClient('svc-a', ['orders/write'], [], 'm2m')
            ->getJson('/m2m/whoami')
            ->assertOk()
            ->assertExactJson(['class' => ClientUser::class, 'id' => 'svc-a', 'scopes' => ['orders/write', 'orders/read']]);

        Event::assertDispatched(Authenticated::class, static fn (Authenticated $e): bool => $e->guard === 'm2m' && $e->user instanceof ClientUser);
        self::assertSame(0, User::count());
    }

    public function testGuardRequiredScopeIsEnforced(): void
    {
        Event::fake([IdentityRejected::class]);
        // Issue a token by hand that lacks the guard's required scope.
        $this->actingAsClient('svc-a', [], [], 'm2m');
        $jwt = $this->bearerTokenFactory();
        $token = $jwt->issue(['sub' => 'svc-a', 'client_id' => 'svc-a', 'token_use' => 'access', 'scope' => 'orders/write']);

        $this->withHeader('Authorization', 'Bearer ' . $token)->getJson('/m2m/whoami')->assertJson(['class' => null]);
        Event::assertDispatched(IdentityRejected::class, static fn (IdentityRejected $e): bool => $e->exception->reason() === 'scope_missing');
    }

    public function testScopeMiddleware(): void
    {
        $this->actingAsClient('svc-a', [], [], 'm2m')->getJson('/m2m/orders')->assertOk();
        $this->actingAsClient('svc-a', [], [], 'm2m')->postJson('/m2m/orders')->assertForbidden();
        $this->actingAsClient('svc-a', ['orders/write'], [], 'm2m')->postJson('/m2m/orders')->assertOk();
        $this->flushHeaders()->postJson('/m2m/orders')->assertUnauthorized();
    }

    public function testUserGuardIsUnaffected(): void
    {
        User::create(['email' => 'taro@example.com']);

        $this->actingAsAlbUser('taro@example.com')->getJson('/whoami')->assertJson(['user' => 'taro@example.com']);
        self::assertInstanceOf(WristbandGuard::class, Auth::guard('edge'));
        self::assertSame(WristbandGuard::MODE_USER, Auth::guard('edge')->mode());
    }

    public function testPerGuardBearerSettingsWithDifferentIssuers(): void
    {
        // Global bearer settings: user ID tokens from one issuer.
        $clock = new FrozenClock(time());
        $users = new JwtTokenFactory('https://users.example.test', 'web-client', 'RS256', $clock, 'k-users');
        $machines = new JwtTokenFactory('https://machines.example.test', 'svc-a', 'RS256', $clock, 'k-machines');
        app()->instance(JwksProviderInterface::class, new StaticJwksProvider([
            'keys' => array_merge($users->jwks()['keys'], $machines->jwks()['keys']),
        ]));
        config([
            'wristband.bearer.issuer' => $users->issuer(),
            'wristband.bearer.audiences' => [$users->audience()],
        ]);
        $factory = app(SourceFactory::class);
        $m2mOverrides = ['bearer' => ['issuer' => $machines->issuer(), 'audiences' => ['svc-a'], 'token_use' => 'access', 'required_scopes' => ['orders/read']]];
        $m2mToken = $machines->issue(['aud' => null, 'client_id' => 'svc-a', 'token_use' => 'access', 'scope' => 'orders/read']);

        $userRequest = ProxyRequest::fromArray(['authorization' => 'Bearer ' . $users->issue(['sub' => 'u-1'])]);
        $m2mRequest = ProxyRequest::fromArray(['authorization' => 'Bearer ' . $m2mToken]);

        self::assertSame('u-1', $factory->make('bearer')->authenticate($userRequest)->sub());
        self::assertSame('svc-a', $factory->make('bearer', $m2mOverrides)->authenticate($m2mRequest)->clientId());

        foreach ([[$factory->make('bearer'), $m2mRequest], [$factory->make('bearer', $m2mOverrides), $userRequest]] as [$source, $request]) {
            try {
                $source->authenticate($request);
                self::fail('A token from the other issuer must be rejected.');
            } catch (ClaimInvalidException $e) {
                self::assertSame('issuer_mismatch', $e->reason());
            }
        }
    }

    public function testRequiredClaimsFromConfig(): void
    {
        config(['auth.guards.m2m.bearer.required_claims' => ['client_id' => ['svc-a', 'svc-b']]]);

        $this->actingAsClient('svc-b', [], [], 'm2m')->getJson('/m2m/whoami')->assertJson(['id' => 'svc-b']);
        $this->actingAsClient('svc-c', [], [], 'm2m')->getJson('/m2m/whoami')->assertJson(['class' => null]);
    }

    public function testClientUserShape(): void
    {
        $this->actingAsClient('svc-a', ['x'], [], 'm2m')->get('/m2m/whoami');
        $user = Auth::guard('m2m')->user();
        self::assertInstanceOf(ClientUser::class, $user);
        self::assertSame('client_id', $user->getAuthIdentifierName());
        self::assertSame('', $user->getAuthPassword());
        self::assertNull($user->getRememberToken());
        self::assertTrue($user->hasScope('x'));
        self::assertSame(['client_id' => 'svc-a', 'sub' => 'svc-a', 'scopes' => ['x', 'orders/read']], $user->toArray());
    }
}
