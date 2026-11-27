<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity\Tests\Feature;

use Illuminate\Auth\Events\Authenticated;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Ixbox\EdgeIdentity\Exception\ConfigurationException;
use Ixbox\EdgeIdentity\Exception\SignatureInvalidException;
use Ixbox\EdgeIdentity\Testing\AlbTokenFactory;
use Ixbox\LaravelEdgeIdentity\EdgeIdentityGuard;
use Ixbox\LaravelEdgeIdentity\Events\IdentityRejected;
use Ixbox\LaravelEdgeIdentity\Events\UserNotFound;
use Ixbox\LaravelEdgeIdentity\Exceptions\EmailNotVerifiedException;
use Ixbox\LaravelEdgeIdentity\Testing\InteractsWithEdgeIdentity;
use Ixbox\LaravelEdgeIdentity\Tests\Fixtures\CreatesUsers;
use Ixbox\LaravelEdgeIdentity\Tests\Fixtures\User;
use Ixbox\LaravelEdgeIdentity\Tests\TestCase;
use Psr\Log\AbstractLogger;

final class GuardTest extends TestCase
{
    use InteractsWithEdgeIdentity;

    public function testAlbHeaderLogsTheUserIn(): void
    {
        Event::fake([Authenticated::class]);
        $user = User::create(['email' => 'taro@example.com']);

        $this->actingAsAlbUser($user, ['cognito:groups' => ['admin']])
            ->getJson('/whoami')
            ->assertOk()
            ->assertExactJson(['user' => 'taro@example.com', 'identity' => $this->identitySub(), 'source' => 'alb', 'groups' => ['admin']]);

        Event::assertDispatched(Authenticated::class, static fn (Authenticated $e): bool => $e->guard === 'edge' && $e->user->getAuthIdentifier() === $user->id);
    }

    public function testNoHeaderMeansGuest(): void
    {
        Event::fake();
        $this->getJson('/whoami')->assertExactJson(['user' => null, 'identity' => null, 'source' => null, 'groups' => null]);
        $this->getJson('/protected')->assertUnauthorized();
        Event::assertNotDispatched(IdentityRejected::class);
    }

    public function testAuthMiddleware(): void
    {
        User::create(['email' => 'taro@example.com']);
        $this->actingAsAlbUser('taro@example.com')->getJson('/protected')->assertOk()->assertJson(['email' => 'taro@example.com']);
    }

    public function testUnknownUserIsGuestButIdentityIsAvailable(): void
    {
        Event::fake([UserNotFound::class]);

        $this->actingAsAlbUser('nobody@example.com')
            ->getJson('/whoami')
            ->assertJson(['user' => null, 'source' => 'alb']);

        Event::assertDispatched(UserNotFound::class, static fn (UserNotFound $e): bool => $e->identity->email() === 'nobody@example.com');
    }

    public function testForgedTokenIsRejectedAndLogged(): void
    {
        Event::fake([IdentityRejected::class]);
        $logger = new class () extends AbstractLogger {
            /** @var list<array{0: mixed, 1: string, 2: array<string, mixed>}> */
            public array $records = [];

            public function log($level, \Stringable|string $message, array $context = []): void
            {
                $this->records[] = [$level, (string) $message, $context];
            }
        };
        Log::shouldReceive('channel')->andReturn($logger);
        User::create(['email' => 'taro@example.com']);

        // Configure the app for one key, then send a token signed by another key with the same kid.
        $this->actingAsAlbUser('taro@example.com');
        $real = $this->albTokenFactory();
        $forger = new AlbTokenFactory($real->signer(), $real->clientId(), $real->issuer(), null, $real->kid());

        $this->withHeader('x-amzn-oidc-data', $forger->issue(['email' => 'taro@example.com']))
            ->getJson('/whoami')
            ->assertJson(['user' => null, 'identity' => null]);

        Event::assertDispatched(IdentityRejected::class, static fn (IdentityRejected $e): bool => $e->exception instanceof SignatureInvalidException);
        self::assertCount(1, $logger->records);
        [$level, $message, $context] = $logger->records[0];
        self::assertSame('warning', $level);
        self::assertSame('edge-identity: credential rejected', $message);
        self::assertSame(['guard' => 'edge', 'type' => 'SignatureInvalidException', 'reason' => 'signature_invalid'], array_intersect_key($context, ['guard' => 1, 'type' => 1, 'reason' => 1]));
        self::assertStringNotContainsString('eyJ', json_encode($context, JSON_THROW_ON_ERROR), 'The token must not be logged.');
    }

    public function testUnverifiedEmailIsRejected(): void
    {
        Event::fake([IdentityRejected::class]);
        User::create(['email' => 'taro@example.com']);

        $this->actingAsAlbUser('taro@example.com', ['email_verified' => 'false'])
            ->getJson('/whoami')
            ->assertJson(['user' => null]);

        Event::assertDispatched(IdentityRejected::class, static fn (IdentityRejected $e): bool => $e->exception instanceof EmailNotVerifiedException);

        config(['edge-identity.require_verified_email' => false]);
        Auth::forgetGuards();
        $this->getJson('/whoami')->assertJson(['user' => 'taro@example.com']);
    }

    public function testIdentifierBySub(): void
    {
        config(['edge-identity.identifier_claim' => 'sub', 'edge-identity.user_column' => 'sub']);
        $user = User::create(['email' => 'x@example.com', 'sub' => 'cognito-sub-1']);

        $this->actingAsAlbUser($user, ['email' => 'changed@example.com'])
            ->getJson('/whoami')
            ->assertJson(['user' => 'x@example.com', 'identity' => 'cognito-sub-1']);
    }

    public function testAutoProvisioning(): void
    {
        config(['edge-identity.auto_provision' => CreatesUsers::class]);

        $this->actingAsAlbUser('new@example.com', ['username' => 'newbie'])->getJson('/whoami')->assertJson(['user' => 'new@example.com']);
        self::assertSame('newbie', User::where('email', 'new@example.com')->value('name'));

        Auth::forgetGuards();
        $this->actingAsAlbUser('outsider@other.test')->getJson('/whoami')->assertJson(['user' => null]);
    }

    public function testInvalidProvisionerIsAConfigurationError(): void
    {
        config(['edge-identity.auto_provision' => \stdClass::class]);
        $this->expectException(ConfigurationException::class);
        Auth::guard('edge');
    }

    public function testBearerSource(): void
    {
        User::create(['email' => 'hanako@example.com']);

        $this->actingAsBearerUser('hanako@example.com', ['groups' => ['dev']])
            ->getJson('/whoami')
            ->assertJson(['user' => 'hanako@example.com', 'source' => 'bearer', 'groups' => ['dev']]);
    }

    public function testTrustedHeadersSource(): void
    {
        config([
            'edge-identity.source' => 'trusted_headers',
            'edge-identity.trusted_headers.shared_secret_header' => 'X-Edge-Secret',
            'edge-identity.trusted_headers.shared_secret' => 'a-very-long-shared-secret',
        ]);
        User::create(['email' => 'jiro@example.com']);
        $headers = ['X-Forwarded-User' => 'u-1', 'X-Forwarded-Email' => 'jiro@example.com'];

        $this->withHeaders($headers + ['X-Edge-Secret' => 'a-very-long-shared-secret'])
            ->getJson('/whoami')
            ->assertJson(['user' => 'jiro@example.com', 'source' => 'trusted_headers']);

        Auth::forgetGuards();
        $this->withHeaders($headers + ['X-Edge-Secret' => 'wrong-wrong-wrong-wrong'])
            ->getJson('/whoami')
            ->assertJson(['user' => null]);
    }

    public function testTrustedHeadersWithoutProtectionRefusesToStart(): void
    {
        config(['edge-identity.source' => 'trusted_headers']);
        $this->expectException(ConfigurationException::class);
        Auth::guard('edge');
    }

    public function testChainSource(): void
    {
        User::create(['email' => 'a@example.com']);
        // Prepare both sources' keys, then switch to the chain.
        $this->actingAsBearerUser('a@example.com');
        $bearerHeader = $this->defaultHeaders['Authorization'];
        $this->actingAsAlbUser('a@example.com');
        config(['edge-identity.source' => 'chain', 'edge-identity.chain' => ['alb', 'bearer']]);
        Auth::forgetGuards();

        $this->getJson('/whoami')->assertJson(['source' => 'alb']);

        Auth::forgetGuards();
        $this->flushHeaders()->withHeader('Authorization', $bearerHeader)->getJson('/whoami')->assertJson(['user' => 'a@example.com', 'source' => 'bearer']);
    }

    public function testPerGuardSourceOverride(): void
    {
        config(['auth.guards.api' => ['driver' => 'edge-identity', 'provider' => 'users', 'source' => 'bearer']]);
        User::create(['email' => 'a@example.com']);
        $this->actingAsBearerUser('a@example.com', [], 'api');
        config(['edge-identity.source' => 'alb']);
        Auth::forgetGuards();

        $this->get('/whoami');
        $guard = Auth::guard('api');
        self::assertInstanceOf(EdgeIdentityGuard::class, $guard);
        self::assertSame('bearer', $guard->identity()?->source());
    }

    public function testGuardIsResetForEachRequest(): void
    {
        User::create(['email' => 'a@example.com']);
        User::create(['email' => 'b@example.com']);

        $this->actingAsAlbUser('a@example.com')->getJson('/whoami')->assertJson(['user' => 'a@example.com']);
        $this->actingAsAlbUser('b@example.com')->getJson('/whoami')->assertJson(['user' => 'b@example.com']);
        $this->flushHeaders()->getJson('/whoami')->assertJson(['user' => null]);
    }

    public function testFailureExplainsWhy(): void
    {
        $this->get('/whoami');
        $guard = Auth::guard('edge');
        self::assertInstanceOf(EdgeIdentityGuard::class, $guard);
        self::assertSame('header_missing', $guard->failure()?->reason());
        self::assertFalse($guard->validate(['email' => 'x']));
    }

    public function testUnknownSourceIsAConfigurationError(): void
    {
        config(['edge-identity.source' => 'magic']);
        $this->expectException(ConfigurationException::class);
        Auth::guard('edge');
    }

    private function identitySub(): ?string
    {
        $guard = Auth::guard('edge');

        return $guard instanceof EdgeIdentityGuard ? $guard->identity()?->sub() : null;
    }
}
