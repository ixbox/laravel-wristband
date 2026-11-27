<?php

declare(strict_types=1);

namespace Ixbox\LaravelWristband\Testing;

use Illuminate\Contracts\Auth\Authenticatable;
use Ixbox\Wristband\Jwks\JwksProviderInterface;
use Ixbox\Wristband\Key\KeyProviderInterface;
use Ixbox\Wristband\Source\AlbOidcDataSource;
use Ixbox\Wristband\Testing\AlbTokenFactory;
use Ixbox\Wristband\Testing\JwtTokenFactory;

/**
 * Sends requests as if they came through the edge, with real signed tokens,
 * so the guard runs its full verification path.
 *
 * PHPUnit:  use InteractsWithWristband;  (in a Laravel TestCase)
 * Pest:     uses(InteractsWithWristband::class)->in('Feature');
 *
 *     $this->actingAsAlbUser($user)->get('/dashboard')->assertOk();
 *     $this->actingAsBearerUser($user, ['groups' => ['admin']])->getJson('/api/me');
 *
 * @mixin \Illuminate\Foundation\Testing\TestCase
 */
trait InteractsWithWristband
{
    private ?AlbTokenFactory $wristbandAlb = null;

    private ?JwtTokenFactory $wristbandJwt = null;

    /**
     * Adds a valid x-amzn-oidc-data header for $user to subsequent requests.
     *
     * @param Authenticatable|string $user  a user (its user_column value becomes the identifier claim) or the identifier itself
     * @param array<string, mixed>   $claims extra or overriding payload claims
     * @param array<string, mixed>   $header extra or overriding JWT header members
     */
    public function actingAsAlbUser(Authenticatable|string $user, array $claims = [], ?string $guard = null, array $header = []): static
    {
        $alb = $this->albTokenFactory();
        app()->instance(KeyProviderInterface::class, $alb->keyProvider());
        $this->useWristbandSource('alb', $guard, [
            'wristband.alb.signer_arns' => [$alb->signer()],
            'wristband.alb.client_id' => $alb->clientId(),
            'wristband.alb.issuer' => null,
            'wristband.alb.region' => null,
        ]);

        return $this->withHeader(AlbOidcDataSource::HEADER, $alb->issue($this->wristbandClaims($user, $claims), $header));
    }

    /**
     * Adds a valid "Authorization: Bearer <JWT>" header for $user to subsequent requests.
     *
     * @param Authenticatable|string $user
     * @param array<string, mixed>   $claims
     */
    public function actingAsBearerUser(Authenticatable|string $user, array $claims = [], ?string $guard = null): static
    {
        $jwt = $this->bearerTokenFactory();
        app()->instance(JwksProviderInterface::class, $jwt->jwksProvider());
        $this->useWristbandSource('bearer', $guard, [
            'wristband.bearer.issuer' => $jwt->issuer(),
            'wristband.bearer.audiences' => [$jwt->audience()],
            'wristband.bearer.header' => 'Authorization',
            'wristband.bearer.scheme' => 'Bearer',
            'wristband.bearer.token_use' => null,
        ]);

        return $this->withHeader('Authorization', 'Bearer ' . $jwt->issue($this->wristbandClaims($user, $claims)));
    }

    public function albTokenFactory(): AlbTokenFactory
    {
        return $this->wristbandAlb ??= new AlbTokenFactory();
    }

    public function bearerTokenFactory(): JwtTokenFactory
    {
        return $this->wristbandJwt ??= new JwtTokenFactory();
    }

    /**
     * @param array<string, mixed> $config
     */
    private function useWristbandSource(string $source, ?string $guard, array $config): void
    {
        $guard ??= (string) config('auth.defaults.guard');
        $config['wristband.source'] = $source;
        if (config('auth.guards.' . $guard . '.source') !== null) {
            $config['auth.guards.' . $guard . '.source'] = $source;
        }
        config($config);
        app('auth')->forgetGuards();
    }

    /**
     * @param array<string, mixed> $claims
     * @return array<string, mixed>
     */
    private function wristbandClaims(Authenticatable|string $user, array $claims): array
    {
        $claim = (string) config('wristband.identifier_claim', 'email');
        $column = (string) config('wristband.user_column', 'email');
        $value = is_string($user) ? $user : (string) data_get($user, $column);
        $key = match ($claim) {
            'username' => 'cognito:username',
            default => $claim,
        };

        return [$key => $value] + $claims;
    }
}
