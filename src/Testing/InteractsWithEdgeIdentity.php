<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity\Testing;

use Illuminate\Contracts\Auth\Authenticatable;
use Ixbox\EdgeIdentity\Jwks\JwksProviderInterface;
use Ixbox\EdgeIdentity\Key\KeyProviderInterface;
use Ixbox\EdgeIdentity\Source\AlbOidcDataSource;
use Ixbox\EdgeIdentity\Testing\AlbTokenFactory;
use Ixbox\EdgeIdentity\Testing\JwtTokenFactory;

/**
 * Sends requests as if they came through the edge, with real signed tokens,
 * so the guard runs its full verification path.
 *
 * PHPUnit:  use InteractsWithEdgeIdentity;  (in a Laravel TestCase)
 * Pest:     uses(InteractsWithEdgeIdentity::class)->in('Feature');
 *
 *     $this->actingAsAlbUser($user)->get('/dashboard')->assertOk();
 *     $this->actingAsBearerUser($user, ['groups' => ['admin']])->getJson('/api/me');
 *
 * @mixin \Illuminate\Foundation\Testing\TestCase
 */
trait InteractsWithEdgeIdentity
{
    private ?AlbTokenFactory $edgeIdentityAlb = null;

    private ?JwtTokenFactory $edgeIdentityJwt = null;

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
        $this->useEdgeIdentitySource('alb', $guard, [
            'edge-identity.alb.signer_arns' => [$alb->signer()],
            'edge-identity.alb.client_id' => $alb->clientId(),
            'edge-identity.alb.issuer' => null,
            'edge-identity.alb.region' => null,
        ]);

        return $this->withHeader(AlbOidcDataSource::HEADER, $alb->issue($this->edgeIdentityClaims($user, $claims), $header));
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
        $this->useEdgeIdentitySource('bearer', $guard, [
            'edge-identity.bearer.issuer' => $jwt->issuer(),
            'edge-identity.bearer.audiences' => [$jwt->audience()],
            'edge-identity.bearer.header' => 'Authorization',
            'edge-identity.bearer.scheme' => 'Bearer',
            'edge-identity.bearer.token_use' => null,
        ]);

        return $this->withHeader('Authorization', 'Bearer ' . $jwt->issue($this->edgeIdentityClaims($user, $claims)));
    }

    public function albTokenFactory(): AlbTokenFactory
    {
        return $this->edgeIdentityAlb ??= new AlbTokenFactory();
    }

    public function bearerTokenFactory(): JwtTokenFactory
    {
        return $this->edgeIdentityJwt ??= new JwtTokenFactory();
    }

    /**
     * @param array<string, mixed> $config
     */
    private function useEdgeIdentitySource(string $source, ?string $guard, array $config): void
    {
        $guard ??= (string) config('auth.defaults.guard');
        $config['edge-identity.source'] = $source;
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
    private function edgeIdentityClaims(Authenticatable|string $user, array $claims): array
    {
        $claim = (string) config('edge-identity.identifier_claim', 'email');
        $column = (string) config('edge-identity.user_column', 'email');
        $value = is_string($user) ? $user : (string) data_get($user, $column);
        $key = match ($claim) {
            'username' => 'cognito:username',
            default => $claim,
        };

        return [$key => $value] + $claims;
    }
}
