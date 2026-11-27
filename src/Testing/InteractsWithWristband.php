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
        $guard = $this->wristbandGuardName($guard);
        $alb = $this->albTokenFactory();
        app()->instance(KeyProviderInterface::class, $alb->keyProvider());
        $this->useWristbandSource('alb', $guard, [
            'signer_arns' => [$alb->signer()],
            'client_id' => $alb->clientId(),
            'issuer' => null,
            'region' => null,
        ]);

        return $this->withHeader(AlbOidcDataSource::HEADER, $alb->issue($this->wristbandClaims($user, $claims, $guard), $header));
    }

    /**
     * Adds a valid "Authorization: Bearer <JWT>" header for $user to subsequent requests.
     * The token carries the guard's required scopes and claims and its token_use.
     *
     * @param Authenticatable|string $user
     * @param array<string, mixed>   $claims
     */
    public function actingAsBearerUser(Authenticatable|string $user, array $claims = [], ?string $guard = null): static
    {
        $guard = $this->wristbandGuardName($guard);
        $claims = $this->wristbandClaims($user, $claims, $guard);

        return $this->withBearerToken($guard, $claims);
    }

    /**
     * Adds a machine-to-machine access token for $clientId (client_id and sub)
     * to subsequent requests, for guards with mode "client".
     * The token carries $scopes plus the guard's required scopes and claims.
     *
     * @param list<string>         $scopes
     * @param array<string, mixed> $claims
     */
    public function actingAsClient(string $clientId, array $scopes = [], array $claims = [], ?string $guard = null): static
    {
        $guard = $this->wristbandGuardName($guard);

        return $this->withBearerToken($guard, $claims + [
            'sub' => $clientId,
            'client_id' => $clientId,
            'email' => null,
            'email_verified' => null,
            'scope' => implode(' ', $scopes),
        ], 'access');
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
     * @param array<string, mixed> $claims
     */
    private function withBearerToken(string $guard, array $claims, ?string $defaultTokenUse = null): static
    {
        $jwt = $this->bearerTokenFactory();
        $effective = $this->wristbandSection('bearer', $guard);

        // Satisfy the guard's own requirements unless the test overrides them.
        $scopes = preg_split('/\s+/', trim((string) ($claims['scope'] ?? ''))) ?: [];
        foreach ((array) ($effective['required_scopes'] ?? []) as $scope) {
            $scopes[] = (string) $scope;
        }
        $scopes = array_values(array_unique(array_filter($scopes, static fn (string $s): bool => $s !== '')));
        if ($scopes !== []) {
            $claims['scope'] = implode(' ', $scopes);
        } elseif (array_key_exists('scope', $claims) && $claims['scope'] === '') {
            unset($claims['scope']);
        }
        foreach ((array) ($effective['required_claims'] ?? []) as $name => $allowed) {
            if (is_string($name) && !array_key_exists($name, $claims)) {
                $claims[$name] = is_array($allowed) ? reset($allowed) : $allowed;
            }
        }
        $tokenUse = $effective['token_use'] ?? $defaultTokenUse;
        if (is_string($tokenUse) && $tokenUse !== '' && !array_key_exists('token_use', $claims)) {
            $claims['token_use'] = $tokenUse;
        }

        app()->instance(JwksProviderInterface::class, $jwt->jwksProvider());
        $this->useWristbandSource('bearer', $guard, [
            'issuer' => $jwt->issuer(),
            'audiences' => [$jwt->audience()],
            'header' => 'Authorization',
            'scheme' => 'Bearer',
        ]);

        return $this->withHeader('Authorization', 'Bearer ' . $jwt->issue($claims));
    }

    private function wristbandGuardName(?string $guard): string
    {
        return $guard ?? (string) config('auth.defaults.guard');
    }

    /**
     * The section as the guard sees it: config('wristband.<section>') with the guard's overrides.
     *
     * @return array<string, mixed>
     */
    private function wristbandSection(string $section, string $guard): array
    {
        $base = config('wristband.' . $section, []);
        $override = config('auth.guards.' . $guard . '.' . $section, []);

        return array_replace(is_array($base) ? $base : [], is_array($override) ? $override : []);
    }

    /**
     * Points the guard at the test keys: the global section, and the guard's
     * own section when it overrides one.
     *
     * @param array<string, mixed> $values
     */
    private function useWristbandSource(string $source, string $guard, array $values): void
    {
        $config = ['wristband.source' => $source];
        if (config('auth.guards.' . $guard . '.source') !== null) {
            $config['auth.guards.' . $guard . '.source'] = $source;
        }
        $guardHasSection = is_array(config('auth.guards.' . $guard . '.' . $source));
        foreach ($values as $key => $value) {
            $config['wristband.' . $source . '.' . $key] = $value;
            if ($guardHasSection) {
                $config['auth.guards.' . $guard . '.' . $source . '.' . $key] = $value;
            }
        }
        config($config);
        app('auth')->forgetGuards();
    }

    /**
     * @param array<string, mixed> $claims
     * @return array<string, mixed>
     */
    private function wristbandClaims(Authenticatable|string $user, array $claims, string $guard): array
    {
        $claim = (string) (config('auth.guards.' . $guard . '.identifier_claim') ?? config('wristband.identifier_claim', 'email'));
        $column = (string) (config('auth.guards.' . $guard . '.user_column') ?? config('wristband.user_column', 'email'));
        $value = is_string($user) ? $user : (string) data_get($user, $column);
        $key = match ($claim) {
            'username' => 'cognito:username',
            default => $claim,
        };

        return [$key => $value] + $claims;
    }
}
