<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Container\Container;
use Ixbox\EdgeIdentity\Alb\AlbConfig;
use Ixbox\EdgeIdentity\Alb\AlbTokenVerifier;
use Ixbox\EdgeIdentity\Bearer\BearerConfig;
use Ixbox\EdgeIdentity\Bearer\BearerTokenVerifier;
use Ixbox\EdgeIdentity\Cache\CacheInterface;
use Ixbox\EdgeIdentity\Cache\Psr16Cache;
use Ixbox\EdgeIdentity\ClaimMap;
use Ixbox\EdgeIdentity\Clock\ClockInterface;
use Ixbox\EdgeIdentity\Exception\ConfigurationException;
use Ixbox\EdgeIdentity\Jwks\HttpJwksProvider;
use Ixbox\EdgeIdentity\Jwks\JwksProviderInterface;
use Ixbox\EdgeIdentity\Key\CachedKeyProvider;
use Ixbox\EdgeIdentity\Key\HttpKeyProvider;
use Ixbox\EdgeIdentity\Key\KeyProviderInterface;
use Ixbox\EdgeIdentity\Source\AlbOidcDataSource;
use Ixbox\EdgeIdentity\Source\BearerJwtSource;
use Ixbox\EdgeIdentity\Source\ChainSource;
use Ixbox\EdgeIdentity\Source\SourceInterface;
use Ixbox\EdgeIdentity\Source\TrustedHeadersConfig;
use Ixbox\EdgeIdentity\Source\TrustedHeadersSource;

/**
 * Builds core sources from config('edge-identity').
 *
 * Container bindings for KeyProviderInterface, JwksProviderInterface and
 * ClockInterface take precedence over the HTTP defaults; the testing
 * helpers use this to inject static keys.
 */
class SourceFactory
{
    public const SOURCES = ['alb', 'bearer', 'trusted_headers', 'chain'];

    public function __construct(
        private readonly Container $container,
        private readonly Config $config,
    ) {
    }

    public function make(?string $name = null): SourceInterface
    {
        $name ??= (string) $this->config->get('edge-identity.source', 'alb');

        return match ($name) {
            'alb' => $this->alb(),
            'bearer' => $this->bearer(),
            'trusted_headers' => $this->trustedHeaders(),
            'chain' => $this->chain(),
            default => throw new ConfigurationException(
                'Unknown edge-identity source "' . $name . '". Use one of: ' . implode(', ', self::SOURCES) . '.'
            ),
        };
    }

    public function alb(): AlbOidcDataSource
    {
        $c = (array) $this->config->get('edge-identity.alb', []);
        $albConfig = new AlbConfig(
            self::list($c['signer_arns'] ?? []),
            self::nullableString($c['region'] ?? null),
            self::nullableString($c['client_id'] ?? null),
            (int) ($c['leeway'] ?? 30),
            self::nullableString($c['issuer'] ?? null),
        );

        if ($this->container->bound(KeyProviderInterface::class)) {
            $keys = $this->container->make(KeyProviderInterface::class);
        } else {
            $timeout = (float) $this->config->get('edge-identity.http_timeout', 2.0);
            $template = self::nullableString($c['public_key_url'] ?? null) ?? HttpKeyProvider::DEFAULT_URL_TEMPLATE;
            $http = str_contains($template, '{region}')
                ? HttpKeyProvider::forRegion($albConfig->region(), null, $timeout, $template)
                : new HttpKeyProvider($template, null, $timeout);
            // Namespace by URL so keys from different endpoints never share cache entries.
            $keys = new CachedKeyProvider($http, $this->cache(), 604800, 10, hash('sha256', $template . '|' . $albConfig->region()));
        }

        return new AlbOidcDataSource(new AlbTokenVerifier($albConfig, $keys, $this->clock(), $this->claimMap()));
    }

    public function bearer(): BearerJwtSource
    {
        $c = (array) $this->config->get('edge-identity.bearer', []);
        $issuer = self::nullableString($c['issuer'] ?? null)
            ?? throw new ConfigurationException('edge-identity.bearer.issuer is required.');
        $bearerConfig = new BearerConfig(
            $issuer,
            self::list($c['audiences'] ?? []),
            self::list($c['algorithms'] ?? ['RS256', 'ES256']),
            (int) ($c['leeway'] ?? 30),
            self::nullableString($c['token_use'] ?? null),
        );

        if ($this->container->bound(JwksProviderInterface::class)) {
            $jwks = $this->container->make(JwksProviderInterface::class);
        } else {
            $args = [
                null,
                $this->cache(),
                (int) ($c['jwks_cache_ttl'] ?? 3600),
                (int) ($c['jwks_refresh_cooldown'] ?? 60),
                (float) $this->config->get('edge-identity.http_timeout', 2.0),
                $this->clock(),
            ];
            $jwksUri = self::nullableString($c['jwks_uri'] ?? null);
            $discoveryUrl = self::nullableString($c['discovery_url'] ?? null);
            $jwks = match (true) {
                $jwksUri !== null => HttpJwksProvider::fromJwksUri($jwksUri, ...$args),
                $discoveryUrl !== null => HttpJwksProvider::fromDiscoveryUrl($discoveryUrl, ...$args),
                default => HttpJwksProvider::fromIssuer($issuer, ...$args),
            };
        }

        return new BearerJwtSource(
            new BearerTokenVerifier($bearerConfig, $jwks, $this->clock(), $this->claimMap()),
            (string) ($c['header'] ?? 'Authorization'),
            self::nullableString($c['scheme'] ?? null),
        );
    }

    public function trustedHeaders(): TrustedHeadersSource
    {
        $c = (array) $this->config->get('edge-identity.trusted_headers', []);
        $options = array_filter(
            [
                'preset' => self::nullableString($c['preset'] ?? null),
                'user_header' => self::nullableString($c['user_header'] ?? null),
                'email_header' => self::nullableString($c['email_header'] ?? null),
                'username_header' => self::nullableString($c['username_header'] ?? null),
                'groups_header' => self::nullableString($c['groups_header'] ?? null),
                'shared_secret_header' => self::nullableString($c['shared_secret_header'] ?? null),
                'shared_secret' => self::nullableString($c['shared_secret'] ?? null),
                'trusted_proxies' => self::list($c['trusted_proxies'] ?? []),
            ],
            static fn ($value): bool => $value !== null && $value !== [],
        );

        return new TrustedHeadersSource(new TrustedHeadersConfig($options));
    }

    public function chain(): ChainSource
    {
        $names = self::list($this->config->get('edge-identity.chain', []));
        $sources = [];
        foreach ($names as $name) {
            if ($name === 'chain') {
                throw new ConfigurationException('edge-identity.chain must not contain "chain".');
            }
            $sources[] = $this->make($name);
        }
        if ($sources === []) {
            throw new ConfigurationException('edge-identity.chain is empty.');
        }

        return new ChainSource($sources);
    }

    private function cache(): CacheInterface
    {
        $store = self::nullableString($this->config->get('edge-identity.cache_store'));

        return new Psr16Cache($this->container->make(CacheFactory::class)->store($store));
    }

    private function clock(): ?ClockInterface
    {
        return $this->container->bound(ClockInterface::class) ? $this->container->make(ClockInterface::class) : null;
    }

    private function claimMap(): ClaimMap
    {
        $c = (array) $this->config->get('edge-identity.claims', []);

        return new ClaimMap(
            self::nullableString($c['subject'] ?? null) ?? 'sub',
            self::nullableString($c['email'] ?? null) ?? 'email',
            isset($c['username']) ? self::list($c['username']) : null,
            isset($c['groups']) ? self::list($c['groups']) : null,
        );
    }

    /** @return list<string> */
    private static function list(mixed $value): array
    {
        if (is_string($value)) {
            $value = explode(',', $value);
        }
        if (!is_array($value)) {
            return [];
        }

        return array_values(array_filter(
            array_map(static fn ($item): string => trim((string) $item), $value),
            static fn (string $item): bool => $item !== '',
        ));
    }

    private static function nullableString(mixed $value): ?string
    {
        return is_string($value) && trim($value) !== '' ? trim($value) : null;
    }
}
