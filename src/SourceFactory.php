<?php

declare(strict_types=1);

namespace Ixbox\LaravelWristband;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Container\Container;
use Ixbox\Wristband\Alb\AlbConfig;
use Ixbox\Wristband\Alb\AlbTokenVerifier;
use Ixbox\Wristband\Bearer\BearerConfig;
use Ixbox\Wristband\Bearer\BearerTokenVerifier;
use Ixbox\Wristband\Cache\CacheInterface;
use Ixbox\Wristband\Cache\Psr16Cache;
use Ixbox\Wristband\ClaimMap;
use Ixbox\Wristband\Clock\ClockInterface;
use Ixbox\Wristband\Exception\ConfigurationException;
use Ixbox\Wristband\Http\HttpClientInterface;
use Ixbox\Wristband\Http\NativeHttpClient;
use Ixbox\Wristband\Jwks\HttpJwksProvider;
use Ixbox\Wristband\Jwks\JwksProviderInterface;
use Ixbox\Wristband\Key\CachedKeyProvider;
use Ixbox\Wristband\Key\HttpKeyProvider;
use Ixbox\Wristband\Key\KeyProviderInterface;
use Ixbox\Wristband\Source\AlbOidcDataSource;
use Ixbox\Wristband\Source\BearerJwtSource;
use Ixbox\Wristband\Source\ChainSource;
use Ixbox\Wristband\Source\SourceInterface;
use Ixbox\Wristband\Source\TrustedHeadersConfig;
use Ixbox\Wristband\Source\TrustedHeadersSource;

/**
 * Builds core sources from config('wristband').
 *
 * Container bindings for KeyProviderInterface, JwksProviderInterface,
 * HttpClientInterface and ClockInterface take precedence over the defaults; the testing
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

    /**
     * @param array<string, mixed> $overrides per-guard sections ("alb", "bearer", "trusted_headers")
     *                                        merged over config('wristband.<section>')
     */
    public function make(?string $name = null, array $overrides = []): SourceInterface
    {
        $name ??= (string) $this->config->get('wristband.source', 'alb');

        return match ($name) {
            'alb' => $this->alb($overrides),
            'bearer' => $this->bearer($overrides),
            'trusted_headers' => $this->trustedHeaders($overrides),
            'chain' => $this->chain($overrides),
            default => throw new ConfigurationException(
                'Unknown wristband source "' . $name . '". Use one of: ' . implode(', ', self::SOURCES) . '.'
            ),
        };
    }

    /** @param array<string, mixed> $overrides */
    public function alb(array $overrides = []): AlbOidcDataSource
    {
        $c = $this->section('alb', $overrides);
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
            $timeout = (float) $this->config->get('wristband.http_timeout', 2.0);
            $template = self::nullableString($c['public_key_url'] ?? null) ?? HttpKeyProvider::DEFAULT_URL_TEMPLATE;
            $http = str_contains($template, '{region}')
                ? HttpKeyProvider::forRegion($albConfig->region(), $this->httpClient(), $timeout, $template)
                : new HttpKeyProvider($template, $this->httpClient(), $timeout);
            // Namespace by URL so keys from different endpoints never share cache entries.
            $keys = new CachedKeyProvider($http, $this->cache(), 604800, 10, hash('sha256', $template . '|' . $albConfig->region()));
        }

        return new AlbOidcDataSource(new AlbTokenVerifier($albConfig, $keys, $this->clock(), $this->claimMap()));
    }

    /** @param array<string, mixed> $overrides */
    public function bearer(array $overrides = []): BearerJwtSource
    {
        $c = $this->section('bearer', $overrides);
        $issuer = self::nullableString($c['issuer'] ?? null)
            ?? throw new ConfigurationException('wristband.bearer.issuer is required.');
        $bearerConfig = new BearerConfig(
            $issuer,
            self::list($c['audiences'] ?? []),
            self::list($c['algorithms'] ?? ['RS256', 'ES256']),
            (int) ($c['leeway'] ?? 30),
            self::nullableString($c['token_use'] ?? null),
        );
        $bearerConfig = $bearerConfig
            ->withRequiredScopes(self::list($c['required_scopes'] ?? []))
            ->withRequiredClaims(self::claims($c['required_claims'] ?? []));

        if ($this->container->bound(JwksProviderInterface::class)) {
            $jwks = $this->container->make(JwksProviderInterface::class);
        } else {
            $args = [
                $this->httpClient(),
                $this->cache(),
                (int) ($c['jwks_cache_ttl'] ?? 3600),
                (int) ($c['jwks_refresh_cooldown'] ?? 60),
                (float) $this->config->get('wristband.http_timeout', 2.0),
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

    /** @param array<string, mixed> $overrides */
    public function trustedHeaders(array $overrides = []): TrustedHeadersSource
    {
        $c = $this->section('trusted_headers', $overrides);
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

    /** @param array<string, mixed> $overrides */
    public function chain(array $overrides = []): ChainSource
    {
        $names = self::list($this->config->get('wristband.chain', []));
        $sources = [];
        foreach ($names as $name) {
            if ($name === 'chain') {
                throw new ConfigurationException('wristband.chain must not contain "chain".');
            }
            $sources[] = $this->make($name, $overrides);
        }
        if ($sources === []) {
            throw new ConfigurationException('wristband.chain is empty.');
        }

        return new ChainSource($sources);
    }

    /**
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function section(string $name, array $overrides): array
    {
        $base = $this->config->get('wristband.' . $name, []);
        $override = $overrides[$name] ?? [];

        return array_replace(is_array($base) ? $base : [], is_array($override) ? $override : []);
    }

    /**
     * @return array<string, string|int|bool|list<string|int|bool>>
     */
    private static function claims(mixed $value): array
    {
        if (!is_array($value)) {
            return [];
        }
        $out = [];
        foreach ($value as $name => $allowed) {
            if (!is_string($name)) {
                throw new ConfigurationException('wristband.bearer.required_claims must be keyed by claim name.');
            }
            $values = [];
            foreach (is_array($allowed) ? $allowed : [$allowed] as $item) {
                if (!is_string($item) && !is_int($item) && !is_bool($item)) {
                    throw new ConfigurationException('Allowed values for claim "' . $name . '" must be strings, integers or booleans.');
                }
                $values[] = $item;
            }
            $out[$name] = $values;
        }

        return $out;
    }

    private function httpClient(): HttpClientInterface
    {
        if ($this->container->bound(HttpClientInterface::class)) {
            return $this->container->make(HttpClientInterface::class);
        }

        return new NativeHttpClient(null, self::nullableString($this->config->get('wristband.http_ca_file')));
    }

    private function cache(): CacheInterface
    {
        $store = self::nullableString($this->config->get('wristband.cache_store'));

        return new Psr16Cache($this->container->make(CacheFactory::class)->store($store));
    }

    private function clock(): ?ClockInterface
    {
        return $this->container->bound(ClockInterface::class) ? $this->container->make(ClockInterface::class) : null;
    }

    private function claimMap(): ClaimMap
    {
        $c = (array) $this->config->get('wristband.claims', []);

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
