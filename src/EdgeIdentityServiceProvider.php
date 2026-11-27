<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity;

use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Log\LogManager;
use Illuminate\Support\ServiceProvider;
use Ixbox\EdgeIdentity\Exception\ConfigurationException;
use Ixbox\LaravelEdgeIdentity\Contracts\UserProvisioner;

class EdgeIdentityServiceProvider extends ServiceProvider
{
    public const DRIVER = 'edge-identity';

    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/edge-identity.php', 'edge-identity');

        $this->app->singleton(
            SourceFactory::class,
            static fn (Application $app): SourceFactory => new SourceFactory($app, $app->make(ConfigRepository::class)),
        );
        $this->app->singleton(
            EdgeIdentity::class,
            static fn (Application $app): EdgeIdentity => new EdgeIdentity($app->make(AuthFactory::class), $app->make(ConfigRepository::class)),
        );
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../config/edge-identity.php' => $this->app->configPath('edge-identity.php'),
            ], 'edge-identity-config');
        }

        $auth = $this->app->make(AuthManager::class);

        // AuthManager binds custom creators to itself, so $this inside the
        // closure is the AuthManager; capture the provider explicitly.
        $provider = $this;
        $auth->extend(self::DRIVER, function (Application $app, string $name, array $config) use ($provider, $auth): EdgeIdentityGuard {
            return $provider->makeGuard($app, $auth, $name, $config);
        });
    }

    /**
     * @internal
     *
     * @param array<string, mixed> $guardConfig the guard's entry in config/auth.php
     */
    public function makeGuard(Application $app, AuthManager $auth, string $name, array $guardConfig): EdgeIdentityGuard
    {
        $config = $app->make(ConfigRepository::class);
        $providerName = $guardConfig['provider'] ?? null;
        $provider = $auth->createUserProvider(is_string($providerName) ? $providerName : null);
        if ($provider === null) {
            throw new ConfigurationException('The "' . $name . '" guard needs a user provider.');
        }

        $sourceName = $guardConfig['source'] ?? null;
        $source = $app->make(SourceFactory::class)->make(is_string($sourceName) ? $sourceName : null);

        $provisioner = null;
        $provisionerClass = $config->get('edge-identity.auto_provision');
        if (is_string($provisionerClass) && $provisionerClass !== '') {
            $provisioner = $app->make($provisionerClass);
            if (!$provisioner instanceof UserProvisioner) {
                throw new ConfigurationException('edge-identity.auto_provision must implement ' . UserProvisioner::class . '.');
            }
        }

        $channel = $config->get('edge-identity.log.channel');
        $logger = $app->make(LogManager::class)->channel(is_string($channel) && $channel !== '' ? $channel : null);

        $guard = new EdgeIdentityGuard(
            $name,
            $source,
            $provider,
            $app->make(Request::class),
            $app->make(Dispatcher::class),
            $logger,
            (string) $config->get('edge-identity.log.level', 'warning'),
            (string) ($guardConfig['identifier_claim'] ?? $config->get('edge-identity.identifier_claim', 'email')),
            (string) ($guardConfig['user_column'] ?? $config->get('edge-identity.user_column', 'email')),
            (bool) $config->get('edge-identity.require_verified_email', true),
            $provisioner,
        );

        $app->refresh('request', $guard, 'setRequest');

        return $guard;
    }
}
