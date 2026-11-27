<?php

declare(strict_types=1);

namespace Ixbox\LaravelWristband;

use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Log\LogManager;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider;
use Ixbox\Wristband\Exception\ConfigurationException;
use Ixbox\LaravelWristband\Contracts\UserProvisioner;
use Ixbox\LaravelWristband\Http\Middleware\RequireScopes;

class WristbandServiceProvider extends ServiceProvider
{
    public const DRIVER = 'wristband';

    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/wristband.php', 'wristband');

        $this->app->singleton(
            SourceFactory::class,
            static fn (Application $app): SourceFactory => new SourceFactory($app, $app->make(ConfigRepository::class)),
        );
        $this->app->singleton(
            Wristband::class,
            static fn (Application $app): Wristband => new Wristband($app->make(AuthFactory::class), $app->make(ConfigRepository::class)),
        );
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../config/wristband.php' => $this->app->configPath('wristband.php'),
            ], 'wristband-config');
        }

        $this->app->make(Router::class)->aliasMiddleware('wristband.scopes', RequireScopes::class);

        $auth = $this->app->make(AuthManager::class);

        // AuthManager binds custom creators to itself, so $this inside the
        // closure is the AuthManager; capture the provider explicitly.
        $provider = $this;
        $auth->extend(self::DRIVER, function (Application $app, string $name, array $config) use ($provider, $auth): WristbandGuard {
            return $provider->makeGuard($app, $auth, $name, $config);
        });
    }

    /**
     * @internal
     *
     * @param array<string, mixed> $guardConfig the guard's entry in config/auth.php
     */
    public function makeGuard(Application $app, AuthManager $auth, string $name, array $guardConfig): WristbandGuard
    {
        $config = $app->make(ConfigRepository::class);
        $mode = is_string($guardConfig['mode'] ?? null) ? $guardConfig['mode'] : WristbandGuard::MODE_USER;
        $providerName = $guardConfig['provider'] ?? null;
        $provider = null;
        if ($mode === WristbandGuard::MODE_USER || is_string($providerName)) {
            $provider = $auth->createUserProvider(is_string($providerName) ? $providerName : null);
        }

        $sourceName = $guardConfig['source'] ?? null;
        $overrides = array_intersect_key($guardConfig, array_flip(['alb', 'bearer', 'trusted_headers']));
        $source = $app->make(SourceFactory::class)->make(is_string($sourceName) ? $sourceName : null, $overrides);

        $provisioner = null;
        $provisionerClass = $config->get('wristband.auto_provision');
        if (is_string($provisionerClass) && $provisionerClass !== '') {
            $provisioner = $app->make($provisionerClass);
            if (!$provisioner instanceof UserProvisioner) {
                throw new ConfigurationException('wristband.auto_provision must implement ' . UserProvisioner::class . '.');
            }
        }

        $channel = $config->get('wristband.log.channel');
        $logger = $app->make(LogManager::class)->channel(is_string($channel) && $channel !== '' ? $channel : null);

        $guard = new WristbandGuard(
            $name,
            $source,
            $provider,
            $app->make(Request::class),
            $app->make(Dispatcher::class),
            $logger,
            (string) $config->get('wristband.log.level', 'warning'),
            (string) ($guardConfig['identifier_claim'] ?? $config->get('wristband.identifier_claim', 'email')),
            (string) ($guardConfig['user_column'] ?? $config->get('wristband.user_column', 'email')),
            (bool) $config->get('wristband.require_verified_email', true),
            $provisioner,
            $mode,
        );

        $app->refresh('request', $guard, 'setRequest');

        return $guard;
    }
}
