<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity\Tests;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Ixbox\EdgeIdentity\Testing\AlbTokenFactory;
use Ixbox\LaravelEdgeIdentity\EdgeIdentityServiceProvider;
use Ixbox\LaravelEdgeIdentity\Facades\EdgeIdentity;
use Ixbox\LaravelEdgeIdentity\Tests\Fixtures\User;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array
    {
        return [EdgeIdentityServiceProvider::class];
    }

    protected function getPackageAliases($app): array
    {
        return ['EdgeIdentity' => EdgeIdentity::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('auth.defaults.guard', 'edge');
        $app['config']->set('auth.guards.edge', ['driver' => 'edge-identity', 'provider' => 'users']);
        $app['config']->set('auth.providers.users', ['driver' => 'eloquent', 'model' => User::class]);
        $app['config']->set('database.default', 'testing');
        $app['config']->set('edge-identity.alb.signer_arns', [AlbTokenFactory::DEFAULT_SIGNER]);
    }

    protected function defineDatabaseMigrations(): void
    {
        Schema::create('users', static function (Blueprint $table): void {
            $table->id();
            $table->string('email')->unique();
            $table->string('name')->nullable();
            $table->string('sub')->nullable();
        });
    }

    protected function defineRoutes($router): void
    {
        Route::get('/whoami', static function () {
            $identity = EdgeIdentity::identity();

            return [
                'user' => auth()->user()?->getAttribute('email'),
                'identity' => $identity?->sub(),
                'source' => $identity?->source(),
                'groups' => $identity?->groups(),
            ];
        });
        Route::get('/protected', static fn () => ['email' => auth()->user()?->getAttribute('email')])->middleware('auth');
        Route::get('/logout', static fn () => EdgeIdentity::logoutResponse());
    }
}
