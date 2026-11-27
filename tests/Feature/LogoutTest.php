<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity\Tests\Feature;

use Ixbox\EdgeIdentity\Exception\ConfigurationException;
use Ixbox\LaravelEdgeIdentity\Facades\EdgeIdentity;
use Ixbox\LaravelEdgeIdentity\Tests\TestCase;

final class LogoutTest extends TestCase
{
    public function testCognitoLogoutExpiresAlbCookies(): void
    {
        config([
            'edge-identity.logout.mode' => 'cognito',
            'edge-identity.logout.cognito.domain' => 'auth.example.com',
            'edge-identity.logout.cognito.client_id' => 'client-1',
            'edge-identity.logout.cognito.logout_uri' => 'https://app.example.com/logged-out',
        ]);

        $response = $this->get('/logout');

        $response->assertRedirect('https://auth.example.com/logout?client_id=client-1&logout_uri=https%3A%2F%2Fapp.example.com%2Flogged-out');
        $cookies = [];
        foreach ($response->headers->getCookies() as $cookie) {
            $cookies[$cookie->getName()] = $cookie;
        }
        foreach (['AWSELBAuthSessionCookie', 'AWSELBAuthSessionCookie-0', 'AWSELBAuthSessionCookie-3'] as $name) {
            self::assertArrayHasKey($name, $cookies);
            self::assertTrue($cookies[$name]->isCleared(), $name);
            self::assertSame('/', $cookies[$name]->getPath());
            self::assertTrue($cookies[$name]->isSecure());
        }
    }

    public function testOauth2ProxyLogout(): void
    {
        config([
            'edge-identity.logout.mode' => 'oauth2_proxy',
            'edge-identity.logout.oauth2_proxy.redirect' => 'http://localhost:9229/logout?client_id=x&logout_uri=http%3A%2F%2Flocalhost%2F',
        ]);

        $response = $this->get('/logout');
        $response->assertRedirect('/oauth2/sign_out?rd=' . rawurlencode('http://localhost:9229/logout?client_id=x&logout_uri=http%3A%2F%2Flocalhost%2F'));
        self::assertSame([], $response->headers->getCookies());
    }

    public function testUrlMode(): void
    {
        config(['edge-identity.logout.mode' => 'url', 'edge-identity.logout.url' => 'https://app.example.com/bye', 'edge-identity.logout.alb_cookie_name' => 'Custom']);

        $response = $this->get('/logout');
        $response->assertRedirect('https://app.example.com/bye');
        self::assertCount(5, $response->headers->getCookies());
        self::assertSame('Custom', $response->headers->getCookies()[0]->getName());
    }

    public function testIncompleteCognitoConfigFails(): void
    {
        config(['edge-identity.logout.mode' => 'cognito']);
        $this->expectException(ConfigurationException::class);
        EdgeIdentity::logoutResponse();
    }
}
