<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity;

use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\RedirectResponse;
use Ixbox\EdgeIdentity\Exception\ConfigurationException;
use Ixbox\EdgeIdentity\Identity;
use Ixbox\EdgeIdentity\Logout\AlbLogout;
use Ixbox\EdgeIdentity\Logout\Oauth2ProxyLogout;
use Symfony\Component\HttpFoundation\Cookie;

/**
 * Entry point behind the EdgeIdentity facade.
 */
class EdgeIdentity
{
    public function __construct(
        private readonly AuthFactory $auth,
        private readonly Config $config,
    ) {
    }

    /** The verified edge identity for a guard (default guard when null). */
    public function identity(?string $guard = null): ?Identity
    {
        $instance = $this->auth->guard($guard);

        return $instance instanceof EdgeIdentityGuard ? $instance->identity() : null;
    }

    /**
     * A redirect that ends the session at the edge and the IdP.
     *
     * - cognito:      expires the ALB session cookies (incl. -0..-3) and redirects to Cognito /logout
     * - oauth2_proxy: redirects to /oauth2/sign_out (oauth2-proxy clears its own cookie)
     * - url:          expires the ALB session cookies and redirects to logout.url
     *
     * Invalidate the Laravel session yourself if the app also uses one.
     */
    public function logoutResponse(): RedirectResponse
    {
        $c = (array) $this->config->get('edge-identity.logout', []);
        $mode = (string) ($c['mode'] ?? 'cognito');

        if ($mode === 'oauth2_proxy') {
            $proxy = (array) ($c['oauth2_proxy'] ?? []);

            return new RedirectResponse(Oauth2ProxyLogout::signOutUrl(
                self::string($proxy['redirect'] ?? null),
                self::string($proxy['sign_out_path'] ?? null) ?? '/oauth2/sign_out',
            ));
        }

        if ($mode === 'cognito') {
            $cognito = (array) ($c['cognito'] ?? []);
            $domain = self::string($cognito['domain'] ?? null);
            $clientId = self::string($cognito['client_id'] ?? null);
            $logoutUri = self::string($cognito['logout_uri'] ?? null);
            if ($domain === null || $clientId === null || $logoutUri === null) {
                throw new ConfigurationException('edge-identity.logout.cognito needs domain, client_id and logout_uri.');
            }
            $target = AlbLogout::cognitoLogoutUrl($domain, $clientId, $logoutUri);
        } elseif ($mode === 'url') {
            $target = self::string($c['url'] ?? null)
                ?? throw new ConfigurationException('edge-identity.logout.url is required for mode "url".');
        } else {
            throw new ConfigurationException('Unknown edge-identity.logout.mode "' . $mode . '".');
        }

        $response = new RedirectResponse($target);
        foreach (AlbLogout::cookiesToExpire(self::string($c['alb_cookie_name'] ?? null) ?? AlbLogout::DEFAULT_COOKIE) as $name) {
            $response->headers->setCookie(Cookie::create($name, '', 1, '/', null, true, true, false, Cookie::SAMESITE_LAX));
        }

        return $response;
    }

    private static function string(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }
}
