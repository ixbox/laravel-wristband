<?php

use Ixbox\EdgeIdentity\Logout\AlbLogout;

$list = static fn (mixed $value): array => array_values(array_filter(
    array_map('trim', explode(',', is_string($value) ? $value : '')),
    static fn (string $item): bool => $item !== '',
));

return [

    /*
    |--------------------------------------------------------------------------
    | Source
    |--------------------------------------------------------------------------
    |
    | Where the identity comes from:
    |   "alb"             x-amzn-oidc-data from an ALB authenticate-cognito / authenticate-oidc action
    |   "bearer"          an OIDC JWT, e.g. oauth2-proxy --pass-authorization-header
    |   "trusted_headers" unsigned X-Forwarded-* headers from oauth2-proxy (not recommended)
    |   "chain"           try the sources listed in "chain" in order
    |
    | A guard can override this with a "source" key in config/auth.php.
    | Prefer exactly one source per environment.
    |
    */

    'source' => env('EDGE_IDENTITY_SOURCE', 'alb'),

    'chain' => ['alb', 'bearer'],

    'alb' => [
        // Required. Comma-separated when several ALBs front the app.
        'signer_arns' => $list(env('EDGE_IDENTITY_ALB_SIGNER_ARNS')),
        // Optional; derived from the first signer ARN when empty.
        'region' => env('EDGE_IDENTITY_ALB_REGION'),
        // Optional; the Cognito app client id expected in the "client" header.
        'client_id' => env('EDGE_IDENTITY_ALB_CLIENT_ID'),
        // Optional; the expected "iss".
        'issuer' => env('EDGE_IDENTITY_ALB_ISSUER'),
        // Optional; defaults to https://public-keys.auth.elb.{region}.amazonaws.com/{kid}
        'public_key_url' => env('EDGE_IDENTITY_ALB_PUBLIC_KEY_URL'),
        'leeway' => 30,
    ],

    'bearer' => [
        'header' => env('EDGE_IDENTITY_BEARER_HEADER', 'Authorization'),
        // null when the header carries the bare token (e.g. X-Forwarded-Access-Token).
        'scheme' => 'Bearer',
        // Required: exact "iss" of the tokens.
        'issuer' => env('EDGE_IDENTITY_BEARER_ISSUER'),
        // Required: accepted "aud" / "client_id" values, comma-separated.
        'audiences' => $list(env('EDGE_IDENTITY_BEARER_AUDIENCES')),
        // Where to get the JWKS. jwks_uri wins over discovery_url, which wins over {issuer}/.well-known/openid-configuration.
        // Use jwks_uri when the issuer's public host is not reachable from the app (e.g. an IdP running in Docker).
        'jwks_uri' => env('EDGE_IDENTITY_BEARER_JWKS_URI'),
        'discovery_url' => env('EDGE_IDENTITY_BEARER_DISCOVERY_URL'),
        'algorithms' => ['RS256', 'ES256'],
        // Cognito only: "id" or "access".
        'token_use' => env('EDGE_IDENTITY_BEARER_TOKEN_USE'),
        'leeway' => 30,
        'jwks_cache_ttl' => 3600,
        'jwks_refresh_cooldown' => 60,
    ],

    'trusted_headers' => [
        // "x-forwarded" (--pass-user-headers) or "x-auth-request" (--set-xauthrequest).
        'preset' => env('EDGE_IDENTITY_TRUSTED_HEADERS_PRESET', 'x-forwarded'),
        // A shared secret, trusted proxies, or both are required.
        'shared_secret_header' => env('EDGE_IDENTITY_TRUSTED_HEADERS_SECRET_HEADER'),
        'shared_secret' => env('EDGE_IDENTITY_TRUSTED_HEADERS_SECRET'),
        'trusted_proxies' => $list(env('EDGE_IDENTITY_TRUSTED_HEADERS_PROXIES')),
    ],

    /*
    |--------------------------------------------------------------------------
    | Claims and users
    |--------------------------------------------------------------------------
    |
    | The user is looked up with UserProvider::retrieveByCredentials([user_column => <identifier claim>]).
    | identifier_claim: "email", "sub", "username" or any claim name.
    |
    */

    'identifier_claim' => 'email',

    'user_column' => 'email',

    // Reject identities whose IdP explicitly reports email_verified = false
    // (only applies when identifier_claim is "email").
    'require_verified_email' => true,

    // null, or a class implementing Ixbox\LaravelEdgeIdentity\Contracts\UserProvisioner
    // that creates users who are not registered yet.
    'auto_provision' => null,

    // Which claims feed sub / email / username / groups. null keeps the defaults
    // (sub, email, cognito:username|username|preferred_username, cognito:groups|groups).
    'claims' => [
        'subject' => null,
        'email' => null,
        'username' => null,
        'groups' => null,
    ],

    /*
    |--------------------------------------------------------------------------
    | Infrastructure
    |--------------------------------------------------------------------------
    */

    // Cache store for ALB public keys and JWKS. null = the default store.
    'cache_store' => env('EDGE_IDENTITY_CACHE_STORE'),

    'http_timeout' => 2.0,

    // Rejected credentials (bad signature, expired, ...) are logged here. Missing credentials are not.
    'log' => [
        'channel' => env('EDGE_IDENTITY_LOG_CHANNEL'),
        'level' => 'warning',
    ],

    /*
    |--------------------------------------------------------------------------
    | Logout
    |--------------------------------------------------------------------------
    |
    | EdgeIdentity::logoutResponse() builds the redirect:
    |   "cognito"       expire the ALB session cookies and go to Cognito /logout
    |   "oauth2_proxy"  go to oauth2-proxy /oauth2/sign_out (optionally ?rd=<IdP logout>)
    |   "url"           expire the ALB session cookies and go to "url"
    |
    */

    'logout' => [
        'mode' => env('EDGE_IDENTITY_LOGOUT_MODE', 'cognito'),
        'alb_cookie_name' => env('EDGE_IDENTITY_ALB_COOKIE_NAME', AlbLogout::DEFAULT_COOKIE),
        'cognito' => [
            'domain' => env('EDGE_IDENTITY_COGNITO_DOMAIN'),
            'client_id' => env('EDGE_IDENTITY_COGNITO_CLIENT_ID'),
            // Must be outside ALB authentication, e.g. https://app.example.com/logged-out
            'logout_uri' => env('EDGE_IDENTITY_COGNITO_LOGOUT_URI'),
        ],
        'oauth2_proxy' => [
            'sign_out_path' => '/oauth2/sign_out',
            'redirect' => env('EDGE_IDENTITY_OAUTH2_PROXY_REDIRECT'),
        ],
        'url' => env('EDGE_IDENTITY_LOGOUT_URL'),
    ],

];
