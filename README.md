# ixbox/laravel-edge-identity

認証を前段（ALB、oauth2-proxy など）に任せた Laravel アプリのための guard。
前段が付けたヘッダーを毎リクエスト検証し、アプリのユーザーを特定する。
検証の処理は `ixbox/edge-identity` が持つ。

- PHP 8.3 以上、Laravel 12 と 13。
- guard のドライバ名は `edge-identity`。
- セッションを使わない（stateless）。
  前段がヘッダーを毎回付けるので、セッションに頼らなくてよい。

## インストール

```bash
composer require ixbox/laravel-edge-identity
php artisan vendor:publish --tag=edge-identity-config
```

`config/auth.php` に guard を追加する。

```php
'defaults' => [
    'guard' => 'edge',
],

'guards' => [
    'edge' => [
        'driver' => 'edge-identity',
        'provider' => 'users',
        // 任意: この guard だけ source を変える
        // 'source' => 'bearer',
    ],
    // 既存の session guard と併用してよい
    'web' => ['driver' => 'session', 'provider' => 'users'],
],
```

`auth` ミドルウェアは、ほかの guard と同じように使える（`->middleware('auth:edge')`）。

## 設定

設定は `config/edge-identity.php` にある。
主な値は環境変数で渡す。

### ALB（本番）

```dotenv
EDGE_IDENTITY_SOURCE=alb
EDGE_IDENTITY_ALB_SIGNER_ARNS=arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:loadbalancer/app/xxx/yyy
EDGE_IDENTITY_ALB_CLIENT_ID=<Cognito のアプリクライアント ID>
EDGE_IDENTITY_ALB_ISSUER=https://cognito-idp.ap-northeast-1.amazonaws.com/ap-northeast-1_XXXX
EDGE_IDENTITY_CACHE_STORE=redis
EDGE_IDENTITY_LOGOUT_MODE=cognito
EDGE_IDENTITY_COGNITO_DOMAIN=auth.example.com
EDGE_IDENTITY_COGNITO_CLIENT_ID=<Cognito のアプリクライアント ID>
EDGE_IDENTITY_COGNITO_LOGOUT_URI=https://app.example.com/logged-out
```

ALB が複数ある場合は、`EDGE_IDENTITY_ALB_SIGNER_ARNS` をカンマで区切る。
公開鍵の URL を変える場合（検証用の環境やモック）は、`EDGE_IDENTITY_ALB_PUBLIC_KEY_URL` に `{kid}` を含む URL を指定する。

### oauth2-proxy（`--pass-authorization-header`）

```dotenv
EDGE_IDENTITY_SOURCE=bearer
EDGE_IDENTITY_BEARER_ISSUER=https://cognito-idp.ap-northeast-1.amazonaws.com/ap-northeast-1_XXXX
EDGE_IDENTITY_BEARER_AUDIENCES=<client id>
EDGE_IDENTITY_BEARER_TOKEN_USE=id
# issuer のホストにアプリから届かない場合だけ
EDGE_IDENTITY_BEARER_JWKS_URI=http://idp:9229/.well-known/jwks.json
EDGE_IDENTITY_LOGOUT_MODE=oauth2_proxy
EDGE_IDENTITY_OAUTH2_PROXY_REDIRECT=<IdP の logout の URL>
```

JWKS の取得先は、`jwks_uri`、`discovery_url`、`{issuer}/.well-known/openid-configuration` の順に決まる。

### 署名のないヘッダー（推奨しない）

```dotenv
EDGE_IDENTITY_SOURCE=trusted_headers
EDGE_IDENTITY_TRUSTED_HEADERS_PRESET=x-forwarded
EDGE_IDENTITY_TRUSTED_HEADERS_SECRET_HEADER=X-Edge-Auth-Secret
EDGE_IDENTITY_TRUSTED_HEADERS_SECRET=<16 文字以上>
EDGE_IDENTITY_TRUSTED_HEADERS_PROXIES=10.0.0.0/8
```

共有シークレットと送信元 IP の許可リストのどちらもないと、guard を作る時点で `ConfigurationException` になる。
使う前に、core の [docs/edge-setup.md](../edge-identity/docs/edge-setup.md) の注意点を確かめる。

### 複数の source

`EDGE_IDENTITY_SOURCE=chain` にすると、`chain` に並べた source を順に試す。
次の source に進むのは、前の source が「資格情報なし」のときだけである。
署名が合わないトークンが届いた場合は、そこで止まる。
本番では 1 つの source に固定する。

## ユーザーの特定

guard は、`identifier_claim` の値で `UserProvider::retrieveByCredentials([user_column => 値])` を呼ぶ。

| 設定 | 既定 | 内容 |
|---|---|---|
| `identifier_claim` | `email` | `email`、`sub`、`username`、または任意の claim 名 |
| `user_column` | `email` | ユーザーのテーブルの列 |
| `require_verified_email` | true | `identifier_claim` が `email` のとき、IdP が `email_verified=false` と明示した identity を拒否する |
| `auto_provision` | null | 未登録のユーザーを作るクラス（`Contracts\UserProvisioner` を実装する） |

guard の設定（`config/auth.php`）に `identifier_claim` と `user_column` を書くと、その guard だけ上書きできる。

```php
final class CreateUserFromIdentity implements \Ixbox\LaravelEdgeIdentity\Contracts\UserProvisioner
{
    public function provision(Identity $identity, UserProvider $provider): ?Authenticatable
    {
        if (!str_ends_with((string) $identity->email(), '@example.com')) {
            return null; // 未ログインのまま
        }

        return User::create(['email' => $identity->email(), 'name' => $identity->username()]);
    }
}
```

## guard の振る舞い

`Auth::user()` が null になる理由は 3 つある。
`identity()` と `failure()` で区別できる。

| 状況 | `Auth::user()` | `identity()` | `failure()` | イベント |
|---|---|---|---|---|
| ヘッダーがない | null | null | `TokenMissingException` | なし |
| 検証に失敗した | null | null | 失敗の理由の例外 | `IdentityRejected`。ログにも残す |
| 前段では認証済みだが、ユーザーがいない | null | Identity | null | `UserNotFound` |
| ユーザーがいる | ユーザー | Identity | null | `Illuminate\Auth\Events\Authenticated` |

```php
use Ixbox\LaravelEdgeIdentity\Facades\EdgeIdentity;

EdgeIdentity::identity();           // 既定の guard の Identity
EdgeIdentity::identity('edge')?->groups();
```

「前段では認証済みだが、ユーザーがいない」場合に、ログイン画面に戻すとループになる。
`UserNotFound` を受けるか、`EdgeIdentity::identity()` が null でないことを確かめて、専用の案内画面を出す。

`Authenticated` は、stateless なので毎リクエスト発行される。
ログイン履歴に使う場合は、アプリ側でセッションなどを使って 1 回にまとめる。

検証の失敗は、`log.channel`（既定はアプリの既定のチャンネル）に `warning` で記録する。
記録するのは guard 名、例外の種類、`reason()`、メッセージで、トークンそのものは含めない。

未認証の XHR への 401 は、ALB のルール（`OnUnauthenticatedRequest=deny`）で返す。
guard は null を返すだけで、応答を作らない。

## ログアウト

```php
use Ixbox\LaravelEdgeIdentity\Facades\EdgeIdentity;

Route::post('/logout', function (Request $request) {
    $request->session()->invalidate(); // アプリがセッションも使っている場合

    return EdgeIdentity::logoutResponse();
});
```

| `logout.mode` | 動作 |
|---|---|
| `cognito` | ALB の cookie（`-0` から `-3` を含む）を期限切れにし、Cognito の `/logout` にリダイレクトする |
| `oauth2_proxy` | `/oauth2/sign_out?rd=<redirect>` にリダイレクトする |
| `url` | ALB の cookie を期限切れにし、`logout.url` にリダイレクトする |

`logout_uri`（ログアウト後の画面）は、前段の認証の外に置く。

## テスト

`InteractsWithEdgeIdentity` トレイトは、本物の形式の署名付きトークンを作ってヘッダーに付ける。
guard の検証の処理をそのまま通るので、テストのための抜け道を本番のコードに作らずに済む。

```php
use Ixbox\LaravelEdgeIdentity\Testing\InteractsWithEdgeIdentity;

final class DashboardTest extends TestCase
{
    use InteractsWithEdgeIdentity;

    public function test_dashboard(): void
    {
        $user = User::factory()->create();

        $this->actingAsAlbUser($user, ['cognito:groups' => ['admin']])
            ->get('/dashboard')
            ->assertOk();
    }
}
```

Pest では `uses(InteractsWithEdgeIdentity::class)->in('Feature');` とする。

- `actingAsAlbUser($user, $claims = [], $guard = null, $header = [])`：`x-amzn-oidc-data` を付ける。
- `actingAsBearerUser($user, $claims = [], $guard = null)`：`Authorization: Bearer` を付ける。
- `$user` には、ユーザー（`user_column` の値を使う）か、識別子の文字列を渡す。
- 公開鍵は、コンテナの `KeyProviderInterface` と `JwksProviderInterface` に差し込む。
  アプリのコードで同じインターフェースを束縛している場合は、テストの中で上書きされる。
- 偽造したトークンを試す場合は、`albTokenFactory()` で同じ signer と kid を取り、別の `AlbTokenFactory` で署名する。

## Octane

guard は `request` の再束縛を受けて状態を消す（`setRequest`）。
リクエストをまたいでユーザーが残ることはない。

## 開発

```bash
composer install           # ../edge-identity を path リポジトリとして使う
vendor/bin/phpunit
vendor/bin/phpstan analyse
```

`composer.json` の `repositories` にある path リポジトリは、core を公開するまでの暫定の設定である。
公開後は削除する。
CI（`.github/workflows/ci.yml`）は、PHP 8.3 から 8.5 と Laravel 12、13 の行列で実行する。
CI は core の main ブランチ（https://github.com/ixbox/edge-identity）を取得して使う。

## ライセンス

MIT（[LICENSE](LICENSE)）
