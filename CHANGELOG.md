# Changelog

## 0.3.0（2026-11-28）

- `http_ca_file`（`WRISTBAND_HTTP_CA_FILE`）：公開鍵と JWKS を取得するときに信頼する CA 証明書を指定できるようにした。
- コンテナに `Ixbox\Wristband\Http\HttpClientInterface` を束縛すると、公開鍵と JWKS の取得に使う HTTP クライアントを差し替えられるようにした。
- `ixbox/wristband` 0.3 を使う。

## 0.2.0（2026-11-27）

- guard の設定（`config/auth.php`）に `alb`、`bearer`、`trusted_headers` の節を書くと、その guard だけ設定を上書きできる。
- guard の `mode => 'client'`：アプリのユーザーを引かず、M2M のクライアントを `ClientUser` として通す。
- `bearer.required_scopes`、`bearer.required_claims`。
- ミドルウェア `wristband.scopes`。
- テスト用の `actingAsClient()`。Bearer のトークンは guard の必須の scope と claim、`token_use` を満たすようにした。
- `ixbox/wristband` 0.2 を使う。

## 0.1.0（2026-11-27）

- guard のドライバ `wristband`（stateless）。source は `alb`、`bearer`、`trusted_headers`、`chain`。
- ユーザーの特定（`identifier_claim`、`user_column`）、`auto_provision`、`require_verified_email`。
- イベント：`Authenticated`、`IdentityRejected`、`UserNotFound`。
- `Wristband::identity()`、`Wristband::logoutResponse()`。
- テスト用のトレイト `InteractsWithWristband`（`actingAsAlbUser`、`actingAsBearerUser`）。
