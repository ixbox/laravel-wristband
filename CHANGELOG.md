# Changelog

## 0.1.0（未リリース）

- guard のドライバ `edge-identity`（stateless）。source は `alb`、`bearer`、`trusted_headers`、`chain`。
- ユーザーの特定（`identifier_claim`、`user_column`）、`auto_provision`、`require_verified_email`。
- イベント：`Authenticated`、`IdentityRejected`、`UserNotFound`。
- `EdgeIdentity::identity()`、`EdgeIdentity::logoutResponse()`。
- テスト用のトレイト `InteractsWithEdgeIdentity`（`actingAsAlbUser`、`actingAsBearerUser`）。
