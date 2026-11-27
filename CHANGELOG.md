# Changelog

## 0.1.0（未リリース）

- guard のドライバ `wristband`（stateless）。source は `alb`、`bearer`、`trusted_headers`、`chain`。
- ユーザーの特定（`identifier_claim`、`user_column`）、`auto_provision`、`require_verified_email`。
- イベント：`Authenticated`、`IdentityRejected`、`UserNotFound`。
- `Wristband::identity()`、`Wristband::logoutResponse()`。
- テスト用のトレイト `InteractsWithWristband`（`actingAsAlbUser`、`actingAsBearerUser`）。
