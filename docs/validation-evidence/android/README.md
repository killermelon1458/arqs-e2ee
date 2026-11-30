# Android instrumented-test evidence (raw `am instrument -w` output)

Executed by the Android workstream agent on emulators; preserved here before the separate SDK
(`~/.cache/arqs-e2ee-android-sdk`) was slimmed. Device logcats are gzip-compressed.

| File prefix | When | Code |
|---|---|---|
| `pre-review-fixes-*` | 2026-11-30 ~07:55–08:16 | ws/android a287366 (before Android review fixes AR-01..08) |
| `post-review-fixes-api26-adapter-summary.txt` | 2026-11-30 11:52 | ws/android c25f252 (merged as 0d01ad6) — summary only |

- API 26 = 8.0.0 OSR1.180418.026 (userdebug), `system-images;android-26;google_apis;x86_64` r16.
- API 36.1 = Android 16 BE4B.251210.005, `system-images;android-36.1;google_apis_playstore;x86_64` r4.
- `arqs_*-final` files are the final pre-fix runs (adapter 24 tests, consumer 1 test, both levels).
- After the review fixes only API 26 was rerun: adapter `OK (24 tests)` (summary preserved); the consumer
  `RoomIntegrationTest` 1/1 was reported by the agent but its raw output was not saved.
- API 36.1 has NOT been rerun after the review fixes (see docs/ANDROID_TEST_ENVIRONMENT.md).
