# Deployment, Mobile Builds & Known Limitations

## Android Build Instructions
```bash
cd apps/mobile
flutter pub get
flutter build apk --release          # APK for direct sideloading/testing
flutter build appbundle --release    # AAB for Google Play Store
```
Configure `android/app/upload-keystore.jks` and `google-services.json` (FCM) before Play Store release.

## iOS Build & Signing Instructions (Requires macOS + Xcode)
```bash
cd apps/mobile
flutter pub get
flutter build ios --release
```
Configure Apple Developer Team ID, Bundle ID (`com.zyro.connect`), Provisioning Profile, and APNs `.p8` key in Xcode.

## External Services Requiring Configuration
| Service | Env Variables | Purpose |
|---------|---------------|---------|
| SMS OTP (Twilio / MSG91) | `SMS_PROVIDER`, `TWILIO_*` or `MSG91_*` | Real SMS delivery (dev uses `dev_log` test OTP) |
| Push Notifications | `FCM_*`, `APNS_*` | Background mobile & web push notifications |
| S3 / MinIO / R2 | `STORAGE_DRIVER`, `S3_*` | Production encrypted media object storage |
| TURN Server (Coturn) | `TURN_URL`, `TURN_USERNAME`, `TURN_CREDENTIAL` | Reliable WebRTC calls behind strict symmetric NATs |
| ZYRO AI External LLM | `AI_PROVIDER`, `AI_API_BASE_URL`, `AI_API_KEY`, `AI_MODEL` | Full neural AI chat/translation/summarization (local heuristic mode active by default) |

## Policy & Legal Framework Notes
Configurable policy areas (Terms of Service, Privacy Policy, Community Guidelines, Grievance Officer contact, Child Safety, Data Retention, Lawful Request Handling) are structured for India's **Digital Personal Data Protection (DPDP) Act** principles (data minimization, explicit AI consent, export & deletion endpoints). **Professional legal review is required before public launch.**

## Known Limitations (v0.1.0)
- SMS OTP runs in `dev_log` mode until Twilio/MSG91 keys are provided.
- ZYRO AI runs in transparent local-heuristic mode until an external LLM API key is configured.
- Group E2EE uses a conversation-scoped envelope rather than audited MLS/Sender Keys; full Double Ratchet is planned.
- Large group video calls require deploying an SFU (e.g., LiveKit / mediasoup) and configuring Coturn TURN.
- Push notifications create in-app database records; FCM/APNs dispatch requires provider keys.
- No automated load test has been executed for million-user claims.
