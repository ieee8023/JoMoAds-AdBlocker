# JoMoAds AdBlocker

Android ad blocker that filters DNS through a local VPN. No root, no traffic leaves your phone except normal DNS lookups to your network's own DNS server (falling back to 1.1.1.1).

It hosts a vpn locally. Dns requests come in and it checks a filter list. It blocks it if it is on the lists so the ads don't show. It doesn't work for many platforms like youtube that host their own ads.

<img src="docs/overview.png" alt="How JoMoAds AdBlocker filters DNS through a local VPN">

[![Download APK](https://img.shields.io/github/v/release/ieee8023/JoMoAd-AdBlocker?label=Download%20APK&style=for-the-badge&logo=android)](https://github.com/ieee8023/JoMoAd-AdBlocker/releases/latest)

<img src="docs/screenshot.png" alt="JoMoAds AdBlocker blocklist screen" width="300">

- Blocks ads, trackers and malware using [HaGeZi blocklists](https://github.com/hagezi/dns-blocklists)
- Lists update weekly; see what was blocked in the **Blocked** tab
- Reconnects on its own if it stops

## Build

```sh
./gradlew installDebug
```

Production APK (signed, written to `dist/`):

```sh
./compile
```

Signing needs `release.jks` and `keystore.properties` in the project root. Keep both backed up: updates must be signed with the same key.

Tip: turn on **Always-on VPN** for this app in Android settings so it stays running.
