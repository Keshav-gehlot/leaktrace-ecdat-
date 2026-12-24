# Programs signed by a known publisher

Checked on 23 December 2026 on the pages linked below. Prices and rules change: look again before you pay.

Today Windows, macOS and Android warn before LeakTrace starts, because no known company vouches for who made it.
No code can remove that: somebody has to prove who they are and get a certificate. What the build does with a
certificate is prepared in `.github/workflows/build.yml`. **Those steps have never run**, because there is no certificate yet.

This is separate from the key that signs updates (`scripts/update_key.py`). That key tells an installed LeakTrace that an update is genuine.
A publisher's certificate tells the operating system who made the program.

## What to choose

| System | Way | Cost | Open to a student in India? | What people see afterwards |
|---|---|---|---|---|
| Android | [Limited distribution account](https://developer.android.com/developer-verification/guides/limited-distribution) | free | yes, no ID needed | up to 50 phones you invite can install the app |
| Windows | [Microsoft Store, MSIX package](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options) | [free](https://learn.microsoft.com/en-us/windows/apps/publish/whats-new-individual-developer), with ID and selfie | yes | no warning |
| Windows | [SignPath Foundation](https://signpath.org/terms) | free | yes, but see below | publisher "SignPath Foundation"; a milder warning until enough people have installed it |
| Windows | Certificate from a company such as DigiCert or Sectigo | about 150 to 300 USD a year | yes | your name; the same milder warning at first |
| Windows | [Azure Artifact Signing](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart) | 9.99 USD a month | **no**: people only in the USA and Canada, organisations not in India | |
| macOS | [Apple Developer Program](https://developer.apple.com/help/account/membership/program-enrollment) | 99 USD a year; a university can [ask for a waiver](https://developer.apple.com/help/account/membership/fee-waivers) | yes, in India through the Apple Developer app | opens after one normal question |

An expensive "EV" certificate brings nothing extra: since 2024 [it no longer avoids the warning](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation).

**Recommended order:** Android first, because it is free and becomes necessary. Then Apple through the university, if Macs matter.
For Windows, SignPath once the project has an open-source licence and a first public version, or the Store if it should be without any warning.

## Android: needed soon

From January 2027 Google extends its [developer verification](https://developer.android.com/blog/posts/android-developer-verification-2027) to
all countries, over several months. After that a phone refuses an app whose maker is not registered, unless its owner switches on the "advanced flow" once, which includes a waiting period of a day.
Installing with a cable (`adb install`) stays possible. **Install the app on the phone for the Review 1 demo in time.**

1. Put the update key on GitHub first ([INSTALL.md](INSTALL.md#updates)): the published app is signed with a certificate made from it, and Google ties the app's name to that certificate.
2. Make a limited distribution account in the Android Developer Console and register `org.leaktrace.agent` with that certificate.
3. Invite each phone from there.

## Windows with SignPath

SignPath's rules that matter here:
- **An open-source licence.** This repository has none. All authors have to agree on one, and the university may have a say. Nobody else can decide that for you.
- **A first public version**, described on its page, and a project people can look up. They may refuse a project nobody knows.
- **No tools that look for security holes.** LeakTrace and ECDAT do not attack anything, but ECDAT points out old cryptography. Ask them before you apply.
- **A person approves every version by hand.** Automatic updates then wait for that approval; the build waits 20 minutes and fails without it.

Once accepted: make the project `leaktrace` with the policy `release-signing` and two artifact configurations, `programs` (`leaktrace.exe`, `LeakTrace-Agent.exe`) and
`installer` (`LeakTrace-Setup.exe`). In the repository's settings under **Secrets and variables**, **Actions**, add the secret `SIGNPATH_API_TOKEN` and the variable `SIGNPATH_ORGANIZATION`.

The Store needs a different kind of package, updates through the Store instead of LeakTrace's own, and another way of starting with Windows. That is not built.

## macOS

1. Join the Apple Developer Program. Make the certificates **Developer ID Application** and **Developer ID Installer** and export both, with their keys, into one `.p12` file with a password.
2. Make a team key for the App Store Connect API (a `.p8` file). With it the build sends each installer to Apple for a check.
3. Add in the repository's settings:

| Kind | Name | Content |
|---|---|---|
| Secret | `APPLE_CERTIFICATES` | the `.p12` file in base64 |
| Secret | `APPLE_CERTIFICATES_PASSWORD` | its password |
| Secret | `APPLE_API_KEY` | the text of the `.p8` file |
| Variable | `APPLE_TEAM` | name and ID as in the certificate, for example `Example University (AB12CD34EF)` |
| Variable | `APPLE_API_KEY_ID`, `APPLE_API_ISSUER` | from App Store Connect |

## Before you add a secret

- Never send a certificate, key or password in a chat or commit it. Type it into GitHub's settings yourself.
- Everybody who can push to the repository can use its secrets in a changed workflow. Keep that group small and use two-factor sign-in.
- Only versions pushed to `main` are signed. Test builds of branches stay unsigned.
