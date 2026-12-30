# Changelog

## [1.2.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v1.1.0...v1.2.0) (2026-12-30)


### Features

* an app id per deployment (SCOUTID_DEPLOYMENT_NAME) ([5398dff](https://github.com/Scouterna/scoutid-keycloak-provider/commit/5398dff46f456e0790e39acb1cabb018f99fec21))
* client policy executor that switches consent on for new clients only ([f44d3c3](https://github.com/Scouterna/scoutid-keycloak-provider/commit/f44d3c3ea66afadac38cc4906038f647c2416c05))
* encrypt stored Scoutnet tokens at rest ([fcc5f00](https://github.com/Scouterna/scoutid-keycloak-provider/commit/fcc5f00505f7e258545b520870cc5e4fffc7982a))
* multi-account login with an account chooser and a signed device cookie ([d2cbf8f](https://github.com/Scouterna/scoutid-keycloak-provider/commit/d2cbf8ff5505baaf37594b9d31aa30a635fdfaea))


### Bug Fixes

* an answer without a member is no login and no profile ([cf0c50c](https://github.com/Scouterna/scoutid-keycloak-provider/commit/cf0c50c05ba69e4bec2070788d8a7ac7fc23d611))
* keep stored Scoutnet tokens across logins and Java updates ([bf56030](https://github.com/Scouterna/scoutid-keycloak-provider/commit/bf560307238080a21ab4436828a702cc7329c31c))
* stop renewing Scoutnet tokens, delete them only when Scoutnet calls them dead ([9f6897f](https://github.com/Scouterna/scoutid-keycloak-provider/commit/9f6897fec501fb9e3f6414cff15ea99e0ad3c91d))


### Documentation

* multi-account login ([f3e5c73](https://github.com/Scouterna/scoutid-keycloak-provider/commit/f3e5c73e397f2ee1f7c226ee292c59067ecd7e19))
* stored token encryption, key rotation and local dev secrets ([f5fd896](https://github.com/Scouterna/scoutid-keycloak-provider/commit/f5fd89684ed25c36197ad761b8a61f5a922f8bc9))
* the outage caps are decided ([c353cc9](https://github.com/Scouterna/scoutid-keycloak-provider/commit/c353cc928fbf1a996a993f3d9783f496576526af))

## [1.1.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v1.0.3...v1.1.0) (2026-12-30)


### Features

* keep data in refreshed and offline tokens fresh ([c3e02ed](https://github.com/Scouterna/scoutid-keycloak-provider/commit/c3e02ed6baee4fae14b3fc5a9f1bab6e42a69846))
* per-client data freshness at login and silent auth ([bf9bc73](https://github.com/Scouterna/scoutid-keycloak-provider/commit/bf9bc7346a0216233faf10eb6527fca5f9214089))

## [1.0.3](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v1.0.2...v1.0.3) (2026-12-30)


### Bug Fixes

* record the Scoutnet fetch time at password login ([ffbcb82](https://github.com/Scouterna/scoutid-keycloak-provider/commit/ffbcb826500ed6a90a43bd9a4a144625256d4c70))

## [1.0.2](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v1.0.1...v1.0.2) (2026-11-10)


### Bug Fixes

* log Scoutnet's error reason from the err field ([f4c30ac](https://github.com/Scouterna/scoutid-keycloak-provider/commit/f4c30ac6933ca8d0cbc732970caf7ff4abf4f994))

## [1.0.1](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v1.0.0...v1.0.1) (2026-10-23)


### Bug Fixes

* keycloak version consistency ([81dbee5](https://github.com/Scouterna/scoutid-keycloak-provider/commit/81dbee59dc03b00aec21ed26088dde86a61fa8b5))

## [1.0.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.14.0...v1.0.0) (2026-10-23)


### Documentation

* make documentation consistent ([fe6014d](https://github.com/Scouterna/scoutid-keycloak-provider/commit/fe6014dd11936c1c7cd05b1f7a862231b8278b4d))


### Miscellaneous Chores

* release 1.0.0 ([4ba578f](https://github.com/Scouterna/scoutid-keycloak-provider/commit/4ba578f5a2f9b86ef8d07ec1afe8a053c0a724a0))

## [0.14.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.13.2...v0.14.0) (2026-09-28)


### Features

* change preferred_username format to &lt;memberNo&gt;[@scoutnet](https://github.com/scoutnet) ([7b20543](https://github.com/Scouterna/scoutid-keycloak-provider/commit/7b20543a5889db1f1330eb6e73e4b1a6373a495a))


### Bug Fixes

* restore standard OIDC claims lost to keycloak-config-cli scope replacement ([75626bb](https://github.com/Scouterna/scoutid-keycloak-provider/commit/75626bb60fef1382ce2811cda0f3b856efb780fd))

## [0.13.2](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.13.1...v0.13.2) (2026-07-22)


### Bug Fixes

* cap memberships JSON to Keycloak's 2048-char attribute limit ([8ac1fb7](https://github.com/Scouterna/scoutid-keycloak-provider/commit/8ac1fb703050380098cc4212079c007caf0dea0c))

## [0.13.1](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.13.0...v0.13.1) (2026-07-10)


### Bug Fixes

* **keycloak-config:** enable internationalization in example realm.yaml ([0ce25aa](https://github.com/Scouterna/scoutid-keycloak-provider/commit/0ce25aa027c264822328bfe15d76b689dc406e40))

## [0.13.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.12.0...v0.13.0) (2026-06-05)


### Features

* automate local Keycloak setup with keycloak-config-cli ([7bb9cf0](https://github.com/Scouterna/scoutid-keycloak-provider/commit/7bb9cf08656be676638d9685931b25cdd8e38fba))
* redesign scopes and introduce structured memberships claim ([007344b](https://github.com/Scouterna/scoutid-keycloak-provider/commit/007344bb1e993b1152db41fc245a76a176a86cf5))


### Bug Fixes

* restore scoutnet| format for now ([e8c85c1](https://github.com/Scouterna/scoutid-keycloak-provider/commit/e8c85c1725bd9bd0cc636f1546402d173a5614d1))

## [0.12.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.11.0...v0.12.0) (2026-05-03)


### Features

* add scoutnet field definitions and custom scope instructions ([150ea36](https://github.com/Scouterna/scoutid-keycloak-provider/commit/150ea360a5b06c35fd2663895a2dc13a6d998c51))


### Documentation

* remove duplicated/contradictory info ([fd68390](https://github.com/Scouterna/scoutid-keycloak-provider/commit/fd683907ae68fd212d7f0c4cd1b78bfa0be9056a))

## [0.11.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.10.0...v0.11.0) (2026-03-30)


### Features

* persistent Scoutnet tokens with cookie-based re-authentication ([784afec](https://github.com/Scouterna/scoutid-keycloak-provider/commit/784afec62b38afa7421702b195bf2d0a056fd199))


### Bug Fixes

* improve cookie authenticator robustness and fix token storage docs ([5b3cb03](https://github.com/Scouterna/scoutid-keycloak-provider/commit/5b3cb03329f366670635b9f598ca791c3ecd9a64))


### Documentation

* fix small inconsistencies ([fbd2f78](https://github.com/Scouterna/scoutid-keycloak-provider/commit/fbd2f78ae80eb60fca003954868eb7e636a25688))
* update plan with completed phases and debug logging guide ([eeaf5ca](https://github.com/Scouterna/scoutid-keycloak-provider/commit/eeaf5ca517453c0dc6bad4b2b8529af23ba41016))

## [0.10.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.9.0...v0.10.0) (2026-03-14)


### Features

* picture url from profile ([a86e2f8](https://github.com/Scouterna/scoutid-keycloak-provider/commit/a86e2f8a8e6dc99eff6f11a029c3d8889f06f2de))

## [0.9.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.8.0...v0.9.0) (2026-01-20)


### ⚠ BREAKING CHANGES

* Group structure changes from flat to hierarchical. Existing users will be automatically migrated on next login. When a root group is empty it can be manually removed.

### Features

* implement hierarchical group structure with scoutnet parent group ([ff91cbd](https://github.com/Scouterna/scoutid-keycloak-provider/commit/ff91cbdab1742c79fe3cbb20966db666a6ad64b1))


### Bug Fixes

* allow group without domain attribute ([4f43ee7](https://github.com/Scouterna/scoutid-keycloak-provider/commit/4f43ee7423bd2ab6d563bd0107067eee8fab2686))
* simplify role list format ([1c5e6c7](https://github.com/Scouterna/scoutid-keycloak-provider/commit/1c5e6c7111cc440997d6cea8e1983c6a6af65c01))

## [0.8.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.7.0...v0.8.0) (2026-01-08)


### Features

* add group email ([9d2f727](https://github.com/Scouterna/scoutid-keycloak-provider/commit/9d2f7270c0e1892768c90bce573e9a8391002738))
* add group logic ([f35cf54](https://github.com/Scouterna/scoutid-keycloak-provider/commit/f35cf54bbe2e97740206a4a053469b2b3a2a0ae7))


### Bug Fixes

* check that duplicate emails are not allowed ([070df52](https://github.com/Scouterna/scoutid-keycloak-provider/commit/070df5209f9623f72d4e5cb2322fcb47d2c53317))
* group email duplication logic error ([473aea4](https://github.com/Scouterna/scoutid-keycloak-provider/commit/473aea46117b18adbae8294d1d56b32b0fa93d4c))
* improve domain name handling ([c044772](https://github.com/Scouterna/scoutid-keycloak-provider/commit/c044772ed3ca6db33c79a40da90b3a3426a7f392))
* remove unneccesary integration tests ([b01f42b](https://github.com/Scouterna/scoutid-keycloak-provider/commit/b01f42b023042941f017491f8e8a7869b1725ad7))
* scoutkår id corrected ([23cf81e](https://github.com/Scouterna/scoutid-keycloak-provider/commit/23cf81e6c7987f64b77f805cda7c867baca28dc4))
* simplified text normalisation ([cad46bf](https://github.com/Scouterna/scoutid-keycloak-provider/commit/cad46bf2f5d0de88dea1da2e6fdccee9b68a5463))


### Documentation

* client config update for Google workspace ([f04dccb](https://github.com/Scouterna/scoutid-keycloak-provider/commit/f04dccb6cde5ca3b48ad7746b9f1be10f56b1eda))
* complete Google Workspace instructions ([fd447f9](https://github.com/Scouterna/scoutid-keycloak-provider/commit/fd447f9155f7527d709cfd0951fe55a3daed07eb))
* Include client configuration data ([4ae908d](https://github.com/Scouterna/scoutid-keycloak-provider/commit/4ae908d12adc12619f8937fb93d8ba9a2f191f81))

## [0.7.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.6.0...v0.7.0) (2026-01-02)


### Features

* add email-like first.last format ([0fefc7b](https://github.com/Scouterna/scoutid-keycloak-provider/commit/0fefc7bfe2027691cf02b39c0795faae1809247a))


### Documentation

* added first.last name format to example config ([75d51a4](https://github.com/Scouterna/scoutid-keycloak-provider/commit/75d51a430e706f74f64ce2c832209d8580613ca6))
* clarified testing procedures ([083c68b](https://github.com/Scouterna/scoutid-keycloak-provider/commit/083c68b052b064c186a390e0c60b2a914fe4cf2b))

## [0.6.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.5.1...v0.6.0) (2025-12-29)


### Features

* fake local email added as attribute ([2fde8a2](https://github.com/Scouterna/scoutid-keycloak-provider/commit/2fde8a252b6dab4606e1cf8921fbdc9663bbde50))


### Bug Fixes

* force reload profile on provider update ([b87e86a](https://github.com/Scouterna/scoutid-keycloak-provider/commit/b87e86a06d7e9ebc27f38b091a4ae70849e7f882))

## [0.5.1](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.5.0...v0.5.1) (2025-12-29)


### Performance Improvements

* optimize profile updates with SHA-256 hash-based change detection ([1fc6e16](https://github.com/Scouterna/scoutid-keycloak-provider/commit/1fc6e1654b8ec9f652ca4a944fa38e1623dede9e))

## [0.5.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.4.1...v0.5.0) (2025-12-29)


### ⚠ BREAKING CHANGES

* username convention updated

### Features

* add scouterna epost field ([e7a12c4](https://github.com/Scouterna/scoutid-keycloak-provider/commit/e7a12c4db66b43885986a970f4b2e17a0686d0c7))
* improved logging and error tracing ([2af9773](https://github.com/Scouterna/scoutid-keycloak-provider/commit/2af97739e1a0290ddb57e17fdc34a4942065c565))
* parse non-compliant personnummer format ([0e6e3f2](https://github.com/Scouterna/scoutid-keycloak-provider/commit/0e6e3f2c7eb95360929704284e6e3de89326415c))
* set scoutnet url as env variable ([4531bf8](https://github.com/Scouterna/scoutid-keycloak-provider/commit/4531bf88e896a82617c8ff8f6eb367c7026eb817))


### Bug Fixes

* integration tests incl docs ([63c7314](https://github.com/Scouterna/scoutid-keycloak-provider/commit/63c731407fb3da5848b1241f1cbe7c5a3526d0fa))
* username convention updated ([a5be45c](https://github.com/Scouterna/scoutid-keycloak-provider/commit/a5be45cc3f2958453c0e239e837b5ee96117c20e))


### Performance Improvements

* optimize HTTP client for high-concurrency scenarios ([d2837fd](https://github.com/Scouterna/scoutid-keycloak-provider/commit/d2837fdd5ac12fd86ddb9a91782e3add6cb91623))


### Documentation

* gitignore for tmp folder ([3449228](https://github.com/Scouterna/scoutid-keycloak-provider/commit/3449228542d447ea9069abadfe06abdc17c272dc))
* update config example ([65382b3](https://github.com/Scouterna/scoutid-keycloak-provider/commit/65382b32baf5734773bf3883a681adcfa6f7e98f))

## [0.4.1](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.4.0...v0.4.1) (2025-12-14)


### Bug Fixes

* add theme test workflow ([8f140ed](https://github.com/Scouterna/scoutid-keycloak-provider/commit/8f140ed2a39e8ac371a45645fbadbc048e4c6ab5))


### Documentation

* add theme to family list ([a6f3bf6](https://github.com/Scouterna/scoutid-keycloak-provider/commit/a6f3bf6e6c63811a10f696eef1b76814586ee71f))

## [0.4.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.3.2...v0.4.0) (2025-11-30)


### Features

* fetch profile image ([4e88a2b](https://github.com/Scouterna/scoutid-keycloak-provider/commit/4e88a2b9c0f791e2c3a0e4ee1291cd6268107e56))
* fetching user roles ([8b51a8c](https://github.com/Scouterna/scoutid-keycloak-provider/commit/8b51a8c119563b7be694fa2032bf20f9f972e4a4))


### Bug Fixes

* disable profileImage fetch until API is fixed ([6eade2c](https://github.com/Scouterna/scoutid-keycloak-provider/commit/6eade2c362bb1eba1670c22038d26c468a09e96c))

## [0.3.2](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.3.1...v0.3.2) (2025-11-23)


### Bug Fixes

* reduce user data usage ([c8741f2](https://github.com/Scouterna/scoutid-keycloak-provider/commit/c8741f285c472c1778e01a44bf1e7b78d9ac08ea))
* version bump to 26.4.5 ([d47bbdb](https://github.com/Scouterna/scoutid-keycloak-provider/commit/d47bbdb1b4f343ec6ec2a9ebc8a9f8a1d051db7e))


### Documentation

* add process for member_no as sub ([37acf3b](https://github.com/Scouterna/scoutid-keycloak-provider/commit/37acf3b2051473b02e90a88593f9c6808d63df58))

## [0.3.1](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.3.0...v0.3.1) (2025-10-28)


### Bug Fixes

* broker_user_id added, address data removed ([dbe77c1](https://github.com/Scouterna/scoutid-keycloak-provider/commit/dbe77c18200cc006689d92244febdd1fbd174857))

## [0.3.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.2.0...v0.3.0) (2025-10-23)


### Features

* added profile fetch and sync into keycloak ([dfcec2a](https://github.com/Scouterna/scoutid-keycloak-provider/commit/dfcec2a485660d8400d2ed7ca6e957408402f8ad))

## [0.2.0](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.1.2...v0.2.0) (2025-10-11)


### Features

* dummy commit ([b0cc3a6](https://github.com/Scouterna/scoutid-keycloak-provider/commit/b0cc3a6a45aba9dede0c46eed8be59ddf93b9ba2))
* login form works ([2e4b597](https://github.com/Scouterna/scoutid-keycloak-provider/commit/2e4b59750c8ca66d370ee34a281c96c5d383501e))


### Bug Fixes

* dummy commit ([901f3bf](https://github.com/Scouterna/scoutid-keycloak-provider/commit/901f3bf5aceeee3bbe17c23d1f0eaee5a51d1d7a))
* version error and setup in README ([3d588f2](https://github.com/Scouterna/scoutid-keycloak-provider/commit/3d588f2ec162fe826583c0d43479f7c633cb8ac2))


### Documentation

* add section on release-please and commit format ([17854bf](https://github.com/Scouterna/scoutid-keycloak-provider/commit/17854bfddd53ee1c578cce3605ff32a51ccca675))

## [0.1.2](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.1.1...v0.1.2) (2025-10-10)


### Bug Fixes

* dummy commit ([5e140cd](https://github.com/Scouterna/scoutid-keycloak-provider/commit/5e140cd90600f50cd7cd48d7348d1b448046b9cf))

## [0.1.1](https://github.com/Scouterna/scoutid-keycloak-provider/compare/v0.1.0...v0.1.1) (2025-10-10)


### Bug Fixes

* dummy commit ([0418078](https://github.com/Scouterna/scoutid-keycloak-provider/commit/0418078635fbb2b68d3108b3c217e9073be7ca21))

## 0.1.0 (2025-10-10)


### Features

* add metadata and set up GitHub Actions ([038193c](https://github.com/Scouterna/scoutid-keycloak-provider/commit/038193c6e368b089ffbee025360d4b61ca068863))


### Documentation

* add logo ([cb513ae](https://github.com/Scouterna/scoutid-keycloak-provider/commit/cb513ae633d3d2eb92216ce251d1baa3d2d6ead4))
* add note on certs only needing to be generated once ([ee5e3dd](https://github.com/Scouterna/scoutid-keycloak-provider/commit/ee5e3dd322c0778e80baec153e6aab82f617d953))
* add readme ([e2b3b8e](https://github.com/Scouterna/scoutid-keycloak-provider/commit/e2b3b8ec9f2c0b24480d74fc107b27b2bf605a41))


### Miscellaneous Chores

* set initial version ([d178b5a](https://github.com/Scouterna/scoutid-keycloak-provider/commit/d178b5a3622c4d87c8e80327f94ffa21eac98c76))
