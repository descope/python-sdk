# Changelog

## [3.0.0](https://github.com/descope/python-sdk/compare/descope-2.21.0...descope-3.0.0) (2027-01-02)


### ⚠ BREAKING CHANGES

* **auth:** token validation raises AuthException instead of PyJWT errors such as jwt.InvalidAudienceError and jwt.InvalidSignatureError. Catch AuthException and check its __cause__ for the original error. validate_and_refresh_session now attempts a refresh when the session token has a wrong audience or signature.

### Bug Fixes

* **auth:** raise AuthException for every invalid token ([#1820](https://github.com/descope/python-sdk/issues/1820)) ([06ae76e](https://github.com/descope/python-sdk/commit/06ae76e2f6a989d784b7eb6cebb328aaab5347d1))

## [2.21.0](https://github.com/descope/python-sdk/compare/descope-2.20.0...descope-2.21.0) (2026-12-27)


### Features

* **access-key:** support resource-scoped access keys ([#1799](https://github.com/descope/python-sdk/issues/1799)) ([ac29a0e](https://github.com/descope/python-sdk/commit/ac29a0e303e01d145f8b65f287117cfee0148727))
* **license:** send x-descope-fga-license header on FGA requests ([#1801](https://github.com/descope/python-sdk/issues/1801)) ([913c45e](https://github.com/descope/python-sdk/commit/913c45e2f99ce49c2d10b0f153d8b88dc261edc8))
* manage the tenant a user last selected per application ([#1819](https://github.com/descope/python-sdk/issues/1819)) ([09d551f](https://github.com/descope/python-sdk/commit/09d551f931ee313805e7beffeb625316e0d40922))
* **mgmt:** add SCIM key management with expiry and permitted IPs ([#1813](https://github.com/descope/python-sdk/issues/1813)) ([8d7fed5](https://github.com/descope/python-sdk/commit/8d7fed5e7c97a212b91a9c39e2ed9c28d7267393))
* **mgmt:** add tenant SSO domain verification ([#1815](https://github.com/descope/python-sdk/issues/1815)) ([138e203](https://github.com/descope/python-sdk/commit/138e203130059b8e1f847d6b73609fbae908441b))
* search users by their status in a tenant ([#1826](https://github.com/descope/python-sdk/issues/1826)) ([7c93631](https://github.com/descope/python-sdk/commit/7c936316c03159985e0d0b8de896b005ba26eaf0))


### Documentation

* **readme:** create the resource-bound key example without a user ([#1804](https://github.com/descope/python-sdk/issues/1804)) ([0821519](https://github.com/descope/python-sdk/commit/0821519f4636c56d09b94d973ab4f99ff52fa203))

## [2.20.0](https://github.com/descope/python-sdk/compare/descope-2.19.0...descope-2.20.0) (2026-12-05)


### Features

* **auth:** verify ML-DSA-44 session tokens ([#1797](https://github.com/descope/python-sdk/issues/1797)) ([f7cc8d4](https://github.com/descope/python-sdk/commit/f7cc8d49d324e78787a30752607e886c30813ade))
* **sso:** default FGA relations per SSO configuration ([#1789](https://github.com/descope/python-sdk/issues/1789)) ([c75d0df](https://github.com/descope/python-sdk/commit/c75d0df7677fa822ee09c6a3762773297e5f83e6))
* support python 3.15 ([#1798](https://github.com/descope/python-sdk/issues/1798)) ([c046602](https://github.com/descope/python-sdk/commit/c046602b10be64894733a9de9cbf0161f1f25a49))
* **third-party-app:** support token hook settings on create, update and patch ([#1793](https://github.com/descope/python-sdk/issues/1793)) ([904acfb](https://github.com/descope/python-sdk/commit/904acfb04fe89c36f0086ff5abab03a354961f46))


### Bug Fixes

* accept only session tokens in validate_session ([#1791](https://github.com/descope/python-sdk/issues/1791)) ([bdce26b](https://github.com/descope/python-sdk/commit/bdce26befd9e1aa748b98cf3795e9b5378493024))

## [2.19.0](https://github.com/descope/python-sdk/compare/descope-2.18.0...descope-2.19.0) (2026-11-26)


### Features

* **mgmt:** add scim_only filter to user search_all ([#1785](https://github.com/descope/python-sdk/issues/1785)) ([f6501c7](https://github.com/descope/python-sdk/commit/f6501c7ccf846a34c474f32b9ee448b53c43fa06))
* **outbound-app:** add useDcr and dcrUrl fields to OutboundApp ([#1704](https://github.com/descope/python-sdk/issues/1704)) ([72c5cf4](https://github.com/descope/python-sdk/commit/72c5cf43f0b12004e16dde4c61a5a6ab35056dcc))
* **sso:** accepted audiences per SAML SSO configuration ([#1781](https://github.com/descope/python-sdk/issues/1781)) ([17019e9](https://github.com/descope/python-sdk/commit/17019e92f665c5e575afea29780ddf99391e7758))
* **sso:** SAML single logout for tenant SSO ([#1778](https://github.com/descope/python-sdk/issues/1778)) ([16865b8](https://github.com/descope/python-sdk/commit/16865b85521c459db528a35b94a2f3a61bf65cbf))


### Documentation

* fix README jump link to Code Samples ([#1782](https://github.com/descope/python-sdk/issues/1782)) ([d0928eb](https://github.com/descope/python-sdk/commit/d0928ebd04572d39de0cf97311ef853f60ba5029)), closes [#1780](https://github.com/descope/python-sdk/issues/1780)

## [2.18.0](https://github.com/descope/python-sdk/compare/descope-2.17.1...descope-2.18.0) (2026-11-11)


### Features

* **mgmt:** log out sessions by creation time ([#1755](https://github.com/descope/python-sdk/issues/1755)) ([cb60d92](https://github.com/descope/python-sdk/commit/cb60d9223f24029bb4a8bdbe300af92bba85dca9))
* **sso_application:** add SAML single logout and OIDC logout propagation settings ([#1760](https://github.com/descope/python-sdk/issues/1760)) ([ddee139](https://github.com/descope/python-sdk/commit/ddee13954918677f8d4d0fb21ad5837827951e0f))

## [2.17.1](https://github.com/descope/python-sdk/compare/descope-2.17.0...descope-2.17.1) (2026-11-09)


### Bug Fixes

* **auth:** refresh cached signing keys and rate limit unknown kid refetch ([#1759](https://github.com/descope/python-sdk/issues/1759)) ([c2a6826](https://github.com/descope/python-sdk/commit/c2a68264b581f3c503c48ab16117d4d6d3fae18d))

## [2.17.0](https://github.com/descope/python-sdk/compare/descope-2.16.1...descope-2.17.0) (2026-11-05)


### Features

* add create third party application consent to management ([#1756](https://github.com/descope/python-sdk/issues/1756)) ([6074818](https://github.com/descope/python-sdk/commit/6074818ece6f85104971e57672b7969318d4223e))
* **mgmt:** allow updating management key roles ([#1744](https://github.com/descope/python-sdk/issues/1744)) ([9e5d2cd](https://github.com/descope/python-sdk/commit/9e5d2cdd0954b6461a78794f1e09c8a9cf2fe25d))
* **mgmt:** support client type on federated and inbound apps ([#1728](https://github.com/descope/python-sdk/issues/1728)) ([6da9831](https://github.com/descope/python-sdk/commit/6da9831d184f4de05b4b005943382cc3e15714db))

## [2.16.1](https://github.com/descope/python-sdk/compare/descope-2.16.0...descope-2.16.1) (2026-10-22)


### Bug Fixes

* **deps:** require certifi&gt;=2026.10.19 to distrust compromised eMudhra CAs ([#1734](https://github.com/descope/python-sdk/issues/1734)) ([abcd3c9](https://github.com/descope/python-sdk/commit/abcd3c90040bb33e576471097fa807c8565377ca))

## [2.16.0](https://github.com/descope/python-sdk/compare/descope-2.15.0...descope-2.16.0) (2026-10-19)


### Features

* **lists:** add check_texts to check multiple texts in one call ([#1727](https://github.com/descope/python-sdk/issues/1727)) ([6742eb1](https://github.com/descope/python-sdk/commit/6742eb1f70d5dd8b6da6c680a6d3e1c6c90054cc))
* **sso:** usePkce on tenant OIDC SSO settings ([#1716](https://github.com/descope/python-sdk/issues/1716)) ([cf607b9](https://github.com/descope/python-sdk/commit/cf607b9623a884b86186876a8fb4ab33f51579ae))
* support lock reason in user search ([#1712](https://github.com/descope/python-sdk/issues/1712)) ([6bd0f56](https://github.com/descope/python-sdk/commit/6bd0f5640ed5b5e12c57cb813b2accf3ab6f40d8))

## [2.15.0](https://github.com/descope/python-sdk/compare/descope-2.14.0...descope-2.15.0) (2026-10-04)


### Features

* add family account management API ([#1701](https://github.com/descope/python-sdk/issues/1701)) ([14dc5e6](https://github.com/descope/python-sdk/commit/14dc5e6302d0f151db9aab8f621370d987c80477))
* **enchantedlink:** add SMS delivery support ([#1690](https://github.com/descope/python-sdk/issues/1690)) ([912a420](https://github.com/descope/python-sdk/commit/912a42073c5efadb07c7115fcae285478d34adcc))


### Bug Fixes

* **sso:** allow clearing default SSO roles ([#1708](https://github.com/descope/python-sdk/issues/1708)) ([3a5c9d6](https://github.com/descope/python-sdk/commit/3a5c9d6e773129fce13bcc496abf571eaab27abf))

## [2.14.0](https://github.com/descope/python-sdk/compare/descope-2.13.0...descope-2.14.0) (2026-09-04)


### Features

* add patch_tenant for partial tenant updates ([#1682](https://github.com/descope/python-sdk/issues/1682)) ([5d1bca3](https://github.com/descope/python-sdk/commit/5d1bca3d08a0c67676540ca00fecf6a8a55c54a4))
* **sso:** allow disabling SAML AuthnRequest signing per SSO configuration ([#1684](https://github.com/descope/python-sdk/issues/1684)) ([bb45d1c](https://github.com/descope/python-sdk/commit/bb45d1c50dd7bc66b74ae82a1e5d0b3b84e7c04b))


### Documentation

* **xaa:** document the read-only project-level audience on the XAA load response ([#1677](https://github.com/descope/python-sdk/issues/1677)) ([3499f1d](https://github.com/descope/python-sdk/commit/3499f1d0562a7c287b2c6cf37e168c1222a49e4d))

## [2.13.0](https://github.com/descope/python-sdk/compare/descope-2.12.1...descope-2.13.0) (2026-08-24)


### Features

* **sso:** add configure_auth_type to enable or disable an SSO configuration ([#1675](https://github.com/descope/python-sdk/issues/1675)) ([6aa30b7](https://github.com/descope/python-sdk/commit/6aa30b7a876521018ae74fa1133ebcbac154c17f))
* **xaa:** add cross-app access (ID-JAG) mapping types ([#1664](https://github.com/descope/python-sdk/issues/1664)) ([5fb78ec](https://github.com/descope/python-sdk/commit/5fb78ecf6a715a2b2ab1246002c7fb6368478306))

## [2.12.1](https://github.com/descope/python-sdk/compare/descope-2.12.0...descope-2.12.1) (2026-08-20)


### Bug Fixes

* add status field to create_test_user, matching create() ([#1668](https://github.com/descope/python-sdk/issues/1668)) ([a9d8f13](https://github.com/descope/python-sdk/commit/a9d8f1330e2ef16ea98043518bc49db4222a2a91))
* **http-client:** make get_last_response report the actual last response ([#1655](https://github.com/descope/python-sdk/issues/1655)) ([2ff2c1f](https://github.com/descope/python-sdk/commit/2ff2c1f5848cf0eae2924e8e83f8d3541eb66cb9))

## [2.12.0](https://github.com/descope/python-sdk/compare/descope-2.11.2...descope-2.12.0) (2026-08-18)


### Features

* support status field on user create, document invite caveat ([#1665](https://github.com/descope/python-sdk/issues/1665)) ([bfcb192](https://github.com/descope/python-sdk/commit/bfcb19275070fadc4b5cf07d3471896cead563be))

## [2.11.2](https://github.com/descope/python-sdk/compare/descope-2.11.1...descope-2.11.2) (2026-08-10)


### Bug Fixes

* **http:** return last response for non-JSON bodies ([#1653](https://github.com/descope/python-sdk/issues/1653)) ([524aef3](https://github.com/descope/python-sdk/commit/524aef3ac1a7d846855d5e65743945e2a1911a53))

## [2.11.1](https://github.com/descope/python-sdk/compare/descope-2.11.0...descope-2.11.1) (2026-08-07)


### Bug Fixes

* **role:** send roleNames on batch delete instead of an ignored roles array ([#1651](https://github.com/descope/python-sdk/issues/1651)) ([426d369](https://github.com/descope/python-sdk/commit/426d369e785cf5698663acb9a3394496eb52eb01))

## [2.11.0](https://github.com/descope/python-sdk/compare/descope-2.10.0...descope-2.11.0) (2026-08-07)


### Features

* add remove_recovery_codes user management method ([#1643](https://github.com/descope/python-sdk/issues/1643)) ([8531622](https://github.com/descope/python-sdk/commit/8531622318b9146560a5bb6816f853483f817402))
* **mgmt:** load external groups scoped to a specific SSO config ([#1641](https://github.com/descope/python-sdk/issues/1641)) ([972a025](https://github.com/descope/python-sdk/commit/972a025bce423fb05399e1ec307a9f4decad9b50))


### Bug Fixes

* **deps:** restore mypy &lt;1.12 bound on the Python 3.9 types pin ([#1647](https://github.com/descope/python-sdk/issues/1647)) ([8386f19](https://github.com/descope/python-sdk/commit/8386f190aef992274b05046dd631572fdcfd5f5c))


### Documentation

* remove_recovery_codes accepts login ID or user ID ([#1649](https://github.com/descope/python-sdk/issues/1649)) ([e91d91e](https://github.com/descope/python-sdk/commit/e91d91e177cda6cd7dc16d6178d15a2e3697b759))

## [2.10.0](https://github.com/descope/python-sdk/compare/descope-2.9.1...descope-2.10.0) (2026-07-18)


### Features

* document external-group source on group listing responses ([#1620](https://github.com/descope/python-sdk/issues/1620)) ([03be991](https://github.com/descope/python-sdk/commit/03be991aad24fa4f0ce340df22390dc43e1d7262))
* document lastSuccessTestTime on SSO settings load response ([#1618](https://github.com/descope/python-sdk/issues/1618)) ([813c7db](https://github.com/descope/python-sdk/commit/813c7db489d7aeaa98f496722ddda6e330ffbd87))
* **mgmt:** add outbound SCIM configuration management wrapper ([#1615](https://github.com/descope/python-sdk/issues/1615)) ([173213b](https://github.com/descope/python-sdk/commit/173213b0fbad100217269043e176588142fda4eb))
* **tests:** add e2e test suite ([#1609](https://github.com/descope/python-sdk/issues/1609)) ([e083fd6](https://github.com/descope/python-sdk/commit/e083fd6e8b853e443fbd879ccd39e427ed853d1f))


### Bug Fixes

* **mgmt:** support template_id and template_options in invite_batch ([#1610](https://github.com/descope/python-sdk/issues/1610)) ([cac4a48](https://github.com/descope/python-sdk/commit/cac4a48bba952706fc2111262b968f9bbe9ae88f))

## [2.9.1](https://github.com/descope/python-sdk/compare/descope-2.9.0...descope-2.9.1) (2026-07-03)


### Bug Fixes

* **management:** add missing endpoints for python-sdk go-sdk parity ([#1599](https://github.com/descope/python-sdk/issues/1599)) ([0c9d2ad](https://github.com/descope/python-sdk/commit/0c9d2adfd62bbc5724190fca73a6351b2ed685f1))

## [2.9.0](https://github.com/descope/python-sdk/compare/descope-2.8.0...descope-2.9.0) (2026-06-28)


### Features

* **mgmt:** add engine management API ([#1596](https://github.com/descope/python-sdk/issues/1596)) ([d55b3ec](https://github.com/descope/python-sdk/commit/d55b3ec2a5fcb8bb6f81623c114aeec36671063d))

## [2.8.0](https://github.com/descope/python-sdk/compare/descope-2.7.0...descope-2.8.0) (2026-06-28)


### Features

* **webauthn:** add mfa option to passkey enrollment (update) ([#1594](https://github.com/descope/python-sdk/issues/1594)) ([dc94421](https://github.com/descope/python-sdk/commit/dc94421625948a657ff5debca1c03d337fb07545))

## [2.7.0](https://github.com/descope/python-sdk/compare/descope-2.6.0...descope-2.7.0) (2026-06-27)


### Features

* **outbound:** add token/api-key upload and connection-status list methods ([#1591](https://github.com/descope/python-sdk/issues/1591)) ([2a2a090](https://github.com/descope/python-sdk/commit/2a2a090709691bc53d81e0320966fa091b9d1241))
* **sdk:** add async client (DescopeClientAsync) ([#1572](https://github.com/descope/python-sdk/issues/1572)) ([e0f053f](https://github.com/descope/python-sdk/commit/e0f053fb348afaf3163a081c33f540b8af713a6a))

## [2.6.0](https://github.com/descope/python-sdk/compare/descope-2.5.0...descope-2.6.0) (2026-06-22)


### Features

* **http:** also retry on transient status code 520 ([#1581](https://github.com/descope/python-sdk/issues/1581)) ([2de7f59](https://github.com/descope/python-sdk/commit/2de7f5933b421edbb841da05ad4f73c1c2af0892))
* **otp:** add mfa option to OTP update phone/email ([#1578](https://github.com/descope/python-sdk/issues/1578)) ([2fbbd8a](https://github.com/descope/python-sdk/commit/2fbbd8ae93e6dd6c062e2af48bfdf3c28bfb6779))
* **tenant:** add optional user_id/login_id actor to generate_sso_configuration_link ([#1573](https://github.com/descope/python-sdk/issues/1573)) ([b3c5649](https://github.com/descope/python-sdk/commit/b3c564929589e964d0c5814b77b7d15f2551162d))

## [2.5.0](https://github.com/descope/python-sdk/compare/descope-2.4.0...descope-2.5.0) (2026-06-12)


### Features

* add locale to invite and invite_batch ([#1557](https://github.com/descope/python-sdk/issues/1557)) ([536c4e3](https://github.com/descope/python-sdk/commit/536c4e30a79a5deda1c3d0c546a9c061353a2e90))
* **sso:** add idp_entity_id to SSOSAMLSettingsByMetadata ([#1567](https://github.com/descope/python-sdk/issues/1567)) ([970de0a](https://github.com/descope/python-sdk/commit/970de0a12830d986f44ef4adc6b8f519c6922715))


### Reverts

* "chore(deps): update dependency mypy to v2.0.0" ([#1552](https://github.com/descope/python-sdk/issues/1552)) ([03c195a](https://github.com/descope/python-sdk/commit/03c195a7cc58f8596171cfb996b3fa5e880fba7a))

## [2.4.0](https://github.com/descope/python-sdk/compare/descope-2.3.0...descope-2.4.0) (2026-05-16)


### Features

* add FGA mappings support to SSO tenant settings ([#1539](https://github.com/descope/python-sdk/issues/1539)) ([95bade5](https://github.com/descope/python-sdk/commit/95bade52a43e2dfd5a1a317392d701440117556f))

## [2.3.0](https://github.com/descope/python-sdk/compare/descope-2.2.0...descope-2.3.0) (2026-05-15)


### Features

* add license handshake and x-descope-license header ([#1537](https://github.com/descope/python-sdk/issues/1537)) ([0ab28eb](https://github.com/descope/python-sdk/commit/0ab28ebe9520b0f81055d6492cc77df5064d81c4))

## [2.2.0](https://github.com/descope/python-sdk/compare/descope-2.1.0...descope-2.2.0) (2026-05-13)


### Features

* add email and sso_id parameters to generate_sso_configuration_link ([#1534](https://github.com/descope/python-sdk/issues/1534)) ([b56a35d](https://github.com/descope/python-sdk/commit/b56a35d92e09f771c9aec74d02c43ce21e63942e))

## [2.1.0](https://github.com/descope/python-sdk/compare/descope-2.0.0...descope-2.1.0) (2026-05-13)


### Features

* add generate_sso_configuration_link method to Tenant management ([#1530](https://github.com/descope/python-sdk/issues/1530)) ([463ff32](https://github.com/descope/python-sdk/commit/463ff32f51218c8d67bf60f5555b561f636cb62e))

## [2.0.0](https://github.com/descope/python-sdk/compare/descope-1.13.0...descope-2.0.0) (2026-05-06)


### ⚠ BREAKING CHANGES

* drop support for python 3.8 ([#1371](https://github.com/descope/python-sdk/issues/1371))
* **sdk:** migrate from requests to httpx ([#1123](https://github.com/descope/python-sdk/issues/1123))

### Features

* drop support for python 3.8 ([#1371](https://github.com/descope/python-sdk/issues/1371)) ([5114a01](https://github.com/descope/python-sdk/commit/5114a019f6bd5cfbabbebff62d873c86f50e3d06))
* **roles-permissions:** add id-based management methods and role_ids search ([#1456](https://github.com/descope/python-sdk/issues/1456)) ([3d3b0ac](https://github.com/descope/python-sdk/commit/3d3b0acf1a9b82fe4c7ceb1d9272550be6efb63a))


### Bug Fixes

* **deps:** pin pytest &lt;9 on Python 3.9 to keep lock satisfiable ([#1512](https://github.com/descope/python-sdk/issues/1512)) ([e1666ca](https://github.com/descope/python-sdk/commit/e1666ca37e6cbd91df9cd97422c4603c235af808))
* **deps:** update dependency httpx to ^0.28.0 ([#1450](https://github.com/descope/python-sdk/issues/1450)) ([4bd6275](https://github.com/descope/python-sdk/commit/4bd6275f652d74bffc8082083c4ed5318aa2f2b9))


### Reverts

* "chore(deps): update dependency pytest to &gt;=9,&lt;10" ([#1514](https://github.com/descope/python-sdk/issues/1514)) ([0f3cc5f](https://github.com/descope/python-sdk/commit/0f3cc5fa446f0a8d4fcba346c366d5cf70b16cb8))


### Code Refactoring

* **sdk:** migrate from requests to httpx ([#1123](https://github.com/descope/python-sdk/issues/1123)) ([5d4cfd5](https://github.com/descope/python-sdk/commit/5d4cfd53933dd96af1179885571b2d27cf171507))

## [1.13.0](https://github.com/descope/python-sdk/compare/descope-1.12.2...descope-1.13.0) (2026-04-20)


### Features

* impersonate stepup support ([#1064](https://github.com/descope/python-sdk/issues/1064)) ([63d051a](https://github.com/descope/python-sdk/commit/63d051a69380895d7941da1b43076e1059285e15))

## [1.12.2](https://github.com/descope/python-sdk/compare/descope-1.12.1...descope-1.12.2) (2026-04-12)


### Bug Fixes

* remove set active from set password ([#806](https://github.com/descope/python-sdk/issues/806)) ([4cd8caf](https://github.com/descope/python-sdk/commit/4cd8caf8fc51c3c9221a48639293f1c4616a9a0b))

## [1.12.1](https://github.com/descope/python-sdk/compare/descope-1.12.0...descope-1.12.1) (2026-03-29)


### Bug Fixes

* add locale to LoginOptions and fix password sign_in docstring ([#798](https://github.com/descope/python-sdk/issues/798)) ([ad09985](https://github.com/descope/python-sdk/commit/ad09985b5980201817b229f41c264c06ab94a3f5))

## [1.12.0](https://github.com/descope/python-sdk/compare/descope-1.11.0...descope-1.12.0) (2026-03-23)


### Features

* add batch operations for roles and permissions ([#789](https://github.com/descope/python-sdk/issues/789)) ([ce3021f](https://github.com/descope/python-sdk/commit/ce3021ffebd440773398fdc1c9e57a70c1887afc))
* **http:** retry requests on transient error status codes ([#792](https://github.com/descope/python-sdk/issues/792)) ([011fadf](https://github.com/descope/python-sdk/commit/011fadfd43baf8588eb646cc372995f6fe838ac2))
* **security:** enable cookie secure flag, fix redos, add jwt decode warn ([#781](https://github.com/descope/python-sdk/issues/781)) ([90af115](https://github.com/descope/python-sdk/commit/90af11503675b48961e67d44dbd5dcdbce66fa2a))
* **sso-app:** add default signature method ([#787](https://github.com/descope/python-sdk/issues/787)) ([e79b0b8](https://github.com/descope/python-sdk/commit/e79b0b82a4de63c7efd90d44cc2180cf278f4011))

## [1.11.0](https://github.com/descope/python-sdk/compare/descope-1.10.1...descope-1.11.0) (2026-03-10)


### Features

* add selectedTenant to AccessKeyLoginOptions for access key exchange ([#768](https://github.com/descope/python-sdk/issues/768)) ([0f60183](https://github.com/descope/python-sdk/commit/0f601835bad4c2136c18852b8d6458b687b2efe8))
* add update_default_roles method to Tenant management ([#779](https://github.com/descope/python-sdk/issues/779)) ([c5d5d37](https://github.com/descope/python-sdk/commit/c5d5d37486889971a2cbc738efc2368fed49119f))
* **authz:** route who_can_access and what_can_target_access through FGA cache ([#767](https://github.com/descope/python-sdk/issues/767)) ([b49d937](https://github.com/descope/python-sdk/commit/b49d937534beb429312c1d78546255c056179453))

## [1.10.1](https://github.com/descope/python-sdk/compare/descope-1.10.0...descope-1.10.1) (2026-02-18)


### Bug Fixes

* add loginHint and forceAuthn to saml start ([1c197eb](https://github.com/descope/python-sdk/commit/1c197ebcd71d9fde02ddb15e6790782d30617f54))
* add loginHint and forceAuthn to saml start ([#765](https://github.com/descope/python-sdk/issues/765)) ([1c197eb](https://github.com/descope/python-sdk/commit/1c197ebcd71d9fde02ddb15e6790782d30617f54))


### Documentation

* fix external groups functions docs ([#748](https://github.com/descope/python-sdk/issues/748)) ([2eff8cb](https://github.com/descope/python-sdk/commit/2eff8cbeb749330217dc92133096dc7b2bed95ee))

## [1.10.0](https://github.com/descope/python-sdk/compare/descope-1.9.1...descope-1.10.0) (2026-01-19)


### Features

* access key custom attributes CRU ([#746](https://github.com/descope/python-sdk/issues/746)) ([25e6de9](https://github.com/descope/python-sdk/commit/25e6de943288d4e2ea69fa174c566b0de7530f7f))


### Bug Fixes

* recalculate SSO Mappings ([89a2a21](https://github.com/descope/python-sdk/commit/89a2a21a107ea70a82dc76ff8479e1a71102d2c0))

## [1.9.1](https://github.com/descope/python-sdk/compare/descope-1.9.0...descope-1.9.1) (2026-01-15)


### Bug Fixes

* add enforcessolist and appids to tenant create and update ([#734](https://github.com/descope/python-sdk/issues/734)) ([2039053](https://github.com/descope/python-sdk/commit/203905381f0345906c359f2d9037c4cc8a2c32e5))
* add group priority support ([#742](https://github.com/descope/python-sdk/issues/742)) ([262ad0f](https://github.com/descope/python-sdk/commit/262ad0f7ae3fda2873a684b9956071e889d67595))

## [1.9.0](https://github.com/descope/python-sdk/compare/descope-1.8.0...descope-1.9.0) (2025-12-30)


### Features

* Add management flow operations, including sync and async runs and result functions ([#727](https://github.com/descope/python-sdk/issues/726)) ([ba2a163](https://github.com/descope/python-sdk/commit/ba2a1639f06c599ae97899e30fea3bf248be2c8b))

## [1.8.0](https://github.com/descope/python-sdk/compare/descope-1.7.14...descope-1.8.0) (2025-12-25)


### Features

* add opt-in verbose mode for capturing HTTP response metadata ([#718](https://github.com/descope/python-sdk/issues/718)) ([91b364a](https://github.com/descope/python-sdk/commit/91b364a999c40c6ea13b1761398d5f7200c67831))
