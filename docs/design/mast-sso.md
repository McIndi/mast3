# Single sign-on with OpenID Connect

Decided on 2026-12-08, for 4.0.0-rc4. The operator's guide ("Single
sign-on") says how to use it.

## Decisions

| # | Decision | Why |
|---|---|---|
| S1 | An account is made at the first login, only for someone in a mapped group of the provider. | No admin has to add everyone first, and the provider alone does not give access. |
| S2 | The provider decides the groups. Each login sets them again, and nobody changes them by hand. | Someone who is removed from a group at the provider must not keep it in MAST. |
| S3 | The tokens and schedules of a user of single sign-on stop 7 days after their last login (`login_days`), and work again after the next. | The provider does not tell MAST when somebody leaves. Service accounts are for work that must go on. |
| S4 | On the command line, they use a token of My tokens. | A `mast login` in the browser can come later. |
| S5 | A login never takes an account that exists. | A person can often choose their name at the provider. |
| S6 | An admin can let one named login at the provider take one local account, for 7 days (`mast sso link`). | Teams that use MAST already keep their tokens and schedules. The admin decides, not the name, and an approval that nobody used runs out. |

## How it works

* `mast.auth.oidc`: the authorization code flow with PKCE, `state` and
`nonce`, for a client with a secret. Only HTTPS (HTTP to this host, for
tests), no redirects. PyJWT checks the ID token, with the public keys of
the provider and only asymmetric algorithms.
* `mast.auth.sso`: the settings, the mapping and the accounts. A person is
the issuer and the subject, never the name.
* The groups that the provider sent are kept (`users.sso_groups`), so a
change to the mapping applies at once.
* The settings are in `sso.conf`, which the web UI cannot change: whoever
changes the issuer decides who gets in. The client secret is in a file of
its own. The mapping is in the database, for all the hosts.
* A runtime refusal is `mast.jobs.auth.Lapsed`. A schedule then skips its
runs and is not paused.
* `mast users add-first-admin` counts only local admins, so it works when
the provider is down and every other admin uses it.

## Not built

* A logout at the provider, SAML, SCIM, and `mast login` in the browser.
* A test with Entra ID and Okta: we have no tenant. Keycloak is tested.
