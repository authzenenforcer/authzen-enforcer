# Keycloak

Keycloak acts as an AuthZEN PDP since version 26.7, as an experimental feature enabled with
`--features=authzen`. Its decisions come from the policies of a client with Authorization Services.
The interop tests of this project run against the Keycloak version in
`authzen-enforcer-interop-tests/compose.yaml`; see that module for the realm they use.

## Connecting

Configure the realm URL as the PDP URL. Keycloak publishes metadata for it, so discovery finds the
endpoints below `/authzen` in the realm:

```java
AuthZenClient client = AuthZenClient.builder()
        .pdpUrl("https://keycloak.example.com/realms/my-realm")
        .credentials(clientCredentialsProvider)
        .build();
```

The PEP authenticates with a bearer token, for example one it obtains with the client credentials
grant for a confidential client that has a service account and Authorization Enabled; see
[Setting up the PEP's client](#setting-up-the-peps-client). The client credentials provider in the
interop tests shows one way to write such a provider; see [Credentials](../credentials.md).

### DPoP

Keycloak also accepts a DPoP-bound token (RFC 9449) on the AuthZEN API and checks its proof on
every request. When the token request carries a `DPoP` proof, Keycloak binds the token to that key:
the response has `token_type` `DPoP`, and the token carries the key's thumbprint in `cnf.jkt`. The
client needs no setting for this. Supply the token and the signer of the same key together:

```java
DpopSigner signer = DpopSigner.of(keyPair);
// the token request sends DPoP: <proof of the same key, without ath>
AccessCredential credential = AccessCredential.dpop(token, signer);
```

The interop tests check this against the Keycloak version above: for the cases they check, a bound
token gets the same decisions as a bearer token, and Keycloak answers `401` when the bound token is presented as a
bearer token or with a proof of another key. `DpopClientCredentialsProvider` in the interop tests
obtains such a token. Keycloak does not ask for a nonce on the AuthZEN API, so the client's nonce
handling is tested against a stand-in PDP only.

## Setting up the PEP's client

The PEP needs a client of its own in the realm. Its settings:

- **Client authentication** on, so that the client is confidential and has a secret.
- **Service accounts roles** on, so that the client can use the client credentials grant. Turn
  off the flows the PEP does not use, such as the standard flow.
- **Authorization** on. The resources, scopes and policies that decide the requests are defined
  in this client's Authorization tab: a resource for each `resource.id` with its `resource.type`,
  a scope for each `action.name`, and permissions that tie them to policies (see
  [How requests map to Keycloak](#how-requests-map-to-keycloak)).

Keycloak evaluates a request against the Authorization Services of the client that the PEP's
token was issued to. The policies therefore belong to the PEP's own client. Policies defined on
another client, for example the one the application's callers sign in with, are never consulted,
and every request is denied without an error: Keycloak answers `200` with `"decision": false`.

Keep the client secret out of source and configuration files: give it to the application in an
environment variable or a secret store. The `keycloak` directory of the
[examples repository](https://github.com/authzenenforcer/authzen-enforcer-examples) holds a realm
with such a client, `document-portal`, whose secret Keycloak reads from the environment when it
imports the realm.

In a Spring Boot application, a client registration with the client credentials grant and the
realm's token endpoint gives the starter the PEP's token:

```yaml
authzen:
  pdp:
    url: https://keycloak.example.com/realms/my-realm
    client-registration-id: pdp

spring:
  security:
    oauth2:
      client:
        registration:
          pdp:
            client-id: document-portal
            client-secret: ${PDP_CLIENT_SECRET}
            authorization-grant-type: client_credentials
        provider:
          pdp:
            token-uri: https://keycloak.example.com/realms/my-realm/protocol/openid-connect/token
```

See [Spring Boot](../spring-boot.md#credentials) for how the starter obtains and renews the
token.

### The audience of the application's API

When the realm that decides also issues the tokens of the application's callers, the PEP's own
token is a valid token of the same issuer. An application that checks only the issuer accepts it
on its API, and so does any other token of the realm. Require an audience that only tokens for the
API carry:

- Add an Audience mapper (`oidc-audience-mapper`) with a custom audience, for example
  `documents-api`, to the client the callers obtain their tokens from.
- Require it in the application, in Spring Boot with
  `spring.security.oauth2.resourceserver.jwt.audiences: documents-api`.

Keep the value free as a client id in the realm: Keycloak adds a client's id to the audience of
tokens that carry roles of that client, so a client of that name would make the audience appear in
other tokens. Keycloak's AuthZEN API does not check the audience of the PEP's token; a client
credentials token carries `account` by default and is accepted.

### Requiring DPoP

The client setting *Require DPoP bound tokens* (attribute `dpop.bound.access.tokens`) makes
Keycloak refuse token requests without a DPoP proof. Checked against Keycloak 26.8.2 with the
client credentials grant:

- A token request without a proof fails with `400` and `invalid_request`, "DPoP proof is
  missing". The client obtains no bearer tokens at all.
- With a proof, the token is bound to the key as described in [DPoP](#dpop), and the AuthZEN API
  accepts it only with a proof of that key. Presented as a bearer token, or without a proof, it is
  answered with `401`.

Turn the setting on once the PEP sends proofs: with a `DpopSigner` (see
[Spring Boot](../spring-boot.md#dpop-bound-tokens) or [DPoP](../credentials.md#dpop)). A PEP without
one then obtains no token, and every request is denied.

### Token lifetime and secret rotation

A client credentials token of Keycloak lasts 300 seconds by default (the realm's access token
lifespan). The Spring Boot starter caches it until a minute before it expires and then obtains a
new one; a `CredentialProvider` of your own should do the same (see
[Credentials](../credentials.md)).

Keycloak supports rotating client secrets since 26.8, with a client policy that keeps the previous
secret valid for a while. The SDK never talks to Keycloak's token endpoint itself, so rotation
needs no change in it: give the application the new secret before the old one expires.

## Supported APIs

| API | Supported |
|---|---|
| Access Evaluation | Yes |
| Access Evaluations | Yes |
| Subject, Resource and Action Search | No |

## How requests map to Keycloak

| AuthZEN | Keycloak |
|---|---|
| `subject.type` | `user` or `client`; any other type is rejected with `400` |
| `subject.id` | A user id, or a username; prefixes `id:`, `username:` and `email:` select the lookup |
| `resource.type` | Resource type |
| `resource.id` | Resource name |
| `action.name` | Scope name |

An unknown subject, resource or scope is a deny (`200` with `"decision": false`), not an error.

## Subject

Use `SubjectResolver.claims()`, the default, which sends the caller as type `user` with the id
from `sub` and no properties. In the Spring Boot starter, keep `authzen.enforcer.subject.profile`
at `default`. Keycloak resolves the subject by its id and evaluates its policies with the roles and
groups it knows, so the properties add nothing. A service account calling the application is a
user to Keycloak as well: `sub` is the id of the client's service account user.

The Keycloak profile (`SubjectResolver.keycloak()`, `profile=keycloak`) is meant for Keycloak as
the identity provider and another PDP. With Keycloak as the PDP, it leads to wrong denies:

- It sends service accounts with the type `client`. Keycloak evaluates a `client` subject only when
  its id is the `client_id` of the calling PEP itself, and denies any other client.
- It sends `roles`, `client_roles` and `groups` as subject properties. Keycloak merges subject
  properties over the attributes of the user and turns lists into JSON strings, so a group policy
  that reads groups from a claim (`groupsClaim`) no longer finds them
  ([keycloak/keycloak#53328](https://github.com/keycloak/keycloak/issues/53328)).

Map no claims into subject properties yourself either, with `property(...)` or
`authzen.enforcer.subject.properties.*`, for the same reason. Both denials are silent: Keycloak
answers `200` with `"decision": false`.

## Behavior that differs from the specification

- Keycloak rejects unknown JSON fields with `400`. This includes `action.properties`, which the
  specification allows ([keycloak/keycloak#54542](https://github.com/keycloak/keycloak/issues/54542)).
- A `401` from Keycloak carries no `WWW-Authenticate` header, which the specification recommends
  ([keycloak/keycloak#54516](https://github.com/keycloak/keycloak/issues/54516)). The client does
  not rely on it.

## Other behavior

- Keycloak sends `Cache-Control: no-store` with its metadata. The client therefore fetches it again
  about once a minute and cannot fall back on expired metadata: when a refresh cannot reach
  Keycloak, requests fail (deny). See
  [Endpoints and discovery](../endpoints-and-discovery.md#how-discovery-works).
