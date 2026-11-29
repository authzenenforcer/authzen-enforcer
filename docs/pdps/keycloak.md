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
grant for a confidential client that has a service account and Authorization Enabled. The client
credentials provider in the interop tests shows one way to write such a provider; see
[Credentials](../credentials.md).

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
