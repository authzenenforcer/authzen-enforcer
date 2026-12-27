# Open Policy Agent (OPA)

[Open Policy Agent](https://www.openpolicyagent.org/) decides with policies written in Rego. OPA
itself has no AuthZEN API. The community project
[opa-authzen-plugin](https://github.com/dyokto/opa-authzen-plugin) is a build of OPA that adds the
AuthZEN endpoints to OPA's own HTTP server. This page describes its version 0.14.0, with OPA 1.23.3,
the version it was checked against. The project is before 1.0, so its configuration may change. The
interop tests of this project run against the version in
`authzen-enforcer-interop-tests/compose.yaml`, with the policy in that module.

## Running it

The plugin asks one rule of one package for the decision. The configuration names both:

```yaml
# config.yaml
plugins:
  authzen:
    path: authzen      # the package
    decision: allow    # the rule in it
```

```rego
# policy.rego
package authzen

default allow := false

allow if {
	input.resource.type == "document"
	input.action.name == "read"
	"viewer" in input.subject.properties.roles
}
```

```bash
docker run --rm -p 127.0.0.1:8181:8181 -v "$PWD:/opa:ro" ghcr.io/dyokto/opa-authzen-plugin:0.14.0 \
  run --server --addr 0.0.0.0:8181 --config-file /opa/config.yaml /opa/policy.rego
```

OPA listens on `localhost` only by default, which a published port does not reach, hence `--addr`.

**Check `path` and `decision` first when every request is denied.** If they name a package or a rule
that does not exist, the plugin answers `200` with `"decision": false`, which the client cannot tell
from a deny of the policy.

## Connecting

Configure the address of the OPA server as the PDP URL. The plugin publishes metadata, so discovery
finds the endpoints:

```java
AuthZenClient client = AuthZenClient.builder()
        .pdpUrl("https://opa.example.com:8181")
        .credentials(tokenProvider)
        .build();
```

The plugin builds the URLs of the metadata from the `Host` header of the request, and the scheme from
`X-Forwarded-Proto` when it is set. The client refuses metadata of another PDP, so a proxy that ends
TLS has to keep the `Host` header and send `X-Forwarded-Proto: https`.

### Authenticating the PEP

By default OPA answers everyone, and its own API is on the same port: whoever reaches it can also read
and replace the policies. Do not expose it like that. With `--authentication=token` and
`--authorization=basic`, OPA asks the package `system.authz` about every request, and the bearer token
of the PEP is `input.identity`:

```rego
package system.authz

default allow := false

# The client sends no credentials for the metadata
allow if input.path == [".well-known", "authzen-configuration"]

allow if {
	input.path[0] == "access"
	valid_token
}

valid_token if {
	[valid, _, claims] := io.jwt.decode_verify(input.identity, {
		"cert": data.idp.jwks,
		"iss": "https://idp.example.com",
	})
	valid
	claims.azp == "my-pep"
}
```

Here `data.idp.jwks` holds the key set of the authorization server as a string. `decode_verify`
refuses a token that has an `aud` claim unless the constraints name the audience too, with `"aud"`.

The rule for the metadata is needed: [discovery](../endpoints-and-discovery.md) sends no credentials.
Without it, OPA answers `401`, and every request fails and is denied, although the token is valid.

## Supported APIs

| API | Supported |
|---|---|
| Access Evaluation | Yes |
| Access Evaluations | Yes, with all three `evaluations_semantic` values |
| Subject, Resource and Action Search | Yes, each with a rule of its own; see [Search](#search) |

## How requests map to the policy

The policy reads the request as `input`, with the names of the specification: `input.subject`,
`input.action`, `input.resource` and `input.context`. Nothing is looked up or renamed, so the policy
decides with what the PEP sends and with the data that OPA has loaded. An attribute that the request
does not have makes the expression that reads it undefined. With `default allow := false`, that is a
deny.

| Case | Answer | Client |
|---|---|---|
| No rule allows the request | `200`, `"decision": false` | deny |
| The rule gives something other than a boolean | `200`, `"decision": false` | deny |
| The policy fails while it is evaluated, for example with conflicting values of `allow` | `500` | `AuthZenException`, no decision |

## Subject

OPA knows no roles of its own. Send the caller's roles in a subject property that the policy reads,
`roles` in the example above. With the Spring Boot starter, when the roles are Spring Security's
granted authorities:

```yaml
authzen:
  enforcer:
    subject:
      authorities:
        property: roles
        prefix: ROLE_
```

When they are in a claim of the token instead, map the claim, for example Keycloak's realm roles:

```yaml
authzen:
  enforcer:
    subject:
      properties:
        roles: realm_access.roles
```

Without the starter, use `RoleMapping.toProperty("roles")` or
`SubjectResolver.claims().property("roles", "realm_access", "roles")`. See
[Enforcement](../enforcement.md#subject) and [Spring Boot](../spring-boot.md#the-callers-roles).

## Search

A search is offered when the configuration names the rule that answers it:

```yaml
plugins:
  authzen:
    path: authzen
    decision: allow
    search:
      resource: resource_search
```

The rule returns the set of the entities found. It can ask `allow` about each candidate, so that the
search and the decisions agree:

```rego
resource_search contains {"type": "document", "id": id} if {
	input.resource.type == "document"
	some id in data.document_ids
	allow with input.resource as {"type": "document", "id": id}
}
```

The candidates have to be in OPA, as data or in the policy. The plugin sorts the results and cuts
them into pages; it runs the rule again for every page. A search without a rule is missing in the
metadata, so the client fails without calling it. See [Search](../search.md) for the client.

## Why a request was denied

With `decision_context`, the plugin returns the object of another rule as the `context` of the
response:

```yaml
plugins:
  authzen:
    path: authzen
    decision: allow
    decision_context: reasons
```

```rego
reasons := {"reason": "viewer role required"} if not allow
```

`EvaluationResponse.getContext()` holds it. A batch that stops early is an exception: the evaluation
that ended it carries a reason of the plugin, such as `deny_on_first_deny`, instead. The reason may
tell how the policy works, so log it rather than send it to the caller.

OPA's [decision log](https://www.openpolicyagent.org/docs/management-decision-logs) also records each
AuthZEN decision with its input, which includes the subject and its properties. With `X-Request-ID` in
`decision_logs.request_context.http.headers`, an entry can be matched to the request in the client's
log.

## Other behavior

- The plugin ignores unknown top-level JSON fields.
- The plugin echoes `X-Request-ID`. The client does not rely on it.
- The metadata may be cached for one hour (`Cache-Control: max-age=3600`), so a client that is running
  can take that long to notice a search that was added; see
  [Endpoints and discovery](../endpoints-and-discovery.md#how-discovery-works).
