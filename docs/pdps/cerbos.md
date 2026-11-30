# Cerbos

[Cerbos](https://www.cerbos.dev/) implements part of the AuthZEN Authorization API next to its own
API. Its decisions come from resource policies, which grant actions to the roles of a principal.
Unlike a PDP that looks the subject up, Cerbos evaluates the roles that the request carries, so the
PEP has to send them. This page describes Cerbos 0.58.0, the version it was checked against, with
its default configuration; see the
[Cerbos documentation](https://docs.cerbos.dev/cerbos/latest/api/index.html) for the API. The
interop tests of this project run against the Cerbos version in
`authzen-enforcer-interop-tests/compose.yaml`, with the policies in that module, including the roles
and attributes described below.

## Connecting

Configure the address of the Cerbos server's HTTP API as the PDP URL. Cerbos publishes metadata, so
discovery finds the endpoints:

```java
AuthZenClient client = AuthZenClient.builder()
        .pdpUrl("https://cerbos.example.com:3592")
        .build();
```

In its default configuration, Cerbos does not authenticate the calling PEP on these endpoints: it
answers without credentials and ignores an `Authorization` header. The specification recommends
that a PDP authenticate its PEPs, since anyone who can call the PDP can probe its policies, and
the PDP trusts the subject that the PEP sends. Restrict who can reach the Cerbos API, for example
with TLS and network policies or a proxy in front of it.

## Supported APIs

| API | Supported |
|---|---|
| Access Evaluation | Yes |
| Access Evaluations | Yes, with all three `evaluations_semantic` values |
| Subject, Resource and Action Search | No (`404`) |

To filter a list, Cerbos offers a query plan on its own API; see "Filtering lists" in
[What the application is responsible for](../security-model.md#what-the-application-is-responsible-for).

## How requests map to Cerbos

| AuthZEN | Cerbos |
|---|---|
| `subject.id` | Principal id |
| `subject.properties."cerbos.roles"` | Principal roles |
| `subject.properties."cerbos.scope"`, `"cerbos.policyVersion"` | Scope and version of principal policies |
| Other `subject.properties` | Principal attributes |
| `resource.type` | Resource kind |
| `resource.id` | Resource id |
| `resource.properties."cerbos.scope"`, `"cerbos.policyVersion"` | Scope and version of resource policies |
| Other `resource.properties` | Resource attributes |
| `action.name` | Action |
| `context."cerbos.includeMeta"` | Evaluation metadata in the response |

`cerbos.roles` and the other `cerbos.` keys are names of one property each, with a dot in them: a nested object
`{"cerbos": {"roles": [...]}}` is an ordinary attribute to Cerbos, not the roles. A request without
roles, an unknown resource kind or an action that no rule allows is a deny (`200` with
`"decision": false`), not an error.

## Subject

Send the caller's roles in `cerbos.roles`. With the Spring Boot starter, when the roles are
Spring Security's granted authorities:

```yaml
authzen:
  enforcer:
    subject:
      authorities:
        property: cerbos.roles
        prefix: ROLE_
```

When they are in a claim of the token instead, map the claim, for example Keycloak's realm roles:

```yaml
authzen:
  enforcer:
    subject:
      properties:
        cerbos.roles: realm_access.roles
```

Without the starter, `RoleMapping.toProperty("cerbos.roles")` adds roles to a subject, and
`SubjectResolver.claims().property("cerbos.roles", "realm_access", "roles")` copies a claim. See
[Enforcement](../enforcement.md#subject) and
[Spring Boot](../spring-boot.md#the-callers-roles).

Other subject properties become principal attributes, which conditions of the policies can read.
Map only those the policies need.

## Scope and version of the policies

A scope gives a tenant, or any other part of an application, policies of its own: a resource
policy with `scope: acme` applies to a resource whose `cerbos.scope` property is `acme`. It adds to
the policy of its parent scope; rules it does not decide fall back to the parent, up to the root
policy without a scope. Scopes are hierarchical, with dots: `acme.sales` is a child of `acme`.
`cerbos.policyVersion` chooses a version of the policies the same way, and `default` without it.
The scope and the version in `subject.properties` choose principal policies, not resource policies.

With Cerbos's default configuration, a scope or a version without a policy denies every action,
even those the root policy grants. With `engine.lenientScopeSearch: true`, Cerbos uses the nearest
parent scope that has a policy instead: an unknown tenant gets the root rules, and `acme.x` gets
those of `acme`. Use tenant identifiers without dots as scopes, or map them to such, so that one
tenant cannot become the child of another.

The scope chooses the policies, but does not say who the caller is: a rule of `acme` that grants
an action to editors grants it to the editors of every tenant. Compare the caller's tenant with the
scope in the rule, with the caller's tenant as a subject property:

```yaml
resourcePolicy:
  resource: "document"
  version: "default"
  scope: "acme"
  rules:
    - actions: ["archive"]
      effect: EFFECT_ALLOW
      roles: ["editor"]
      condition:
        match:
          expr: request.principal.attr.tenant == request.resource.scope
```

The scope of a resource is the tenant it belongs to, so take it from where the resource is stored,
for example with a `ResourcePropertyLoader`, or from the route if the route names the tenant and
the application finds the resource in that tenant only. A header or parameter that the caller
chooses would let the caller choose the policies:

```java
@CheckPermission(resourceType = "document", resourceId = "#id",
        resourceProperties = "cerbos.scope=#tenant")
@GetMapping("/tenants/{tenant}/documents/{id}")
Document document(@PathVariable String tenant, @PathVariable String id) { ... }
```

Without the starter, set the property on the resource: `Resource.builder().property("cerbos.scope",
tenant)`, or `PermissionSpec.builder().resourceProperty("cerbos.scope", tenant)` for the enforcer.
The caller's tenant, which the condition above reads, comes from a claim of the token; mapped to
`cerbos.scope` instead, the same claim chooses principal policies:

```yaml
authzen:
  enforcer:
    subject:
      properties:
        tenant: tenant
```

## Why a request was denied

With `"cerbos.includeMeta": true` in the context, Cerbos returns its whole response for the request
under `"cerbos.response"` in the context of the AuthZEN response, including the policy that
decided each action:

```json
{"decision": false, "context": {"cerbos.response": {"results": [{
  "resource": {"id": "doc-1", "kind": "document", "scope": "globex"},
  "actions": {"read": "EFFECT_DENY"},
  "meta": {"actions": {"read": {"matchedPolicy": "NO_MATCH"}}}}]}}}
```

`matchedPolicy` names the policy, such as `resource.document.vdefault/acme`, with `matchedScope`
for a scoped one; `NO_MATCH` means that no policy applied, for example for a scope without
policies. The value must be the boolean `true`; the string `"true"` is ignored. With the starter,
`@CheckPermission(context = "cerbos.includeMeta=true")` sends it, and an `EnforcementResultHandler`
bean reads the response from `EnforcementResult.getResponse()`, for example to log it; see
[Responses](../spring-boot.md#responses). In the defaults of a batch, every evaluation's context
carries the response. The metadata names the policies, so log it rather than send it to the caller.

## Other behavior

- Cerbos rejects a request with an unknown top-level JSON field with `400`. The client sends only
  the fields of the specification; `action.properties` is accepted.
- Cerbos does not echo `X-Request-ID`. The client does not rely on it.
- Cerbos takes a JWT from `context."cerbos.auxData"`. The PEP does not forward the caller's token
  to the PDP (see [Credentials](../spring-boot.md#credentials)), so policies read the caller's claims from
  the subject properties instead.
- The metadata carries no caching headers, so the client keeps it for `defaultTtl`, one hour; see
  [Endpoints and discovery](../endpoints-and-discovery.md#how-discovery-works).
