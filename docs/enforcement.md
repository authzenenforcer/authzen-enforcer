# Enforcement

The `io.github.authzenenforcer.core.enforce` package decides whether an HTTP request may proceed. It
is the framework-independent part of the Spring Boot starter and the
[Quarkus extension](https://docs.quarkiverse.io/quarkus-authzen-enforcer/dev/): they
describe the request, the package infers the subject, action and resource, asks the PDP and tells
them how to answer. You can also use it directly.

```java
Enforcer enforcer = Enforcer.builder(client)
        .inferrer(RequestInferrer.builder()
                .subjectResolver(SubjectResolver.keycloak().build())
                .build())
        .build();

EnforcementResult result = enforcer.enforce(RequestDescription.builder()
        .method("GET")
        .routePattern("/documents/{id}")   // the pattern the framework matched, not the raw URI
        .pathVariable("id", "42")
        .claims(jwtClaims)                 // the caller's token claims; none for an anonymous caller
        .build(), PermissionSpec.none());

if (!result.isAllowed()) {
    response.sendError(result.getStatus().getAsInt());
}
```

## Outcomes

| Outcome | Allowed | Status | When |
|---|---|---|---|
| `PERMITTED` | yes | | the PDP permitted the request |
| `DENIED` | no | 403 | the PDP denied the request |
| `NOT_ENFORCED` | yes | | the action mapper exempts the method; no method is exempt by default |
| `UNAUTHENTICATED` | no | 401 | the caller is anonymous and no anonymous subject is configured |
| `REFUSED` | no | 403 | nothing could be inferred safely, or the resource property loader found no such resource; `getReason()` says why |
| `FAILED` | no | 403 or 503 | no decision: the PDP failed, its circuit breaker is open, an inference component threw, or the resource property loader failed or did not answer in time |
| `FAILED_OPEN` | yes | | the PDP is unavailable, and the policy fails open |

Each evaluation that the PDP decided is logged at debug level with the outcome, the action name and
the resource type, such as `The PDP decided DENIED for action can_read on a document`. A 403 without
a `DENIED` line has another cause. A permission check of several actions logs one line for each
action up to the first one denied, and none if the check as a whole got no decision. The line never
names the subject, the resource id, properties or the context of the response, since they may hold
personal data.

The logger of these lines is `io.github.authzenenforcer.core.enforce.Enforcer`; what is inferred, and
why a request is refused, is logged by `io.github.authzenenforcer.core.enforce.RequestInferrer`. The
SDK logs with `System.Logger`, which writes to `java.util.logging` unless your application has another
backend for it. There, debug is the level `FINE`, which the handler must let through as well. In a
Spring Boot application, set the levels as for any other logger; see
[Spring Boot](spring-boot.md#observability).

The enforcer never throws for a request it cannot decide; every failure is a result. A `FAILED`
request is also logged as a warning, at most once a minute, with the type and message of the failure,
such as `Credential provider failed to supply a credential` or `PDP did not respond in time`, and the
types of its causes; every such request is logged the same way at debug level. The messages of the
causes are never logged: they may come from your code, such as a token source, or echo what the PDP
sent. When an inference component, such as a subject resolver, throws, only the types of its
exception and causes are logged, since its message may hold claim values. The messages of the
default client are the SDK's own; a custom `AuthZenClient` should keep request values and response bodies out of
the messages of its exceptions. Without it, a PEP that cannot reach
or authenticate to the PDP would deny every request without a trace. Alert on the `failed` outcome
of the `authzen.enforcements` meter as well. The PDP's
response, including any reason in its context, is available through `getResponse()` for logs and
hooks, but is not meant to reach the client.

A 401 response must carry a `WWW-Authenticate` challenge (RFC 9110, section 15.5.2). Its scheme
depends on how callers authenticate, which only the framework knows, so the framework integrations
hand an unauthenticated request to the framework's own authentication, such as Spring Security's
authentication entry point, instead of writing the response themselves. When you use the enforcer
directly, add the challenge yourself, for example `WWW-Authenticate: Bearer`.

### Policy

`EnforcementPolicy` decides how requests without a decision are answered:

```java
Enforcer.builder(client)
        .policy(EnforcementPolicy.builder()
                .errorStatus(503)      // default 403
                .build())
        .build();
```

`failOpen(true)` lets requests through when the PDP is unavailable: it cannot be reached, does not
answer in time, answers with a `5xx` status or keeps answering `429`, or its circuit breaker is
open (a `PdpCommunicationException`). It applies to the whole application and only to an
unavailable PDP: a deny, a refused inference, an anonymous caller and a failing inference
component still deny, and so do failures that are not transient, such as a rejected PEP
credential (`401`/`403`), an invalid PDP response or a failing credential provider. Failing open
on those would let every request through until someone fixed the configuration. The enforcer logs a warning when it is built and, at most
once a minute, when it lets a request through without a decision, and reports each such request as
`FAILED_OPEN` to its listeners; alert on the `failed_open` outcome of the `authzen.enforcements`
meter.

### Cancellation

`enforceAsync(...)` returns a stage that cancels the call to the PDP when it is cancelled, as
`AuthZenClient.evaluateAsync(...)` does; Reactor's `Mono.fromCompletionStage` and Mutiny's
`Uni.createFrom().completionStage` cancel it when their subscriber cancels. An interrupted
`enforce(...)` stops the call the same way. A cancelled request gets no result: the caller gets a
`CancellationException` and must not let the request through.

### Startup check

`enforcer.check(method, routePattern, spec)` tells, before any request arrives, whether requests to
a route will be refused. Framework integrations call it for every protected route at startup and
log what it returns as a warning.

`enforcer.preview(method, routePattern, spec)` tells more: whether the requests are let through
without asking the PDP (`NOT_ENFORCED`, for a method that the action mapper exempts), refused
(`REFUSED`, with the reason that `check` returns), or asked about (`EVALUATE`), with the action and
the resource. Path variables stand in the resource as placeholders: `GET /tenants/{t}/documents/{id}`
previews as action `read` on `{type: "documents", id: "{id}"}` with the ancestor
`{type: "tenants", id: "{t}"}`. There is no subject, which depends on the caller. Pass in `spec`
only the explicit values that do not depend on the request; route overrides apply as for a request.
A custom `ResourceInferrer` that refuses the placeholders, such as one that only accepts UUIDs,
leaves the resource of an `EVALUATE` preview empty. Framework integrations use it to report exempt
routes, and development tools can show it.

### Events

`Enforcer.Builder.listener(...)` registers a `PepListener` that gets an `EnforcementCompleted`
event for every request: its method, route pattern, outcome, reason or failure, and duration. The
event carries no subject or resource; the client's `CallCompleted` event reports the evaluation.
`getKind()` tells a request to a route (`ROUTE`) from a permission check (`PERMISSION`), whose
method and route pattern are empty.

## Permission checks

Frameworks whose security model checks named permissions rather than routes, such as
`@PermissionsAllowed` in Quarkus, have no route to infer from. They name the resource and the
actions in a `PermissionRequest`:

```java
EnforcementResult result = enforcer.enforce(PermissionRequest.builder()
        .claims(jwtClaims)                      // none for an anonymous caller
        .resource(Resource.of("document", "handbook"))
        .actions(List.of("read", "update"))     // every one must be permitted
        .build());
```

The subject comes from the claims as for a route, with the inferrer's `SubjectResolver` and
anonymous subject; an anonymous caller without an anonymous subject is
`UNAUTHENTICATED`, and claims the resolver refuses are `REFUSED`, without asking the PDP. One
action is sent as an Access Evaluation request. Several actions are sent as one Access Evaluations
request with `deny_on_first_deny`, and the check is `PERMITTED` only if the PDP permits every one.
`getRequest()` and `getResponse()` of the result report the evaluation that decided: the first one
denied, or the last one when all are permitted. The policy, the warnings, cancellation and the
listener event work as for a route; route overrides and the resource property loader do not take
part.

## Inference

A `RequestInferrer` turns the request into an evaluation request; the enforcer uses one, and you
can use one directly:

```java
RequestInferrer inferrer = RequestInferrer.builder()
        .subjectResolver(SubjectResolver.keycloak().build())
        .build();

Inference inference = inferrer.infer(RequestDescription.builder()
        .method("GET")
        .routePattern("/documents/{id}")   // the pattern the framework matched, not the raw URI
        .pathVariable("id", "42")
        .claims(jwtClaims)                 // the caller's token claims; none for an anonymous caller
        .build(), PermissionSpec.none());

if (inference.getKind() == Inference.Kind.EVALUATE) {
    EvaluationResponse response = client.evaluate(inference.getRequest().orElseThrow());
}
```

## Explicit values win

Whatever is inferred can be set explicitly. Each value comes from the first of:

1. the endpoint's own values, a `PermissionSpec` (for example from an annotation);
2. a `RouteOverrides` entry for the route, for example from configuration;
3. inference.

```java
RouteOverrides overrides = RouteOverrides.builder()
        .route("POST", "/documents/{id}/cancel", PermissionSpec.builder().action("cancel").build())
        .route("/reports/{id}", PermissionSpec.builder().resourceType("report").build())
        .build();
```

A route is matched by its pattern exactly as the framework declares it; values for a method win
over values for every method. Values for `GET` also apply to `HEAD`, which frameworks serve with the
`GET` handler; values for `HEAD` win over them.

A resource id, or a string in the resource properties or the context, that is exactly one path
variable of the route in braces stands for its value in the request. So a route can be enforced whose
resource cannot be inferred:

```java
RouteOverrides overrides = RouteOverrides.builder()
        .route("/{tenant}/reports/{id}", PermissionSpec.builder()
                .resourceType("report")
                .resourceId("{id}")
                .resourceProperty("tenant", "{tenant}")
                .build())
        .build();
```

`GET /acme/reports/7` asks about the report `7` with the property `tenant: "acme"`. Every other value
is literal, as are the action and the types. `route(...)` throws an `IllegalArgumentException` for a
variable that the pattern does not have or has more than once, and for one combined with other text,
such as `"report-{id}"`. A request is refused if a value names a path variable and any path variable of
the request is empty, too long or has a control character. A `PermissionSpec` that is passed for the
endpoint itself is used as it is: fill in values of the request before.

An entry whose pattern matches no route has no effect, for example because of a typo. A framework
integration can find such entries at startup: `overrides.getEntries()` lists them, and
`entry.appliesTo(method, routePattern)` tells whether an entry is used for a route. The Spring Boot
starter reads such values from [configuration properties](spring-boot.md#values-of-single-routes)
and checks them at startup.

Each value replaces only its own part of what is inferred. An explicit resource type replaces the
type and an explicit resource id the id, on collections as on single resources; whether the
resource is a collection, and so the action, and its enclosing resources still come from the route:

| Route | Explicit values | Resource | Action |
|---|---|---|---|
| `GET /documents` | none | `{type: "collection", id: "documents"}` | `list` |
| `GET /documents` | type `folder` | `{type: "folder", id: "documents"}` | `list` |
| `GET /documents` | id `document` | `{type: "collection", id: "document"}` | `list` |
| `GET /documents/{id}` | type `document` | `{type: "document", id: <id>}` | `read` |

An explicit type on a collection drops the `collection` type, which is what tells the PDP that the
request is about a collection: `{type: "folder", id: "documents"}` is also what a single resource
`documents` of the type `folder` would be asked about. Give collections a type that no single
resource has. And name a collection with a literal id, not one from the request, so that callers
cannot choose which collection is asked about. The Spring Boot starter warns about both at startup,
except where an explicit action, a type and an id from the request together name a single resource.

With both a type and an id, the resource is taken as given even on a route that cannot be inferred
from, such as `/{tenant}/documents`; its path variables are then only checked if a route override names
one. On every other route, an invalid path variable is refused whether the explicit values use it or
not. Each inference step is also a replaceable component:
`ActionMapper`, `ResourceInferrer` and `SubjectResolver`.

Explicit resource properties (`PermissionSpec.builder().resourceProperty(name, value)`) go into
`resource.properties`. Each one replaces only the inferred property with the same name, so the
`parent` and `ancestors` of a nested route stay unless they are named. They also stay when an
explicit type or id replaces the inferred one. That is right where the route's enclosing resource
encloses the resource asked about, as on `GET /tenants/{t}/documents/{id}` with type `document`.
It is not on `GET /documents/{id}/download` with type `document` and id `<id>`: the route's parent
is `{type: "documents", id: <id>}`, the document itself. Name `parent` explicitly on such
endpoints, with a value as trustworthy as the route, such as a path variable or a literal; a
parameter would let the caller choose the parent. An inferred property cannot be removed.

## Action

| Method | Single resource | Collection |
|---|---|---|
| `GET`, `HEAD` | `read` | `list` |
| `POST` | `create` | `create` |
| `PUT`, `PATCH` | `update` | `update` |
| `DELETE` | `delete` | `delete` |

A `POST` is not always a create, as in `/search`; set the action of such endpoints explicitly.
`ActionMapper.builder()` changes the dictionary. A method without an action, such as `OPTIONS`, is
refused unless the endpoint sets its action.

No method is exempt by default. A CORS preflight is answered by the framework before any handler
runs, and the framework integrations leave it out, so an `OPTIONS` request that reaches the
enforcer is one that a handler of the application serves; it is enforced like any other method.
`ActionMapper.builder().notEnforced(method)` exempts a method. Actions are looked up in any case,
but only the exact token is exempt: HTTP method tokens are case-sensitive, and a framework passes
an unknown token such as `options` on to a handler mapped without a method; it is enforced and,
having no action, refused.

An exemption applies to every protected route whose action is not explicit, not to one endpoint.
Exempting `HEAD` in particular opens every read handler: Spring MVC and WebFlux serve `HEAD` with
`GET` mappings, and Jakarta REST with `@GET` resource methods, so the handler runs, side effects
included, and the status and headers tell whether a resource exists. To leave one endpoint
unchecked, leave it out of enforcement instead. `preview` reports each exempt route as
`NOT_ENFORCED`, and the Spring Boot starter logs a warning for each at startup.

## Resource

The resource is inferred from the route pattern, never from the raw URI, so path normalization
cannot change it. The type is the static segment before a path variable, the id the variable's
value:

| Route | Resource |
|---|---|
| `GET /api/v1/documents/{id}` | `{type: "documents", id: "42"}` |
| `GET /documents` | `{type: "collection", id: "documents"}`, action `list` |
| `GET /tenants/{t}/documents` | `{type: "collection", id: "documents"}`, parent `tenants` |
| `DELETE /orgs/{o}/projects/{p}/documents/{id}` | `{type: "documents", id: "42"}` |

Enclosing resources go into `properties`: `parent` holds the nearest as `{type, id}`, `ancestors`
all of them from the outermost in. Only the segment before each variable, or the last one of a
collection, names a type; other segments are left out. So `/admin/users/{id}` and `/users/{id}`
ask the PDP the same question. Where such routes need different decisions, set their resource
type explicitly or with a route override. A collection is never named with a `*` wildcard, which a PDP
could read as "every resource".

A `list` of a collection decides whether the caller may list it, not which of its members the
caller may see: the handler runs and returns what it loads. Filtering the members is up to the
application; see [Security model](security-model.md#what-the-application-is-responsible-for).

Segments are used as they are. `ResourceInferrer.builder().singularize(true)` turns plurals into
singular types (`documents` → `document`) with conservative rules that get irregular words wrong
(`movies` → `movy`); `typeName("analyses", "analysis")` names a type for a segment, with or
without singularizing.

### Routes that are refused

Where the resource cannot be inferred safely, the request is denied without asking the PDP, and a
warning is logged once:

- a variable that does not follow a static segment: `/{tenant}/documents`, `/documents/{id}/{version}`;
- more than one static segment after the last variable: `/documents/{id}/comments/recent`;
- wildcards, catch-all variables and segments that mix text and variables: `/files/**`,
  `/files/{*path}`, `/documents/{id}.json`;
- a variable name that appears twice: `/docs/{id}/comments/{id}`. Spring rejects such a mapping at
  startup; a framework that accepts it, such as Quarkus REST, keeps one value for the name, so the
  parent would get the value of another segment;
- a variable whose type would be the collection type, as in `/collection/{id}` (or
  `/collections/{id}` when singularizing): a caller choosing the id `documents` would otherwise
  name the same resource as `GET /documents`. Name its type with `typeName(...)`.

One static segment after the last variable is ambiguous: `/tenants/{t}/documents` names a nested
collection, `/documents/{id}/cancel` an action. For `GET` and `HEAD` it is read as a nested
collection. For other methods it is refused unless the action is set explicitly; the resource is
then the one of the variable, `{type: "documents", id: "42"}` with action `cancel`.

`RequestInferrer.check(method, routePattern, spec)` finds these routes before any request arrives;
the framework integrations call it, or `preview`, at startup and log a warning for each.

### Path variables

A path variable that is empty, contains a control character or is longer than 1024 characters
(`maxIdLength`) is refused, and the request is denied. Ids are not normalized otherwise. Since
callers control them, such refusals are logged at debug level only, and never with the value.

## Subject

`SubjectResolver.claims()` takes the id from the `sub` claim and the type `user`.
`SubjectResolver.keycloak()` adds the properties `roles` (`realm_access.roles`), `client_roles`
(`resource_access`) and `groups`, and the type `client` for service accounts. Keycloak marks their
tokens, those of the client credentials grant, with a `client_id` claim; the username is not used,
since a user may be able to choose one such as `service-account-x`. Outside the Keycloak profile,
use `serviceAccountType(...)` only with an issuer like that: JWT access tokens following RFC 9068
carry `client_id` in every token. The Keycloak profile is meant for Keycloak as the identity
provider and another PDP. With Keycloak as the PDP, use `SubjectResolver.claims()`; see
[Keycloak](pdps/keycloak.md#subject). Claims with personal data are only sent when mapped:

```java
SubjectResolver.keycloak()
        .property("username", "preferred_username")
        .property("email", "email")
        .build();
```

A caller without claims is denied without asking the PDP, unless
`RequestInferrer.Builder.anonymousSubject(...)` names a subject to ask about.

Some PDPs evaluate the roles that a request carries instead of looking them up, and an application
often has its roles from its framework rather than from a claim: the granted authorities of Spring
Security, or the roles of a Quarkus `SecurityIdentity`. `RoleMapping` writes them into a subject
property. With a prefix, only the names that start with it count, without it; without a prefix,
every name counts as it is. The roles keep their order without repeats and are left out when
there are none. The mapping owns its property: a property of the same name, for example from a
claim, is replaced by the roles or, without roles, removed, so that the PDP never takes other
values for them:

```java
RoleMapping mapping = RoleMapping.toProperty("roles").prefix("ROLE_").build();
Subject subject = mapping.apply(resolver.resolve(claims), List.of("ROLE_admin", "SCOPE_read"));
// properties: {"roles": ["admin"]}
```

A property name is used as it is, here and in `SubjectResolver.Builder.property(...)`: a name with a
dot, such as `cerbos.roles`, is one property, not a nested object. The Spring Boot starter applies
a `RoleMapping` with `authzen.enforcer.subject.authorities`; see
[Spring Boot](spring-boot.md#the-callers-roles).

### Properties the request does not hold

Some PDPs, such as Cerbos, do not look up the attributes of a resource: they decide with the
`resource.properties` that the request carries. A value that only the application's store holds,
such as the classification of a document, comes from a `ResourcePropertyLoader`:

```java
ResourcePropertyLoader loader = (evaluation, request) -> {
    Resource resource = evaluation.getResource();
    if (!"documents".equals(resource.getType()) || "create".equals(evaluation.getAction().getName())) {
        return LoadedProperties.none();
    }
    return documents.findById(resource.getId())
            .map(document -> LoadedProperties.of(Map.of("classification", document.classification())))
            .orElse(LoadedProperties.notFound());
};
Enforcer enforcer = Enforcer.builder(client).resourcePropertyLoader(loader).build();
```

The enforcer asks the loader only for requests it sends to the PDP, after the evaluation request
is inferred and the explicit values are applied, so the loader sees the resource that the PDP is
asked about, with its action and subject. A loaded property replaces the inferred property with
the same name, such as `parent`; a property that the endpoint or a route override sets explicitly
wins over the loaded one. `LoadedProperties.none()` adds nothing, for example where the resource
does not exist yet because the request creates it.

`LoadedProperties.notFound()` denies the request with `403` as `REFUSED`, without asking the PDP.
The answer is that of a denial, with the same status, body and headers, so it does not tell
callers whether the resource exists. Its timing can: without the exchange with the PDP, it comes
sooner than a denial of the PDP, and the loader's own lookup may take longer for a resource it
finds. Where callers must not learn which resources exist even from timing, keep the loader's
timing even and the PDP close, or let the handler answer `404` only to callers the PDP permitted,
with `LoadedProperties.none()`. A custom result handler that answers with the outcome or the reason
of the result tells a missing resource from a forbidden one as well. A loader that throws, completes exceptionally or gives `null` fails the
request, and so does one whose stage does not complete within `resourcePropertyTimeout` (5 seconds
by default); the stage is then cancelled. Such a request is `FAILED` with the status of the policy,
and a fail-open policy never lets it through: the PDP was not asked, so its availability is not the
reason. Cancelling the stage of `enforceAsync`, or interrupting the thread that waits in
`enforce`, cancels the loader's stage too.

The enforcer calls `loadAsync`, whose default calls `load` on the thread that enforces. A load that
blocks cannot be stopped at the timeout, so bound its own waits, such as a query timeout. A
reactive application implements `loadAsync`, or creates the loader with
`ResourcePropertyLoader.async(...)`, so that it holds no thread while it waits, and returns a new
stage for every call, since the enforcer may cancel it. In `enforceAsync`, the call to the PDP
then starts on the thread that completes the loader's stage, such as an event loop of a reactive
database driver, so the credential provider must not block there either; and a request whose loader
timed out completes on the shared timer thread of `CompletableFuture`.

## Context

Nothing is added to the context by default, so neither personal data such as the client IP nor
members that could collide with resource properties are sent unasked. The context holds the members
of the `PermissionSpec` and the route override. Values that describe the resource belong in its
properties instead, where PDPs that do not look up resource attributes, such as Cerbos, evaluate
them.
