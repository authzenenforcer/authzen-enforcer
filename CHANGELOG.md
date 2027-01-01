# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, a minor release may change
the API.

## [Unreleased]

## [0.9.0] - 2027-01-01

### Added

- `RouteOverrides.getEntries()` lists the entries, and `RouteOverrides.Entry.appliesTo(method,
  routePattern)` tells whether an entry is used for a route, so that a framework integration can
  report entries that match no route
  ([#228](https://github.com/authzenenforcer/authzen-enforcer/issues/228)).
- Spring Boot starter: `authzen.enforcer.routes` sets the action, resource, subject type and context
  of single routes in the configuration, with path variables such as `"{id}"` as values. The
  application does not start with an entry that is invalid or applies to no enforced route. Entries
  of a `RouteOverrides` bean without effect are logged as warnings
  ([#178](https://github.com/authzenenforcer/authzen-enforcer/issues/178)).

### Changed

- `RouteOverrides`: a resource id, or a string in the resource properties or the context, that is
  exactly one path variable of the route, such as `"{id}"`, now stands for its value in the request.
  Before, the PDP was asked about the text `{id}` itself. `route(...)` throws an
  `IllegalArgumentException` for a variable that the route does not have or has more than once, for one
  combined with other text, and for one as the action or a type
  ([#231](https://github.com/authzenenforcer/authzen-enforcer/issues/231)).
- Spring Boot starter: values of a `RouteOverrides` bean that make a collection look like a single
  resource, or let callers choose the collection, are logged as warnings at startup, as those of
  `@CheckPermission` and `authzen.enforcer.routes` are.

## [0.8.1] - 2026-12-29

### Added

- `Enforcer` logs each evaluation that the PDP decided at debug level, with the outcome, the action
  name and the resource type, so that a deny of the PDP can be told from a refusal elsewhere in the
  application ([#211](https://github.com/authzenenforcer/authzen-enforcer/issues/211)).

### Security

- `RouteOverrides` for `GET` now also apply to `HEAD` requests, which frameworks serve with the `GET`
  handler. Before, the PDP was asked about the inferred action and resource for `HEAD`. An action set
  for `GET` therefore also enforces `HEAD` where the action mapper exempts `HEAD`. Values for `HEAD`
  still win
  ([GHSA-rcwr-8c27-x77p](https://github.com/authzenenforcer/authzen-enforcer/security/advisories/GHSA-rcwr-8c27-x77p)).

## [0.8.0] - 2026-12-25

### Added

- `RequestInferrer.preview(method, routePattern, spec)` and `Enforcer.preview(...)` tell, before any
  request arrives, what requests to a route will be inferred to: let through without asking the PDP
  (`NOT_ENFORCED`), refused with a reason, or the action and the resource that the PDP is asked
  about, with path variables as placeholders such as `{id}`. `check(...)` returns the reason of the
  preview ([#203](https://github.com/authzenenforcer/authzen-enforcer/issues/203)).

### Changed

- The Spring Boot starter's startup check warns about each protected route and method that the
  action mapper exempts, whose requests are let through without asking the PDP. It also checks `HEAD`
  for a `GET` mapping, which Spring serves with it
  ([#203](https://github.com/authzenenforcer/authzen-enforcer/issues/203)).
- The startup check also reports a route whose shape the action mapper has no action for, such as a
  collection when only the single-resource action is mapped; its requests were already refused
  ([#203](https://github.com/authzenenforcer/authzen-enforcer/issues/203)).

## [0.7.0] - 2026-12-24

### Added

- `Enforcer.enforce(PermissionRequest)` and `enforceAsync(PermissionRequest)` decide about a
  permission check without a route: a resource and one or more actions, all of which must be
  permitted. The subject, the policy, the warnings and the listener event work as for a route.
  Several actions are sent as one Access Evaluations request with `deny_on_first_deny`
  ([#195](https://github.com/authzenenforcer/authzen-enforcer/issues/195)).
- `EnforcementCompleted.getKind()` tells a request to a route from a permission check, whose method
  and route pattern are empty ([#195](https://github.com/authzenenforcer/authzen-enforcer/issues/195)).

## [0.6.3] - 2026-12-21

### Fixed

- A handler that the application maps to `OPTIONS` is enforced. `ActionMapper.defaults()` exempted
  `OPTIONS` as a CORS preflight, so such a handler, with `@CheckPermission` or under `enforce-all`,
  ran without asking the PDP. The framework integrations already leave a CORS preflight and the
  framework's own `OPTIONS` response out, so no method is exempt by default now: an `OPTIONS` request
  without an explicit action is refused like any method without an action, and the startup check
  warns about such a handler. `ActionMapper.builder().notEnforced("OPTIONS")` restores the old
  behavior. This changes behavior: such handlers answer 403 unless they set an action
  ([#189](https://github.com/authzenenforcer/authzen-enforcer/issues/189)).
- A route pattern that repeats a variable name, such as `/docs/{id}/comments/{id}`, is refused like
  other routes that cannot be inferred safely, at request time and by the startup check. A framework
  that accepts such a pattern keeps one value for the name, so the parent sent to the PDP took the
  value of another segment. Spring MVC and WebFlux reject such mappings at startup; Quarkus REST
  accepts them and keeps the last value
  ([#190](https://github.com/authzenenforcer/authzen-enforcer/issues/190)).

- The `User-Agent` header carries the version of core in a shaded jar or an uber-jar too. The
  version came from the manifest of the jar the classes were loaded from; when they are merged into
  one jar with the application, that manifest is the application's, so the header sent the
  application's version (a Quarkus uber-jar does this by default), or none. Core now reads its
  version from a resource that the build fills in, and sends none if it cannot read it
  ([#183](https://github.com/authzenenforcer/authzen-enforcer/issues/183)).
- The Spring Boot starter's servlet DPoP token client no longer calls
  `RestClient.Builder.defaultStatusHandler(ResponseErrorHandler)`, which Spring Framework 7.1
  (Spring Boot 4.2) deprecates for removal. It registers Spring Security's handler of token error
  responses through `defaultStatusHandler(Predicate, ErrorHandler)`, which Spring Boot 4.0 has too,
  so token errors end as they do with Spring Security's own client. `Observation.Scope.reset()`,
  deprecated in Micrometer 1.18, stays on purpose: up to Micrometer 1.17 (Spring Boot 4.0 and 4.1)
  it ends the request's trace context on the thread when a handler fails while the observation scope
  closes, which `close()` does not
  ([#187](https://github.com/authzenenforcer/authzen-enforcer/issues/187)).

### Changed

- `THREAT-MODEL.md` counts `.mvn/**` as build and release code: `.mvn/maven.config` passes options to
  every Maven run of the CI and of the release job, so a change to it reaches the build that signs and
  publishes ([#181](https://github.com/authzenenforcer/authzen-enforcer/issues/181)).

## [0.6.2] - 2026-12-14

### Added

- `docs/pdps/keycloak.md` describes setting up the PEP's client: client authentication, service
  account and Authorization with the policies on that client, a Spring Boot client registration, an
  audience that keeps the PEP's token off the application's API, *Require DPoP bound tokens*
  (checked against Keycloak 26.8.2), the token lifetime and secret rotation
  ([#160](https://github.com/authzenenforcer/authzen-enforcer/issues/160)).
- `THREAT-MODEL.md` states who can attack the SDK and through which code, the properties that must
  hold with the code that enforces each, and the defects that security reviews should and should not
  report ([#163](https://github.com/authzenenforcer/authzen-enforcer/issues/163),
  [#170](https://github.com/authzenenforcer/authzen-enforcer/issues/170),
  [#173](https://github.com/authzenenforcer/authzen-enforcer/issues/173)).
- `docs/pdps/janssen.md` describes Janssen Auth Server as the PDP, checked by hand against its
  nightly image of 2026-12-06: connecting with a token that carries the `access_evaluation` scope,
  decisions from an Access Evaluation script, and the behavior seen, including a short-circuit
  reason that reaches later responses, fixed in Janssen's `main` after 2.6.1
  ([#156](https://github.com/authzenenforcer/authzen-enforcer/issues/156),
  [#158](https://github.com/authzenenforcer/authzen-enforcer/issues/158)).

### Fixed

- The `toString()` of `Resource`, `Action` and `Subject`, the searched types of the search requests
  and the property names in model descriptions escape control characters and shorten long values,
  as `PdpMetadata` does: in search results the PDP chooses these strings, and they could forge log
  lines ([#165](https://github.com/authzenenforcer/authzen-enforcer/issues/165)).
- When an inference component throws, the enforcer logs only the types of the exception and its
  causes at debug level too, as `docs/enforcement.md` states for failed requests; the message may
  hold claim values ([#165](https://github.com/authzenenforcer/authzen-enforcer/issues/165)).
- Spring Boot: the servlet token client that the starter builds for DPoP reads at most 256 KiB of a
  token response, as the reactive one does, and fails the token request on a longer one
  ([#166](https://github.com/authzenenforcer/authzen-enforcer/issues/166)).
- `docs/security-model.md` lists the `Authorization: DPoP` and `DPoP` headers that a DPoP credential
  sends ([#163](https://github.com/authzenenforcer/authzen-enforcer/issues/163)).

## [0.6.1] - 2026-12-02

### Fixed

- The Spring Boot starter starts without Spring Security's OAuth 2.0 client, which it declares
  optional. Since 0.3.0, an application without `spring-security-oauth2-client`, for example one
  whose PDP does not authenticate the PEP or one with a `CredentialProvider` bean of its own, failed
  at startup with a `NoClassDefFoundError` for `ClientRegistration`
  ([#144](https://github.com/authzenenforcer/authzen-enforcer/issues/144)).
- What follows a timeout no longer runs on the JDK's shared delay thread, where it could hold up
  timeouts elsewhere in the JVM. After a timed-out exchange or credential wait (since 0.2.0) or
  DPoP proof (since 0.6.0), the caller's code still ran there now and then, when the pool finished
  first. After a resource property loader timed out, the enforcement result always completed
  there, and the result's callbacks ran there too (since 0.6.0)
  ([#146](https://github.com/authzenenforcer/authzen-enforcer/issues/146)).

## [0.6.0] - 2026-12-01

### Added

- Applications define the properties of the resource explicitly: `@CheckPermission(resourceProperties
  = "name=expression")` in the Spring Boot starter, with the same expressions as `context`, and
  `PermissionSpec.builder().resourceProperty(name, value)` in the core, also through
  `RouteOverrides`. The endpoint wins over the route override per property, and each property
  replaces only the inferred one with the same name, so `parent` and `ancestors` stay unless they
  are named. PDPs that decide with the attributes a request carries, such as Cerbos, can so
  evaluate what a resource is
  ([#126](https://github.com/authzenenforcer/authzen-enforcer/issues/126)).
- A `ResourcePropertyLoader` adds properties that only the application's store holds, such as the
  classification of a document, to the resource of every request the PDP is asked about:
  `Enforcer.builder(client).resourcePropertyLoader(loader)` in the core, a bean of the application
  in the Spring Boot starter. Explicit properties win over loaded ones. `LoadedProperties.notFound()`
  denies with `403` as `REFUSED` without asking the PDP, with the answer of a denial, though sooner
  than a denial of the PDP; a loader that fails or does not answer within `resourcePropertyTimeout`
  (`authzen.enforcer.resource.load-timeout`, 5 seconds) fails the request, and a fail-open policy
  never lets it through
  ([#124](https://github.com/authzenenforcer/authzen-enforcer/issues/124)).
- Building blocks for DPoP (RFC 9449): `DpopSigner.of(keyPair)`
  signs with ES256, ES384, RS256 or PS256 (JWS `R || S` form for ECDSA, keys in an HSM supported),
  `SignerDpopProofProvider` creates proofs from a signer, also without `ath` for the token request
  that binds the token to the key, and `DpopProofProvider` lets an application create proofs with
  a DPoP library of its own, synchronously or asynchronously
  ([#130](https://github.com/authzenenforcer/authzen-enforcer/issues/130)).
- The client presents DPoP-bound tokens: `AccessCredential.dpop(token, signer)` or
  `AccessCredential.dpop(token, proofProvider)` sends `Authorization: DPoP <token>` with a new proof
  for every exchange, retries included. It keeps the PDP's `DPoP-Nonce` per origin and repeats a
  request that the PDP answers with `401` and `error="use_dpop_nonce"`, but only for a valid new
  nonce of at most 1024 characters, at most twice and without invalidating the token. A request
  takes at most four exchanges for authentication besides the retries of `maxRetries`. Attempt
  events report such a repetition as `USE_DPOP_NONCE`
  ([#132](https://github.com/authzenenforcer/authzen-enforcer/issues/132)).
- Interop tests with a DPoP-bound PEP token against Keycloak, and DPoP notes in the Keycloak
  page: Keycloak binds the token when the token request carries a proof, checks the proof of every
  AuthZEN request, and refuses the bound token without its proof
  ([#57](https://github.com/authzenenforcer/authzen-enforcer/issues/57)).
- The Spring Boot starter obtains DPoP-bound PEP tokens with `authzen.pdp.client-registration-id`
  when the application defines a `DpopSigner` or a `DpopProofProvider` bean: every token request
  of the servlet OAuth 2.0 client carries a new proof of that bean, repeated once with the
  authorization server's nonce after `400` and `error="use_dpop_nonce"`, and the PDP requests carry
  its proofs too. A token of another type than `DPoP` is refused. Both beans at once, or an
  application's own token response client with such a bean, fail the startup
  ([#136](https://github.com/authzenenforcer/authzen-enforcer/issues/136)).
- The reactive OAuth 2.0 client of the Spring Boot starter obtains DPoP-bound PEP tokens in the
  same way in a WebFlux application, with the proofs of a `DpopProofProvider`'s `proofAsync`, so
  that no thread waits for a signature; it reads the `DPoP` token type, which Spring Security's
  reactive token response reader does not. With DPoP, the servlet token requests use
  `authzen.pdp.connect-timeout` and `authzen.pdp.request-timeout`. `docs/spring-boot.md` describes
  DPoP with the OAuth 2.0 client
  ([#138](https://github.com/authzenenforcer/authzen-enforcer/issues/138)).
- The Cerbos notes describe the scope and the version of Cerbos policies (`cerbos.scope` and
  `cerbos.policyVersion` in the resource or subject properties), for example for policies per
  tenant, and `"cerbos.includeMeta": true` in the context, which returns the policy that decided a
  request; interop tests check them against Cerbos
  ([#140](https://github.com/authzenenforcer/authzen-enforcer/issues/140)).

### Changed

- The repetition with a fresh credential after a `401` no longer starts once the request timeout
  has passed since the first attempt, like retries; the request then fails with the `401`
  ([#132](https://github.com/authzenenforcer/authzen-enforcer/issues/132)).
- `AccessCredential` has a second kind, `AccessCredential.Dpop`, and `AttemptCompleted.Next` a new
  value, `USE_DPOP_NONCE`. Code that handles every kind or value, such as a `switch` over them
  without a default branch, has to handle the new ones
  ([#132](https://github.com/authzenenforcer/authzen-enforcer/issues/132)).

## [0.5.0] - 2026-11-25

### Added

- The Spring Boot starter sends the caller's granted authorities as roles in a subject property,
  for PDPs that evaluate the roles a request carries, such as Cerbos:
  `authzen.enforcer.subject.authorities.property` names the property and
  `authzen.enforcer.subject.authorities.prefix`, such as `ROLE_`, selects the authorities and is
  removed. The `CallerSubjects` bean gives handlers that call the PDP themselves the same subject as
  `@CheckPermission`, roles included. In the core, `RoleMapping` does the mapping for any framework.
  `docs/pdps/cerbos.md` describes Cerbos as the PDP, checked against Cerbos 0.58.0
  ([#94](https://github.com/authzenenforcer/authzen-enforcer/issues/94)).

### Changed

- The spans of `authzen-enforcer-opentelemetry` name the version of the module in their
  instrumentation scope, such as `io.github.authzenenforcer` `0.5.0`, so that a tracing backend can
  tell which release recorded them; before, the scope had no version
  ([#109](https://github.com/authzenenforcer/authzen-enforcer/issues/109)).

## [0.4.0] - 2026-11-24

### Added

- In Spring WebFlux applications, the `ReactiveAuthZenClient` bean calls the PDP from the
  application's own code, such as a handler that filters a list, with `Mono` and `Flux` instead of
  `CompletionStage` and `Flow.Publisher`. A call starts on subscription, on Reactor's bounded
  elastic scheduler, and cancelling the subscription cancels it
  ([#93](https://github.com/authzenenforcer/authzen-enforcer/issues/93)).

### Changed

- The starter's package `io.github.authzenenforcer.spring.internal` is documented as internal, as
  the core's are: its types are not part of the public API and may change between releases. The
  Javadoc of `AccessCredential` says that more kinds of credentials, such as DPoP, will be added
  ([#99](https://github.com/authzenenforcer/authzen-enforcer/issues/99)).
- The documentation says that some PDPs, such as Cerbos with its query plan, can filter a list
  with a condition for the application's query, on their native API next to the starter, and why
  the AuthZEN Search APIs do not replace it
  ([#95](https://github.com/authzenenforcer/authzen-enforcer/issues/95)).

### Fixed

- In Spring WebFlux, the application's own calls to the PDP can join the trace of the request:
  those made with `ReactiveAuthZenClient` start with the request's observation in scope, as the
  starter's enforcement does since 0.3.1. Calls with the `AuthZenClient` bean's asynchronous
  methods still start a trace of their own unless `spring.reactor.context-propagation=auto` is
  set, which the documentation now says ([#93](https://github.com/authzenenforcer/authzen-enforcer/issues/93)).

## [0.3.1] - 2026-11-23

### Fixed

- In Spring WebFlux, the span of a call to the PDP joins the trace of the request, and the
  `traceparent` sent to the PDP carries that trace. The call started from the thread, which has no
  observation in WebFlux, so it became the root of a new trace unless
  `spring.reactor.context-propagation=auto` was set. The starter now opens the scope of the
  request's observation from the Reactor Context while the call starts, with
  `micrometer-observation` on the class path ([#87](https://github.com/authzenenforcer/authzen-enforcer/issues/87)).

## [0.3.0] - 2026-11-19

### Added

- Every published module comes with a CycloneDX SBOM on Maven Central
  (`<artifact>-<version>-cyclonedx.json` and `.xml`), and the GitHub Release carries a signed
  aggregate SBOM of all published modules ([#61](https://github.com/authzenenforcer/authzen-enforcer/issues/61)).
- `authzen.enforcer.resource.collection-type` sets the resource type of collection routes in the
  Spring Boot starter, `collection` by default, without replacing the `ResourceInferrer` bean; a
  blank value, surrounding whitespace or a control character fails the startup ([#58](https://github.com/authzenenforcer/authzen-enforcer/issues/58)).
- The Spring Boot starter configures Micrometer metrics and OpenTelemetry traces when
  `authzen-enforcer-micrometer` or `authzen-enforcer-opentelemetry` is present with a
  `MeterRegistry` or `OpenTelemetry` bean, and, with `management.health.authzen.enabled=true`, a
  health indicator that is `DOWN` while calls deny at once, without contacting the PDP per probe.
  `authzen.metrics.*` and `authzen.tracing.*` turn them off or choose the opt-in tags and
  attributes; beans of the application replace the defaults. A `PepTracer` bean is the client's
  tracer ([#56](https://github.com/authzenenforcer/authzen-enforcer/issues/56)).
- `AuthZenClient.status()` returns the state of the circuit breakers and the last metadata
  refresh, without contacting the PDP.
- In Spring WebFlux applications, `authzen.pdp.client-registration-id` obtains the PEP's token with
  Spring Security's reactive OAuth 2.0 client, with the same caching, single renewal and handling
  of `401` as the servlet one. No thread waits for the token request, and one that takes longer
  than the request timeout is cancelled. A `ReactiveOAuth2AccessTokenResponseClient` bean of the
  application obtains the token, if there is one. Where Spring Boot creates both clients, the
  servlet one is used ([#76](https://github.com/authzenenforcer/authzen-enforcer/issues/76)).
- The Spring Boot starter enforces `@CheckPermission` in Spring WebFlux applications, with the same
  annotations, properties, inference and startup checks as in Spring MVC. A handler adapter ordered
  first decides after the request is mapped and before the handler's arguments are resolved. Every
  decision starts on Reactor's bounded elastic scheduler, so that a blocking credential provider or
  listener cannot stall the event loop, and cancelling the request cancels the call to the PDP.
  Claims come from the reactive security context; `ReactiveClaimsExtractor` and
  `ReactiveEnforcementResultHandler` beans replace the defaults. `#request.parameter` reads the
  fields of a form body with those of the query, as in Spring MVC; the form is read before the
  decision only for handlers whose expressions read parameters. A handler adapter of the application that would run
  handler methods before enforcement is logged as a warning at startup
  ([#54](https://github.com/authzenenforcer/authzen-enforcer/issues/54)).
- The Spring Boot starter obtains the PEP's token with Spring Security's OAuth 2.0 client when
  `authzen.pdp.client-registration-id` names a registration with the client credentials grant.
  The token is cached until shortly before it expires, a single request renews it, and it is
  dropped when the PDP answers `401`. A token request that takes longer than the request timeout
  fails the requests waiting for it, and the next request starts another one. An `OAuth2AccessTokenResponseClient` bean of the application
  obtains it, if there is one. A registration that is missing, uses another grant or lacks Spring
  Security's OAuth 2.0 client fails the startup; a `CredentialProvider` bean of the application
  takes precedence, with a warning
  ([#55](https://github.com/authzenenforcer/authzen-enforcer/issues/55)).

### Fixed

- The Spring Boot starter refuses a request whose values data binding would take from another
  source than the PDP saw, for handlers with a `@ModelAttribute` (also with `binding = false`) or
  otherwise bound argument, and for handlers of controllers whose `@ModelAttribute` methods or
  controller advice bind one: a parameter or multipart part named like a path variable of the
  route, as in `PUT /documents/{id}?id=8`, or like a bound argument, which Spring MVC creates the
  argument from, and a parameter or header that an expression reads while data binding could fill
  the same name from another parameter, a path variable or a header. The handler acted on the
  other value after the PDP was asked about the path variable or the expression's value. In Spring
  WebFlux, the form and the parts of a request to such a handler are read before the decision
  ([#73](https://github.com/authzenenforcer/authzen-enforcer/issues/73)).
- A header that an expression reads and the request repeats refuses the request, as a repeated
  parameter does: `@RequestHeader` and data binding give the handler all its values, while the
  expression read the first.
- `#request.parameter` refuses a request whose parameter has more than one value, repeated or both
  in the query and in the form. The expression read the first value, while a handler could act on
  another: Spring MVC joins the values for a `String` argument, and Spring WebFlux's form data and
  data binding prefer the body. An expression that reads a parameter of a multipart request
  refuses it, in both stacks: a part with a file name is no parameter, yet `@RequestPart` reads it
  by name.
- The documentation says that a `list` decision on a collection does not filter what the handler
  returns, and how an application filters a list with batch evaluations; a batch without items is
  a single evaluation of its defaults.
- The Spring Boot starter no longer warns about a route shaped like a collection whose handler
  names a single resource with an explicit `action`, an explicit `resourceType` and a `resourceId`
  from the request, such as `GET /documents/{id}/download` with `action = "read"`,
  `resourceType = "document"` and `resourceId = "#id"`.
- The documentation says which subject profile to use with Keycloak as the PDP: the default one.
  The Keycloak profile is meant for Keycloak as the identity provider and another PDP; Keycloak as
  the PDP denies the service accounts it sends as type `client`, and its `groups` property can
  break group policies ([#65](https://github.com/authzenenforcer/authzen-enforcer/issues/65),
  [#66](https://github.com/authzenenforcer/authzen-enforcer/issues/66)).

## [0.2.0] - 2026-11-12

### Added

- `authzen-enforcer-spring-boot-starter` for Spring Boot 4, a preview for Spring MVC (WebFlux, an
  adapter for Spring Security's OAuth 2.0 client and the auto-configuration of metrics follow). It
  configures an `AuthZenClient` and an `Enforcer` from `authzen.*` properties; only
  `authzen.pdp.url` is required, and beans of the application replace the defaults. A handler
  interceptor enforces Spring MVC handlers annotated with `@CheckPermission`, or all of them with
  `authzen.enforcer.enforce-all`, except `@SkipPermissionCheck` handlers and excluded route
  patterns. `resourceId` and `context` take SpEL expressions that may read only path variables, a
  view of the request without its credentials and the caller's claims; anything else fails the
  startup. The subject comes from the Spring Security `Authentication` (JWT claims, token or login
  attributes), or from a `ClaimsExtractor` bean. Denials go through Spring Security's exception
  handling (`401` with its challenge, `403`), or are sent as a status without it; an
  `EnforcementResultHandler` bean replaces that. Invalid annotations fail the startup; routes that
  cannot be inferred, and annotations that nothing enforces (beans that are not controllers,
  applications without Spring MVC), are logged as warnings. The PEP authenticates to the PDP with a
  `CredentialProvider` bean; callers' tokens are not forwarded.
- `EnforcementResult.refused(String)` for framework integrations that refuse a request
  themselves, for example when an expression of the endpoint fails.
- `Enforcer`: decides whether an HTTP request may proceed, synchronously or with a cancellable
  `enforceAsync(...)`. It infers the evaluation request, asks the PDP and returns an
  `EnforcementResult` with the outcome (`PERMITTED`, `DENIED`, `NOT_ENFORCED`, `UNAUTHENTICATED`,
  `REFUSED`, `FAILED`, `FAILED_OPEN`) and the HTTP status to answer with (401, 403, or 503 by
  choice). It never throws for a request it cannot decide. `EnforcementPolicy` sets the status for
  requests without a decision and an application-wide fail-open, which only covers an unavailable
  PDP (`PdpCommunicationException`) and is logged and reported.
- `Enforcer` logs a warning, at most once a minute, when a request is denied because no decision
  could be obtained (`FAILED`), with the type and message of the failure and the types of its causes,
  so that a PEP that cannot reach or authenticate to the PDP does not deny every request silently.
- `PepListener.onEnforcementCompleted(...)` with the `EnforcementCompleted` event, and the
  `authzen.enforcements` timer in Micrometer, tagged by outcome.
- `EnforcerMetrics` in Micrometer: the `authzen.enforcer.listener.dropped` counter of the
  enforcement events each listener of an `Enforcer` did not get.
- Enforcement inference (`io.github.authzenenforcer.core.enforce`): `RequestInferrer` turns an
  HTTP request, described by method, route pattern, path variables and the caller's claims, into an
  evaluation request. It infers the action from the method, the resource from the route pattern
  and the subject from the claims, with a Keycloak profile. Explicit values of the endpoint win
  over `RouteOverrides`, which win over inference, and each replaces only its own part: an explicit
  resource type replaces the type, also of a collection, and the action is still inferred. Routes it cannot infer from safely, and invalid
  path variables, are denied without asking the PDP, and `check(...)` reports such routes at
  startup.
- Asynchronous credential providers: `CredentialProvider.getCredentialAsync()` and
  `CredentialProvider.async(...)`, so that a token source returning a `CompletionStage` does not
  block a thread.
- Cancellation: cancelling the stage of an `...Async` method, or the future its
  `toCompletableFuture()` returns, aborts the HTTP exchange in progress, and no retry or credential
  wait starts afterwards. Reactor's `Mono.fromCompletionStage` and Mutiny's
  `Uni.createFrom().completionStage` cancel it when their subscriber cancels, for example after a
  timeout. An interrupted blocking call and a cancelled search subscription stop the same way.
- `Outcome.CANCELLED` for calls their caller cancelled, also as the `outcome` tag in Micrometer
  and the `authzen.outcome` attribute in OpenTelemetry.

### Changed

- The failure of a timed-out exchange or credential wait is no longer completed on the JDK's
  shared delay thread, so code that follows it cannot hold up timeouts elsewhere in the JVM.
- The request timeout now also covers supplying the credential. A request whose credential does not
  arrive within it fails without being sent.

### Fixed

- Cancelling the stage of an `...Async` method threw `UnsupportedOperationException`, which
  Reactor reported through `onErrorDropped`, and the call went on. The stage can now be cancelled;
  its holder still cannot complete it.

## [0.1.0] - 2026-11-07

First release.

### Added

- `authzen-enforcer-core`, a PDP client for the OpenID AuthZEN Authorization API 1.0 that runs on
  Java 17 or newer and depends on the JDK only:
  - Access Evaluation and Access Evaluations (batch) APIs, with all three evaluation semantics.
  - Subject, Resource and Action Search APIs, page by page or over all pages as a lazy `Stream` or
    a `Flow.Publisher`, with page and result limits.
  - Synchronous calls and asynchronous calls returning a `CompletionStage`.
  - Endpoint discovery from `/.well-known/authzen-configuration`, cached according to the caching
    headers within configurable bounds, with stale use while the PDP cannot be reached and the
    default paths when the PDP publishes no metadata.
  - Bearer credentials from a `CredentialProvider`, refreshed once after a `401`.
  - Retries of transient failures with jittered backoff and `Retry-After`, and circuit breakers
    for discovery and for the Authorization API.
  - Fail-closed behavior: any failure to obtain a decision throws an `AuthZenException`.
  - `PepListener` events for calls, attempts, breaker transitions and metadata refreshes, with
    personal data masked by default, and the `PepTracer` SPI for distributed tracing.
  - A built-in JSON codec, replaceable through `JsonCodec`.
- `authzen-enforcer-micrometer`, which records the client's events as Micrometer meters.
- `authzen-enforcer-opentelemetry`, which records calls and HTTP exchanges as OpenTelemetry spans
  and propagates the W3C trace context to the PDP.
- `authzen-enforcer-bom` for aligning the versions of the modules.

[Unreleased]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.6.3...v0.7.0
[0.6.3]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/authzenenforcer/authzen-enforcer/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/authzenenforcer/authzen-enforcer/releases/tag/v0.1.0
