# Threat model: authzen-enforcer
<!-- threat-model-format: 1 -->

## System
authzen-enforcer is a Java library that acts as the Policy Enforcement Point (PEP) of the OpenID AuthZEN
Authorization API 1.0: it sends access requests to a configured Policy Decision Point (PDP) and returns its
decisions. It ships as Maven artifacts: `authzen-enforcer-core` (Java 17, no runtime dependencies), a Spring Boot
starter that enforces `@CheckPermission` in Spring MVC and WebFlux, and Micrometer and OpenTelemetry modules.
Applications embed it; the application owner operates it. Tests, `authzen-enforcer-interop-tests`, `docs/` and the
BOM do not ship code.

## Principals
- P1 End user of the protected application: any HTTP client, authenticated or not. Controls: the method, path,
  path variables, query, headers and body of requests to the application, and the claims of tokens that their
  issuer gave them. In the core API this data reaches the library through `RequestDescription`, path variables,
  token claims, the claims of a `PermissionRequest`, and the ids, properties and context that the application
  copies into a request. Trusted for: nothing.
- P2 The PDP and the hosts its metadata names. Controls: HTTP status, headers (`X-Request-ID`, `Cache-Control`,
  `Expires`, `Date`, `Age`, `WWW-Authenticate`, `DPoP-Nonce`) and bodies of metadata, evaluation and search
  responses. Trusted for: the decision of a valid response. Not trusted for the size, structure or consistency of
  a response, or for endpoints beyond what the metadata checks (I5) allow.
- P3 The authorization server that issues the PEP's own token through the starter's OAuth 2.0 client adapter.
  Controls: token responses, error bodies, `DPoP-Nonce`. Trusted for: issuing the PEP token.
- P4 The application owner: sets the PDP URL, the credential provider, the DPoP signer or key, annotations and
  SpEL expressions, properties, JSON codec, executors and listeners. Trusted.
- P5 Contributors and dependency publishers: pull requests, Dependabot updates. Trusted after a maintainer reviews
  and merges.

Deployment facts: the protected application may be exposed to the internet. The PDP may be operated by
another team or a vendor. The library has no notion of tenants; one client talks to one PDP.

## Assets
- A1 Access decisions: a protected operation runs only after a permit of the PDP.
- A2 The PEP's credentials: access token, DPoP private key, DPoP proofs.
- A3 Personal data of users in subjects, properties and context, and in logs, metrics, spans and listener events.
- A4 Availability of the application: memory, threads, request latency.
- A5 Integrity of the released artifacts and of the signing and publishing credentials.

## Wanted
- W1 A request reaches a protected handler without a PDP permit: through an error path, an inference ambiguity,
  a method spelling, path normalization, an async or error dispatch, or a data-binding source the decision did not
  read. Where: S3, S4. Why: defeats A1.
- W2 A permit is taken from a response that is invalid, belongs to another request, or comes from an endpoint or
  PDP the client must not trust. Where: S1. Why: defeats A1.
- W3 A PEP credential, DPoP key or proof is logged, put in an event, metric or span, sent to a host that neither
  the configured PDP URL nor its verified metadata names, sent over plain HTTP to an https PDP, or made
  replayable. Where: S1, S2, S4, S5. Why: A2.
- W4 Personal data leaves its masked or opt-in scope. Where: S1, S3, S4, S5. Why: A3.
- W5 One PDP or authorization server response, or a bounded number of user requests, causes unbounded memory,
  threads or metric series, or a wait past the configured timeouts. Where: S1, S2, S4, S5. Why: A4.
- W6 Pull request code reaches release secrets, or an artifact is published unsigned or altered. Where: S6.
  Why: A5.

## Not wanted
- N1 A decision that the PDP returns in a valid response is wrong. Reason: the PDP is trusted for decisions.
  Source: `docs/security-model.md`, "Fail-closed".
- N2 The model accepts values that the AuthZEN specification allows, such as an empty id. Reason: the application
  validates request values. Source: `docs/security-model.md`, "What the application is responsible for".
- N3 A permit for a collection or a search result says nothing about the items in it. Reason: handled by the
  application. Source: `docs/security-model.md`, "Filtering lists".
- N4 The `Enforcer` lets a request through while the PDP is unavailable, when the application configured
  fail-open. Reason: owner's choice, logged and reported. Source: `docs/security-model.md`, `docs/enforcement.md`.
- N5 Resource ids and action names are visible in `toString()` and events. Reason: accepted, not personal data by
  design. Source: `docs/security-model.md`, "Personal data and secrets".
- N6 A secret placed in the PDP URL appears in `url.full` of spans. Reason: the PDP URL must not hold secrets.
  Source: `docs/security-model.md`, "Personal data and secrets".
- N7 The response time of a refusal tells whether a `ResourcePropertyLoader` found the resource. Reason: accepted
  and documented with mitigations for the application. Source: `docs/enforcement.md`, "Properties the request does
  not hold".

## Validation
- V1 A finding names the principal (P1, P2, P3 or P5), the input it controls, and the path to the result: a
  protected handler that runs without a permit, a decision taken from a response the client must reject, a
  credential that reaches a log, event or other host, a bound that is exceeded, or a release secret that pull
  request code reaches.
- V2 An exception from a failure path is fail-closed and not a finding, unless an application path turns it into a
  permit.
- V3 Core findings can be checked with the JDK `HttpServer` fake PDP of the core tests
  (`mvn -q -pl authzen-enforcer-core test -Dtest=<Test>`); starter findings with the MockMvc and WebTestClient
  tests (`mvn -q -pl authzen-enforcer-spring-boot-starter -am verify`).
- V4 A denial of service counts only when one response of P2 or P3, or a bounded number of P1 requests, causes it.

## Surfaces
### S1 PDP responses, metadata and transport
- paths: `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/internal/http/**`,
  `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/internal/client/**`,
  `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/internal/wire/**`,
  `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/internal/json/**`,
  `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/client/**`,
  `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/model/**`
- reached by: P2, P4
- input: status, headers and bodies of metadata, evaluation, evaluations and search responses; the PDP URL and
  endpoints that P4 configures
- invariants:
  - I1 Only `200` is an answer, and `404` only for the metadata request; `401` and `403` throw
    `PdpAuthenticationException`; every other outcome throws. Enforced: `internal/http/PdpTransport` `handle`.
  - I2 A response body is at most 8 MiB and JSON nesting at most 64 levels. Enforced: `internal/http/LimitedBodyHandler`,
    `internal/json/JsonParser` (`DEFAULT_MAX_LENGTH`, `DEFAULT_MAX_DEPTH`).
  - I3 A decision is a JSON boolean; a batch has no more decisions than items, and not fewer under `execute_all`; a
    missing decision is never a permit. Enforced: `internal/wire/WireFormat` `evaluationResponse`,
    `evaluationsResponse`.
  - I4 An echoed `X-Request-ID` equals the value sent. Enforced: `internal/http/PdpTransport` `checkRequestId`.
  - I5 Metadata names the configured PDP exactly; every endpoint is an absolute http(s) URL without user info, query
    or fragment; an https PDP has no http endpoint. Enforced: `internal/client/MetadataVerifier` `verify`,
    `internal/client/Urls` `check`.
  - I6 Redirects are never followed, also with an application-supplied `HttpClient`. Enforced:
    `client/AuthZenClient` `Builder` (`followRedirects`).
- sinks: the decision returned to the application; credentials attached to requests to endpoints from metadata;
  memory held for responses, metadata caches and page walks

### S2 PEP credentials and DPoP
- paths: `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/auth/**`,
  `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/internal/dpop/**`,
  `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/internal/http/DpopNonces.java`,
  `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/internal/http/PdpTransport.java`
- reached by: P2, P4
- input: `401` responses with `WWW-Authenticate` and `DPoP-Nonce`; credentials, keys and proof providers from P4
- invariants:
  - I7 `toString()` of a credential never reveals the secret. Enforced: `auth/AccessCredential` `toString`.
  - I8 Each request gets a new proof with `jti`, `htm`, `htu`, and `ath` and `nonce` when present. Enforced:
    `auth/SignerDpopProofProvider`.
  - I9 ECDSA signatures are converted from DER to the fixed-length JOSE form. Enforced: `internal/dpop/Jose`
    `derToJose`.
  - I10 A DPoP nonce is kept per origin, only in RFC 9449 syntax and at most 1024 characters, for at most 32
    origins. Enforced: `internal/http/DpopNonces` `valid`, `put`.
  - I11 After a `401` the credential is invalidated and the request repeated a bounded number of times. Enforced:
    `internal/http/PdpTransport`.
- sinks: `Authorization` and `DPoP` headers; signing with the PEP's key

### S3 Enforcement inference
- paths: `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/enforce/**`,
  `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/internal/enforce/**`
- reached by: P1, P4
- input: HTTP method, matched route pattern, path variables, token claims; the resource and actions of a
  permission check that the framework integration names; annotations and route overrides of P4
- invariants:
  - I12 For a request to a route, resource type and id come from the matched route pattern and its variables,
    never from the raw URI; a route whose resource cannot be inferred safely is denied without asking the PDP.
    `check` is the reason of `preview`, which runs before any request with placeholder path variables and no
    claims; neither decides a request. Enforced: `enforce/RequestInferrer` `infer`, `check`, `preview`;
    `enforce/ResourceInferrer`.
  - I13 A path variable id that is empty, contains a control character or is longer than `maxIdLength` is refused.
    Enforced: `enforce/ResourceInferrer`.
  - I14 Actions are looked up by method case-insensitively. No method is exempt by default; a configured exempt
    method matches only its exact token, so `options` is enforced and, having no action, denied like any unknown
    method. A handler mapped to `OPTIONS` runs only after a permit, or with an explicit action. Enforced:
    `enforce/ActionMapper` `enforces`, `action`.
  - I30 Every protected route and method that the action mapper exempts is reported at startup: `preview` gives
    `NOT_ENFORCED` for it, and the Spring Boot starter warns about each, including `HEAD` on a `GET` mapping, which
    Spring serves with it. Enforced: `enforce/RequestInferrer` `preview`, starter `internal/ProtectedRoutesCheck`.
  - I31 The values that a route override sets for `GET` also apply to `HEAD`, which frameworks serve with the `GET`
    handler; only values for `HEAD` win over them. Enforced: `enforce/RouteOverrides` `forRoute`,
    `Entry.appliesTo`.
  - I33 A route override takes a value from the request only where it is exactly one path variable of the route,
    and never the action or a type; any other value with such a variable is rejected when it is configured. The
    value is taken as it is, not resolved again, and every path variable of the request is checked as in I13.
    Explicit values of the endpoint are never resolved. Enforced: `enforce/RouteOverrides` `route`,
    `enforce/RequestInferrer` `infer`, `internal/enforce/RouteValues`.
  - I15 An unauthenticated caller is denied without asking the PDP unless an anonymous subject is configured.
    Enforced: `enforce/RequestInferrer` `infer`, `subject`.
  - I16 Fail-open applies only to `PdpCommunicationException`; a resource property loader failure denies.
    Enforced: `enforce/Enforcer`, `enforce/EnforcementPolicy`.
  - I17 Claims such as `email` and `preferred_username` reach the subject only when mapped; a service account is
    recognized only by `client_id`. Enforced: `enforce/SubjectResolver`.
  - I28 A permission check without a route (`PermissionRequest`) gets the same subject, policy and fail-open rule
    as a route (I15, I16, I17). Several actions are one Access Evaluations request with `deny_on_first_deny`; the
    check is permitted only when the PDP permits every requested item, and a response that answers another number
    of items or stops without a deny has no decision. Enforced: `enforce/Enforcer` `check`, `decidedAll`.
- sinks: the evaluation request sent to the PDP; the allow or deny result given to the framework

### S4 Spring Boot starter
- paths: `authzen-enforcer-spring-boot-starter/src/main/**`
- reached by: P1, P3, P4
- input: servlet and reactive requests, SpEL expressions of P4, token responses of P3, `authzen.*` properties
- invariants:
  - I18 The decision is made after the handler is mapped and before arguments are resolved. The body is not read
    for it, except a form (`application/x-www-form-urlencoded`) when an expression reads `#request.parameter`,
    and the form and the multipart parts for a handler that binds data, as data binding would read them: Spring
    WebFlux reads and caches them for the handler, Spring MVC takes them from the container or the multipart
    resolver. Enforced: `internal/PermissionInterceptor` `preHandle`, `internal/PermissionHandlerAdapter` `body`,
    `internal/ServletRequestView` `valueNames`.
  - I19 The route pattern and path variables come from the handler mapping attributes. Enforced:
    `internal/PermissionInterceptor`.
  - I20 Expressions run in a `SimpleEvaluationContext`. Enforced: `internal/Expressions`.
  - I21 A repeated header, a multi-valued parameter, a multipart parameter, or a parameter that data binding would
    read from another source makes the request denied. Enforced: `internal/RequestView`, `internal/DataBinding`.
  - I22 A token response that is not 2xx or has an `error` member is an error even if it carries a token.
    Enforced: `internal/TokenResponseReader` `read` (reactive); the servlet client keeps Spring Security's error
    handling (`internal/DpopTokenRequestInterceptor` `tokenResponseClient`).
  - I32 The values of `authzen.enforcer.routes` lose to the annotation, and are found by the matched route pattern
    only. Every path variable of a request to such a route is checked as in I13. An entry that is invalid, repeats
    another or applies to no enforced route fails the startup, except one that may be on a separate management
    port or in an application without web enforcement, which is logged. Enforced: `internal/ConfiguredRoutes` `of`,
    `forRequest`; `internal/PermissionRequests` `prepare`; `internal/ProtectedRoutesCheck` `checkOverrides`.
- sinks: the handler invocation; the PEP token used for PDP calls

### S5 Observability
- paths: `authzen-enforcer-micrometer/src/main/**`, `authzen-enforcer-opentelemetry/src/main/**`,
  `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/event/**`,
  `authzen-enforcer-core/src/main/java/io/github/authzenenforcer/core/internal/event/**`
- reached by: P2, P1 (through request values), P4
- input: events of calls and attempts, HTTP status, request and response content
- invariants:
  - I23 Listener events mask personal data by default. Enforced: `event/EventContent` `defaults`.
  - I24 Metric tags carry no identifiers, and a status outside 100–599 becomes `invalid`. Enforced:
    `micrometer/MicrometerPepListener`.
  - I25 The listener queue is bounded in events and bytes. Enforced: `internal/event/EventDispatcher`.
  - I29 An enforcement event of kind `PERMISSION` names no permission, since that name is the resource id and can
    come from the request. Enforced: `event/EnforcementCompleted`, `enforce/Enforcer`.
- sinks: logs, meter registries, span exporters

### S6 Build and release
- paths: `pom.xml`, `**/pom.xml`, `.mvn/**`, `.github/**`
- reached by: P5, P4 (maintainers)
- input: pull requests, Dependabot updates, tags
- invariants:
  - I26 Workflows default to `contents: read`; only the job that drafts the GitHub Release of a tag push gets
    `contents: write`. Enforced: `.github/workflows/ci.yml`, `.github/workflows/release.yml` `permissions`.
  - I27 Only a tag push gets the GPG key and the Central token; a dry run signs nothing. The secrets
    belong to the `release` environment, which only `v*` tags deploy to and which waits for a maintainer's
    approval that admins cannot bypass. Enforced: `.github/workflows/release.yml` `environment`, the
    repository's environment settings.
- sinks: Maven Central artifacts, signatures, SBOMs, GitHub Releases

## Global invariants
- G1 Fail-closed: every failure of the client throws an `AuthZenException`, and the `Enforcer` denies. Enforced:
  `internal/http/PdpTransport`, `enforce/Enforcer`.
- G2 Tokens, DPoP proofs and private keys are never logged and never part of a listener event. Enforced:
  `auth/AccessCredential` `toString`; the event types have no header or credential field (`event/**`).
- G3 The `toString()` of the model types masks the subject id and the values of properties and context; names,
  resource ids and action names stay visible (N5). Enforced: `model/Redaction`, used by the model types.
