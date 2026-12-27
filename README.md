<p align="center"><img src="docs/assets/authzen-enforcer-logo.svg" alt="" width="128"></p>

<h1 align="center">authzen-enforcer</h1>

[![CI](https://github.com/authzenenforcer/authzen-enforcer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/authzenenforcer/authzen-enforcer/actions/workflows/ci.yml)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.authzenenforcer/authzen-enforcer-core)](https://central.sonatype.com/artifact/io.github.authzenenforcer/authzen-enforcer-core)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=authzenenforcer_authzen-enforcer&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=authzenenforcer_authzen-enforcer)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=authzenenforcer_authzen-enforcer&metric=coverage)](https://sonarcloud.io/summary/new_code?id=authzenenforcer_authzen-enforcer)
[![Reliability Rating](https://sonarcloud.io/api/project_badges/measure?project=authzenenforcer_authzen-enforcer&metric=reliability_rating)](https://sonarcloud.io/summary/new_code?id=authzenenforcer_authzen-enforcer)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=authzenenforcer_authzen-enforcer&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=authzenenforcer_authzen-enforcer)
[![Maintainability Rating](https://sonarcloud.io/api/project_badges/measure?project=authzenenforcer_authzen-enforcer&metric=sqale_rating)](https://sonarcloud.io/summary/new_code?id=authzenenforcer_authzen-enforcer)

A Java SDK that acts as a **Policy Enforcement Point (PEP)** for the
[OpenID AuthZEN Authorization API](https://openid.net/wg/authzen/). It sends AuthZEN-compliant
requests to a Policy Decision Point (PDP) and returns the decision to your application.

It implements the
[Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html) Final
Specification (January 2026): Access Evaluation, Access Evaluations, the Subject, Resource and
Action Search APIs, and PDP metadata discovery. Every change is tested in CI against real PDPs,
Keycloak, Cerbos and Open Policy Agent (OPA) with the community plugin
[opa-authzen-plugin](https://github.com/dyokto/opa-authzen-plugin), in
[`authzen-enforcer-interop-tests`](authzen-enforcer-interop-tests): the Access Evaluation and Access
Evaluations APIs and discovery, and with OPA also the Search APIs, which the other two do not offer.

> **Status:** early development. Releases before 1.0 may change the API; see the
> [changelog](CHANGELOG.md).
>
> This is an independent project. It is not affiliated with or endorsed by the OpenID Foundation.

## Goals

- **Zero runtime dependencies** in the core module. It runs on Java 17+ and uses only the JDK.
- **Minimal configuration.** You provide the PDP URL and a credential. Endpoints are discovered
  from `/.well-known/authzen-configuration`.
- **Full AuthZEN API surface:** Access Evaluation, Access Evaluations (batch), and the Subject,
  Resource and Action Search APIs.
- **Bearer and DPoP (RFC 9449)** authentication towards the PDP. The SDK never contacts an
  authorization server. You supply the token, plus the signing key for DPoP.
- **Fail-closed by default.** Any error results in a deny.
- **Framework integrations:** a Spring Boot starter (a preview for Spring MVC and WebFlux) and a
  [Quarkus extension](#quarkus) (experimental, in the Quarkiverse). Both can infer the action and
  the resource from the HTTP method and the route. Without them, the client is used directly from
  application code.

## Quick start

The core module supports the Access Evaluation, Access Evaluations and Search APIs with Bearer
authentication and metadata discovery.

```xml
<dependency>
    <groupId>io.github.authzenenforcer</groupId>
    <artifactId>authzen-enforcer-core</artifactId>
    <version>0.8.0</version>
</dependency>
```

```java
AuthZenClient client = AuthZenClient.builder()
        .pdpUrl("https://pdp.example.com")
        .credentials(CredentialProvider.bearer(tokenSource::currentToken))
        .build();

EvaluationResponse response = client.evaluate(EvaluationRequest.of(
        Subject.of("user", "alice"),
        Action.of("read"),
        Resource.of("document", "123")));

if (response.getDecision()) {
    // allowed
}
```

A deny is a regular response with `getDecision()` returning `false`. If no decision can be
obtained, for example because the PDP is unreachable, `evaluate` throws an `AuthZenException`.
Treat it as a deny.

## Documentation

- [Getting started](docs/getting-started.md)
- [Evaluations](docs/evaluations.md), single and batch
- [Search](docs/search.md), including pagination
- [Credentials](docs/credentials.md)
- [Endpoints and discovery](docs/endpoints-and-discovery.md)
- [Resilience](docs/resilience.md): timeouts, retries and circuit breakers
- [Observability](docs/observability.md): listeners, Micrometer and OpenTelemetry
- [Security model](docs/security-model.md)
- [Enforcement](docs/enforcement.md): from an HTTP request to a decision
- [Spring Boot](docs/spring-boot.md): the starter and `@CheckPermission` in Spring MVC and WebFlux
- [Quarkus](https://docs.quarkiverse.io/quarkus-authzen-enforcer/dev/): the extension's documentation, in the Quarkiverse
- PDP notes: [Keycloak](docs/pdps/keycloak.md), [Cerbos](docs/pdps/cerbos.md), [Janssen](docs/pdps/janssen.md), [OPA](docs/pdps/opa.md)
- [Examples](https://github.com/authzenenforcer/authzen-enforcer-examples): plain Java, Spring MVC, Spring WebFlux and Quarkus, with Keycloak or Cerbos as the PDP

## Spring Boot

The starter asks the PDP before every Spring MVC or WebFlux handler annotated with `@CheckPermission`. What
the annotation does not give is inferred from the request:

```xml
<dependency>
    <groupId>io.github.authzenenforcer</groupId>
    <artifactId>authzen-enforcer-spring-boot-starter</artifactId>
    <version>0.8.0</version>
</dependency>
```

```yaml
authzen:
  pdp:
    url: https://pdp.example.com
```

```java
@CheckPermission                     // action = "read", resource = {type: "documents", id: <id>}
@GetMapping("/documents/{id}")
public Document getDocument(@PathVariable String id) { ... }
```

The subject comes from the caller's Spring Security authentication. The starter is a preview: it
supports Spring MVC and Spring WebFlux on Spring Boot 4, obtains the PEP's token with Spring
Security's OAuth 2.0 client, and configures metrics, traces and an opt-in health indicator. See
[Spring Boot](docs/spring-boot.md).

## Quarkus

The Quarkus extension is developed in the Quarkiverse, in
[quarkus-authzen-enforcer](https://github.com/quarkiverse/quarkus-authzen-enforcer), and builds on the
core module. It needs Java 21 and Quarkus 4:

```xml
<dependency>
    <groupId>io.quarkiverse.authzenenforcer</groupId>
    <artifactId>quarkus-authzen-enforcer</artifactId>
    <version>0.1.0</version>
</dependency>
```

It connects the PDP to Quarkus Security: `@AuthorizationPolicy(name = "authzen")` asks the PDP before
a Jakarta REST resource method, and the PDP can also answer the checks of `@PermissionsAllowed`. The
extension is experimental; see its [documentation](https://docs.quarkiverse.io/quarkus-authzen-enforcer/dev/)
and the example application [quarkus-rest](https://github.com/authzenenforcer/authzen-enforcer-examples/tree/main/quarkus-rest).

## Modules

| Artifact | Java | Status | Description | Examples |
|---|---|---|---|---|
| `authzen-enforcer-core` | 17+ | Available | PDP client, model, Bearer and DPoP, enforcement of HTTP requests. No dependencies. | [plain-java](https://github.com/authzenenforcer/authzen-enforcer-examples/tree/main/plain-java) |
| `authzen-enforcer-spring-boot-starter` | 17+ | Preview | Spring Boot 4 auto-configuration and `@CheckPermission` for Spring MVC and Spring WebFlux | [spring-boot-mvc](https://github.com/authzenenforcer/authzen-enforcer-examples/tree/main/spring-boot-mvc), [spring-boot-webflux](https://github.com/authzenenforcer/authzen-enforcer-examples/tree/main/spring-boot-webflux), [spring-boot-cerbos](https://github.com/authzenenforcer/authzen-enforcer-examples/tree/main/spring-boot-cerbos) |
| `authzen-enforcer-micrometer` | 17+ | Available | Micrometer metrics for the client | [plain-java](https://github.com/authzenenforcer/authzen-enforcer-examples/blob/main/plain-java/README.md#metrics), [spring-boot-mvc](https://github.com/authzenenforcer/authzen-enforcer-examples/blob/main/spring-boot-mvc/README.md#metrics-and-health), [spring-boot-webflux](https://github.com/authzenenforcer/authzen-enforcer-examples/blob/main/spring-boot-webflux/README.md#metrics-and-health) |
| `authzen-enforcer-opentelemetry` | 17+ | Available | OpenTelemetry tracing for the client | [plain-java](https://github.com/authzenenforcer/authzen-enforcer-examples/blob/main/plain-java/README.md#tracing), [spring-boot-mvc](https://github.com/authzenenforcer/authzen-enforcer-examples/blob/main/spring-boot-mvc/README.md#tracing), [spring-boot-webflux](https://github.com/authzenenforcer/authzen-enforcer-examples/blob/main/spring-boot-webflux/README.md#tracing) |
| `authzen-enforcer-bom` | – | Available | Version alignment | – |

Group ID: `io.github.authzenenforcer`

The [Quarkus extension](#quarkus) is a separate project with its own group ID and releases; the BOM
does not include it.

The examples in [authzen-enforcer-examples](https://github.com/authzenenforcer/authzen-enforcer-examples) run against Keycloak or Cerbos in a
container; plain-java uses Keycloak only. They move to every release of authzen-enforcer, except for
quarkus-rest, which follows the releases of the Quarkus extension.

Each module is published with a CycloneDX SBOM beside its jar on Maven Central, from 0.3.0 on, as
`<artifact>-<version>-cyclonedx.json` and `.xml`, signed like the other files. The SBOM of
`authzen-enforcer-core` lists no components, since it has no runtime dependencies. The GitHub
Release of each version carries an aggregate SBOM of all published modules, with a `.asc`
signature by the same key.

## License

[Apache License 2.0](LICENSE)
