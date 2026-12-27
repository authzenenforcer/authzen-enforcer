# Contributing to authzen-enforcer

Thank you for your interest in contributing. This document describes how to build the project
and the design rules every change must follow.

Everyone taking part is expected to follow the
[Code of Conduct](https://github.com/authzenenforcer/.github/blob/main/CODE_OF_CONDUCT.md).
Questions are welcome in [Discussions](https://github.com/authzenenforcer/authzen-enforcer/discussions);
issues labelled [good first issue](https://github.com/authzenenforcer/authzen-enforcer/labels/good%20first%20issue)
are a good place to start. Report security vulnerabilities privately, as the
[security policy](https://github.com/authzenenforcer/.github/blob/main/SECURITY.md) describes, never in
a public issue.

## Building

Requirements: JDK 17 or newer and Maven 3.9 or newer. All modules are compiled with
`--release 17`, so a newer JDK still produces Java 17 compatible bytecode and rejects newer APIs.

```bash
mvn verify                          # build and test all modules
mvn -pl authzen-enforcer-core verify  # core module only
```

CI runs the build on JDK 17, 21 and 25. To do the same locally without switching `JAVA_HOME`, use the
`jdk17`, `jdk21` and `jdk25` profiles. They compile and run the tests with that JDK, whatever JDK
runs Maven. The bytecode still targets Java 17.

```bash
mvn -P jdk21 verify
```

The profiles use `maven-toolchains-plugin`, which discovers installed JDKs automatically: from
`~/.m2/toolchains.xml`, `JAVA_HOME`, `JAVAxx_HOME` variables and the usual installation directories.
If several JDKs match, it picks the newest. To use a specific one, point `JAVAxx_HOME` at it, for
example `JAVA17_HOME=/path/to/jdk-17 mvn -P jdk17 verify`. The build fails if no matching JDK is
installed.

### Interop tests

`authzen-enforcer-interop-tests` runs the SDK against real PDPs: Keycloak with its AuthZEN
feature, Cerbos, and OPA with a community plugin that adds AuthZEN. The tests need Docker and are
skipped by default:

```bash
mvn -pl authzen-enforcer-interop-tests -am verify -Dinterop.skip=false
# the tests of one PDP only
mvn -pl authzen-enforcer-interop-tests -am verify -Dinterop.skip=false -Dtest='Cerbos*' -Dsurefire.failIfNoSpecifiedTests=false
```

Testcontainers starts Keycloak with the realm from `src/test/resources/keycloak`, and Cerbos and OPA
with the policies from `src/test/resources/cerbos` and `src/test/resources/opa`, in the versions that
`compose.yaml` names. To use PDPs that are already running instead, see
`authzen-enforcer-interop-tests/compose.yaml`.

Never commit secrets, such as client secrets or passwords. Read them from environment variables;
realm files use `${ENV_VAR}` placeholders that Keycloak resolves at import time.

## Design rules

### Zero runtime dependencies

`authzen-enforcer-core` depends on the JDK only. Anything outside the JDK (logging facades, JSON
libraries, HTTP clients, utility libraries) is not allowed, either directly or transitively.
Dependencies in `test` scope are fine.

The build enforces this rule with `maven-enforcer-plugin` and fails if the core declares a
`compile`, `runtime`, `provided` or `system` dependency. If you believe a new dependency is
unavoidable, open an issue to discuss it before sending a pull request.

Framework modules (Spring Boot, Quarkus) may depend on their framework, but never the other way
around: the core must not know about any framework.

### Java 17 baseline

All modules, including the core, must run on Java 17. Do not use APIs or language features
introduced after Java 17 (pattern matching for `switch`, record patterns, sequenced collections,
and so on).

Records in the public API need care: adding a component changes the canonical constructor and
breaks binary compatibility. Use builder-based `final` classes for public model types that may
gain fields as the specification evolves, and keep records for internal or genuinely fixed
value types.

### Fail closed

Any failure while talking to the PDP (network error, timeout, unexpected status, unparsable
response) must result in a deny, unless the user explicitly configures otherwise.

### Follow the specification

Request and response formats must match the
[AuthZEN Authorization API](https://openid.net/wg/authzen/) exactly. Data that the specification
does not define belongs in `properties` or `context`.

### Never log secrets

Access tokens, DPoP proofs and private keys must never be logged or included in exception messages.

## Pull requests

- Keep each pull request focused on a single change.
- Add or update tests for every behavior change.
- Make sure `mvn verify` passes locally.
- Document public API with Javadoc.
- Update the pages in `docs/` when a change affects behavior they describe. They are written in
  English.
- Add a line under `Unreleased` in `CHANGELOG.md` for every change users notice.

## AI-assisted contributions

You may use AI tools, such as coding assistants and agents. The same rules and the same review apply
to every contribution, and you are responsible for what you submit. The maintainer uses AI tools
(Claude Code) on this project too, without naming them in each pull request, and reviews every change
before it is merged.

- Say in the pull request that you used an AI tool, and which one. You do not need to mention
  spelling corrections, translation or simple code completion.
- Submit only what you understand. You should be able to explain why each change is there and what
  you checked.
- Answer review questions yourself. A tool may help with the wording, but the answer should reflect
  your own understanding.
- Before you report a bug or a vulnerability that a tool found, reproduce it and include the steps.

Pull requests and issues that show no sign of this may be closed without a detailed review.
