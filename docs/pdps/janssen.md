# Janssen

[Janssen Auth Server](https://docs.jans.io/) implements the AuthZEN Authorization API as its Access
Evaluation feature. Its decisions come from an Access Evaluation custom script: the server passes
the request to the script and returns what the script answers. The policy model is therefore
whatever the script implements; Janssen ships a sample script, described below.

This page describes Janssen 2.7.1, checked by hand with the
`ghcr.io/janssenproject/jans/all-in-one:2.7.1-1` image. The interop tests of this project do not run
against Janssen.

## Connecting

Configure the issuer as the PDP URL. Janssen publishes metadata at the issuer, so discovery finds
the endpoints below `/jans-auth/restv1/access/v1`:

```java
AuthZenClient client = AuthZenClient.builder()
        .pdpUrl("https://janssen.example.com")
        .credentials(clientCredentialsProvider)
        .build();
```

The PEP authenticates with a bearer token that carries the `access_evaluation` scope, for example
one it obtains from Janssen with the client credentials grant; see [Credentials](../credentials.md).
Without that scope, Janssen answers `401`. An administrator has to add the scope to the PEP's
client: a client registered through dynamic client registration with `"scope":
"access_evaluation"` did not get it.

Janssen can also accept HTTP Basic client credentials on these endpoints when
`accessEvaluationAllowBasicClientAuthorization` is on. The setting is off unless configured, and the
client sends bearer or DPoP credentials only.

## Supported APIs

| API | Supported |
|---|---|
| Access Evaluation | Yes |
| Access Evaluations | Yes, with all three `evaluations_semantic` values |
| Subject, Resource and Action Search | Yes; the results come from the script |

## Decisions

Janssen runs the script named by its `accessEvaluationScriptName` setting, or the first Access
Evaluation script it finds. The script receives the request as sent, with `properties` and
`context`, and decides; there is no fixed mapping of `subject`, `resource` and `action` to Janssen
objects. Search requests go to the script as well.

The sample script permits a subject of type `super_admin` and denies everything else. It rejects
the resource type `file` with `400`, and its searches return no results. Write a script with the
policies of your application; see
[Access Evaluation Custom Script](https://docs.jans.io/stable/script-catalog/access_evaluation/access-evaluation/)
in the Janssen documentation.

## Behavior that differs from the specification

- A `400` or `401` from Janssen does not carry the `X-Request-ID` of the request, which the
  specification requires; a response with a decision does. The exceptions of the client name the
  identifier it sent, so they do not depend on it.
- A `401` from Janssen carries no `WWW-Authenticate` header, which the specification recommends.
  The client does not rely on it.

Before 2.7.1, a batch request that stopped early (`deny_on_first_deny` or `permit_on_first_permit`)
could leave its `context.reason` in later responses, for other subjects and resources too. The
decisions were not affected
([JanssenProject/jans#15975](https://github.com/JanssenProject/jans/issues/15975)).

## Other behavior

- A deny without a reason comes as `"context": null`. The client treats it as a response without
  context.
- Janssen rejects a request with a member it does not know at the top level with `400`. The client
  only sends the members of the specification, and Janssen accepts `properties` on the subject, the
  resource and the action, and `context`.
- Janssen sends its metadata with `Expires` in the past and no `Cache-Control`. The client therefore
  fetches it again about once a minute, and keeps using expired metadata for at most `maxStale`
  when a refresh cannot reach Janssen. See
  [Endpoints and discovery](../endpoints-and-discovery.md#how-discovery-works).
- The metadata also has `access_evaluation_v1_endpoint` and an empty `capabilities` list. The
  client ignores both.
