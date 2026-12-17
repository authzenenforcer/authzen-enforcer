# Security model

## Fail-closed

The client returns a decision only when the PDP gave one in a valid response. Every other outcome
throws an `AuthZenException`, which the application treats as a deny: an unreachable PDP, a
timeout, an open circuit breaker, a `4xx` or `5xx` status, invalid metadata or an invalid response.

The client has no fail-open mode. An application that must allow access while the PDP is down
decides that itself when it catches the exception, and should log and count those decisions.
Listeners see such failed calls too; see [Observability](observability.md).

The `Enforcer` fails closed as well. Its `EnforcementPolicy` can fail open, for the whole
application, but only while the PDP is unavailable (a `PdpCommunicationException`); a rejected
PEP credential, an invalid response and every other failure still deny, and so does a failing or
slow resource property loader, which runs before the PDP is asked. It logs a warning when
it is built and whenever it lets a request through, and reports each such request; see
[Enforcement](enforcement.md#policy).

A deny from the PDP is not an error: it is a `200` response with `"decision": false`. A `401` or
`403` means that the PEP itself may not ask the PDP, not that the subject was denied; it throws a
`PdpAuthenticationException`.

## What the client checks

Responses:

- Only `200` is accepted as an answer (and `404` for the metadata request, meaning no metadata).
- The body must be valid UTF-8 and valid JSON, at most 8 MiB, nested at most 64 levels deep.
- An evaluation response must contain `decision` as a JSON boolean. A batch response must not
  contain more decisions than the request had items, or fewer under `EXECUTE_ALL`; a missing
  decision is never a permit.
- If the response echoes `X-Request-ID`, it must be the value the client sent, so that a mixed-up
  response is never taken as the answer. A missing echo is accepted, since the specification only
  recommends it.

URLs and metadata:

- The PDP URL and every endpoint must be absolute `https` or `http` URLs without user info, query
  or fragment.
- The metadata's `policy_decision_point` must equal the PDP URL exactly.
- Metadata that lists an `http` endpoint for an `https` PDP is rejected, since it would send
  credentials unencrypted. With credentials and a plain `http` endpoint on a host other than the
  loopback interface, the client logs a warning.
- Redirects are never followed, so credentials cannot be sent to another host. An HTTP client
  passed with `httpClient(...)` must not follow them either.

## What the client sends

| Header | When | Value |
|---|---|---|
| `Authorization` | A credential provider is configured; never on the metadata request | `Bearer <token>`, or `DPoP <token>` for a DPoP credential |
| `DPoP` | A DPoP credential is configured; never on the metadata request | A new proof for each HTTP exchange, retries included; see [DPoP](credentials.md#dpop) |
| `X-Request-ID` | Every request | A fresh value per HTTP exchange, retries included |
| `User-Agent` | Every request | `authzen-enforcer/<version>`, the version of core; also in a shaded jar or an uber-jar, where the manifest is the application's |
| `Accept`, `Content-Type` | Every request (`Content-Type` with a body) | `application/json` |
| `traceparent`, `tracestate` | A tracer is configured; not on the metadata request | W3C Trace Context; baggage is never sent |

The request body is the AuthZEN request as built. Data that the specification has no field for
belongs in the `properties` of the subject, resource or action, or in the context.

## Personal data and secrets

- Tokens and other credentials are never logged and never part of a listener event. The
  `toString()` of a credential does not reveal it.
- The `toString()` of the model types masks values that may hold personal data: the subject id and
  the values of all properties and of the context become `***`; names stay visible. Resource ids
  and action names stay visible. Control characters in the visible strings are escaped and long
  ones are shortened, since in search results the PDP chooses them.
- Listener events are masked the same way by default; see [Observability](observability.md).
- Metric tags and span attributes carry no identifiers. `url.full` on spans shows the PDP endpoint,
  so keep secrets out of the PDP URL.

## What the application is responsible for

- **Obtaining and protecting the token.** The SDK never talks to an authorization server; see
  [Credentials](credentials.md).
- **Validating request values.** The model follows the specification and does not reject what it
  allows, such as an empty id. Values that come from users, such as path variables, should be
  validated before they become part of a request.
- **Enforcing with evaluations.** A search result is not an access decision; check access with
  `evaluate` before acting on it.
- **Filtering lists.** Enforcing `GET /documents` asks whether the caller may `list` the
  collection. A permit lets the handler run and says nothing about the documents in it, so the
  handler decides what it returns. To return only the documents the caller may read, ask the PDP
  about them with [batch evaluations](evaluations.md#several-decisions-in-one-call), with the same
  subject, action and context as reading one document, and filter before paging, or pages come back
  short and totals count documents the caller cannot see. A decision per document needs a PDP that
  can decide about each one: one that knows it, as Keycloak knows only its registered resources, or
  one that gets the attributes its policy needs in the request. The
  [spring-boot-mvc example](https://github.com/authzenenforcer/authzen-enforcer-examples/tree/main/spring-boot-mvc)
  filters its list this way.
  Some PDPs can answer "which documents may this caller see" with a condition instead of a
  decision per document, so that the database returns only the allowed rows and pages and totals
  come out right without loading the candidates first. Cerbos, for example, offers a query plan on
  its native API (`/api/plan/resources`, `plan(...)` in its Java SDK): a filter that is always
  allowed, always denied, or a condition that the application turns into a filter of its query. At
  the time of writing, this is not part of the AuthZEN Authorization API, so it does not go through
  authzen-enforcer; call it with the PDP's own client next to the starter, and keep it fail-closed
  yourself: an error, an unreachable PDP, or a filter kind or condition the application does not
  understand returns no rows, never the unfiltered query. The AuthZEN
  [Search APIs](search.md) are no replacement for it: a resource search returns the identifiers of
  resources the PDP permits, not a condition for the application's query.
