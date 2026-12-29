package io.github.authzenenforcer.core.enforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.authzenenforcer.core.internal.client.TestLoggerFinder;
import io.github.authzenenforcer.core.model.Action;
import io.github.authzenenforcer.core.model.Context;
import io.github.authzenenforcer.core.model.EvaluationRequest;
import io.github.authzenenforcer.core.model.Resource;
import io.github.authzenenforcer.core.model.Subject;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RequestInferrerTest {

    private static final Map<String, Object> ALICE = Map.of("sub", "alice-id", "realm_access", Map.of("roles", "editor"));

    private static RequestDescription.Builder request(String method, String pattern) {
        return RequestDescription.builder().method(method).routePattern(pattern).claims(ALICE);
    }

    private static EvaluationRequest evaluate(RequestInferrer inferrer, RequestDescription request, PermissionSpec spec) {
        Inference inference = inferrer.infer(request, spec);
        assertEquals(Inference.Kind.EVALUATE, inference.getKind(), () -> inference.getReason().orElse(""));
        return inference.getRequest().orElseThrow();
    }

    @Test
    void infersEverythingFromTheRequest() {
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(),
                request("GET", "/documents/{id}").pathVariable("id", "42").build(), PermissionSpec.none());

        assertEquals(EvaluationRequest.of(Subject.of("user", "alice-id"), Action.of("read"), Resource.of("documents", "42")),
                evaluation);
    }

    @Test
    void listsACollection() {
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(), request("GET", "/documents").build(),
                PermissionSpec.none());

        assertEquals(Action.of("list"), evaluation.getAction());
        assertEquals(Resource.of("collection", "documents"), evaluation.getResource());
    }

    @Test
    void prefersTheEndpointOverTheRouteOverrideOverInference() {
        RequestInferrer inferrer = RequestInferrer.builder()
                .overrides(RouteOverrides.builder()
                        .route("/documents/{id}", PermissionSpec.builder()
                                .action("view").resourceType("document").subjectType("member")
                                .context("source", "config").context("channel", "web")
                                .build())
                        .build())
                .build();
        RequestDescription request = request("GET", "/documents/{id}").pathVariable("id", "42").build();

        EvaluationRequest fromOverride = evaluate(inferrer, request, PermissionSpec.none());
        EvaluationRequest fromEndpoint = evaluate(inferrer, request, PermissionSpec.builder()
                .action("preview").subjectType("guest").resourceId("7").context("source", "annotation").build());

        assertEquals(Action.of("view"), fromOverride.getAction());
        assertEquals(Resource.of("document", "42"), fromOverride.getResource());
        assertEquals(Subject.of("member", "alice-id"), fromOverride.getSubject());
        assertEquals(Optional.of(Context.of(Map.of("source", "config", "channel", "web"))), fromOverride.getContext());

        assertEquals(Action.of("preview"), fromEndpoint.getAction());
        assertEquals(Resource.of("document", "7"), fromEndpoint.getResource());
        assertEquals(Subject.of("guest", "alice-id"), fromEndpoint.getSubject());
        assertEquals(Optional.of(Context.of(Map.of("source", "annotation", "channel", "web"))), fromEndpoint.getContext());
    }

    @Test
    void keepsTheSubjectPropertiesWhenTheTypeIsExplicit() {
        RequestInferrer inferrer = RequestInferrer.builder().subjectResolver(SubjectResolver.keycloak().build()).build();

        EvaluationRequest evaluation = evaluate(inferrer, request("GET", "/documents").build(),
                PermissionSpec.builder().subjectType("member").build());

        assertEquals(Subject.builder().type("member").id("alice-id").property("roles", "editor").build(),
                evaluation.getSubject());
    }

    @Test
    void needsNoInferenceForAnExplicitResource() {
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(),
                request("POST", "/{tenant}/reports/{a}/{b}").build(),
                PermissionSpec.builder().resourceType("report").resourceId("r1").build());

        assertEquals(Resource.of("report", "r1"), evaluation.getResource());
        assertEquals(Action.of("create"), evaluation.getAction());
    }

    @Test
    void replacesOnlyTheTypeOfACollection() {
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(),
                request("GET", "/tenants/{t}/documents").pathVariable("t", "acme").build(),
                PermissionSpec.builder().resourceType("folder").build());

        assertEquals("folder", evaluation.getResource().getType());
        assertEquals("documents", evaluation.getResource().getId());
        assertEquals(Map.of("type", "tenants", "id", "acme"), evaluation.getResource().getProperties().get("parent"));
        assertEquals(Action.of("list"), evaluation.getAction());
    }

    @Test
    void replacesOnlyTheIdOfACollection() {
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(),
                request("POST", "/documents").build(), PermissionSpec.builder().resourceId("document").build());

        assertEquals(Resource.of("collection", "document"), evaluation.getResource());
        assertEquals(Action.of("create"), evaluation.getAction());
    }

    @Test
    void keepsTheActionOfACollectionWithAnExplicitTypeAndId() {
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(), request("GET", "/documents").build(),
                PermissionSpec.builder().resourceType("folder").resourceId("document").build());

        assertEquals(Resource.of("folder", "document"), evaluation.getResource());
        assertEquals(Action.of("list"), evaluation.getAction());
    }

    @Test
    void refusesAnInvalidPathVariableAlsoWithAnExplicitTypeAndId() {
        PermissionSpec explicit = PermissionSpec.builder().resourceType("report-list").resourceId("7").build();
        String route = "/tenants/{t}/projects/{p}/reports";

        EvaluationRequest valid = evaluate(RequestInferrer.defaults(),
                request("GET", route).pathVariable("t", "acme").pathVariable("p", "7").build(), explicit);
        Inference invalid = RequestInferrer.defaults().infer(
                request("GET", route).pathVariable("t", "x".repeat(1025)).pathVariable("p", "7").build(), explicit);

        assertEquals(Action.of("list"), valid.getAction());
        assertEquals(Map.of("type", "projects", "id", "7"), valid.getResource().getProperties().get("parent"));
        // The caller must not be able to switch the endpoint to another shape of the request
        assertEquals(Inference.Kind.REFUSED, invalid.getKind());
        assertFalse(invalid.isMisconfiguration());
    }

    @Test
    void takesAnExplicitTypeAndIdOnARouteThatCannotBeInferredFrom() {
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(),
                request("GET", "/{tenant}/reports").pathVariable("tenant", "acme").build(),
                PermissionSpec.builder().resourceType("report").resourceId("r1").build());

        assertEquals(Resource.of("report", "r1"), evaluation.getResource());
    }

    @Test
    void addsExplicitResourcePropertiesAndKeepsTheInferredOnes() {
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(),
                request("GET", "/tenants/{t}/documents/{id}").pathVariable("t", "acme").pathVariable("id", "42").build(),
                PermissionSpec.builder().resourceProperty("classification", "secret").build());

        Map<String, Object> properties = evaluation.getResource().getProperties();
        assertEquals("secret", properties.get("classification"));
        assertEquals(Map.of("type", "tenants", "id", "acme"), properties.get("parent"));
        assertEquals(List.of(Map.of("type", "tenants", "id", "acme")), properties.get("ancestors"));
        assertEquals("documents", evaluation.getResource().getType());
        assertEquals("42", evaluation.getResource().getId());
    }

    @Test
    void replacesOnlyTheInferredPropertyWithTheSameName() {
        // The route's parent is the document itself once the type and id name it: the endpoint fixes it
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(),
                request("GET", "/documents/{id}/download").pathVariable("id", "42").build(),
                PermissionSpec.builder().action("download").resourceType("document").resourceId("42")
                        .resourceProperty("parent", Map.of("type", "folder", "id", "f1")).build());

        Map<String, Object> properties = evaluation.getResource().getProperties();
        assertEquals(Map.of("type", "folder", "id", "f1"), properties.get("parent"));
        assertEquals(List.of(Map.of("type", "documents", "id", "42")), properties.get("ancestors"));
        assertEquals(Action.of("download"), evaluation.getAction());
    }

    @Test
    void prefersTheEndpointResourcePropertyOverTheRouteOverride() {
        RequestInferrer inferrer = RequestInferrer.builder()
                .overrides(RouteOverrides.builder()
                        .route("/documents/{id}", PermissionSpec.builder()
                                .resourceProperty("classification", "public").resourceProperty("owner", "bob")
                                .build())
                        .build())
                .build();
        RequestDescription request = request("GET", "/documents/{id}").pathVariable("id", "42").build();

        EvaluationRequest fromOverride = evaluate(inferrer, request, PermissionSpec.none());
        EvaluationRequest fromEndpoint = evaluate(inferrer, request,
                PermissionSpec.builder().resourceProperty("classification", "secret").build());

        assertEquals(Resource.builder().type("documents").id("42")
                .property("classification", "public").property("owner", "bob").build(), fromOverride.getResource());
        assertEquals(Resource.builder().type("documents").id("42")
                .property("classification", "secret").property("owner", "bob").build(), fromEndpoint.getResource());
        assertEquals(Optional.empty(), fromEndpoint.getContext());
    }

    @Test
    void keepsTheCollectionAndItsActionWithExplicitResourceProperties() {
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(), request("GET", "/documents").build(),
                PermissionSpec.builder().resourceProperty("archived", false).build());

        assertEquals(Resource.builder().type("collection").id("documents").property("archived", false).build(),
                evaluation.getResource());
        assertEquals(Action.of("list"), evaluation.getAction());
    }

    @Test
    void addsResourcePropertiesToAnExplicitResourceOnARouteThatCannotBeInferredFrom() {
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(),
                request("GET", "/{tenant}/reports").pathVariable("tenant", "acme").build(),
                PermissionSpec.builder().resourceType("report").resourceId("r1").resourceProperty("tenant", "acme").build());

        assertEquals(Resource.builder().type("report").id("r1").property("tenant", "acme").build(),
                evaluation.getResource());
    }

    @Test
    void replacesOnlyTheTypeOfASingleResource() {
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(),
                request("GET", "/documents/{id}").pathVariable("id", "42").build(),
                PermissionSpec.builder().resourceType("document").build());

        assertEquals(Resource.of("document", "42"), evaluation.getResource());
        assertEquals(Action.of("read"), evaluation.getAction());
    }

    @Test
    void protectsAnActionRouteWithAnExplicitAction() {
        RequestDescription request = request("POST", "/documents/{id}/cancel").pathVariable("id", "42").build();

        Inference refused = RequestInferrer.defaults().infer(request, PermissionSpec.none());
        EvaluationRequest evaluation = evaluate(RequestInferrer.defaults(), request,
                PermissionSpec.builder().action("cancel").build());

        assertEquals(Inference.Kind.REFUSED, refused.getKind());
        assertTrue(refused.isMisconfiguration());
        assertEquals(Action.of("cancel"), evaluation.getAction());
        assertEquals(Resource.of("documents", "42"), evaluation.getResource());
    }

    @Test
    void protectsAnActionRouteWithARouteOverride() {
        RequestInferrer inferrer = RequestInferrer.builder()
                .overrides(RouteOverrides.builder()
                        .route("POST", "/documents/{id}/cancel", PermissionSpec.builder().action("cancel").build())
                        .build())
                .build();

        EvaluationRequest evaluation = evaluate(inferrer,
                request("POST", "/documents/{id}/cancel").pathVariable("id", "42").build(), PermissionSpec.none());

        assertEquals(Action.of("cancel"), evaluation.getAction());
    }

    private static RequestInferrer.Builder reports(PermissionSpec.Builder spec) {
        return RequestInferrer.builder().overrides(RouteOverrides.builder()
                .route("/{tenant}/reports/{id}", spec.resourceType("report").build())
                .build());
    }

    private static RequestDescription report(String tenant, String id) {
        return request("GET", "/{tenant}/reports/{id}").pathVariable("tenant", tenant).pathVariable("id", id).build();
    }

    @Test
    void fillsInThePathVariablesThatARouteOverrideNames() {
        RequestInferrer inferrer = reports(PermissionSpec.builder()
                .resourceId("{id}")
                .resourceProperty("tenant", "{tenant}")
                .resourceProperty("level", 3)
                .context("source", "reports")
                .context("nested", Map.of("ids", List.of("{id}", true), "template", "{ id }"))).build();

        EvaluationRequest evaluation = evaluate(inferrer, report("acme", "7"), PermissionSpec.none());

        assertEquals(Action.of("read"), evaluation.getAction());
        assertEquals(Resource.builder().type("report").id("7").property("tenant", "acme").property("level", 3).build(),
                evaluation.getResource());
        assertEquals(Map.of("source", "reports", "nested", Map.of("ids", List.of("7", true), "template", "{ id }")),
                evaluation.getContext().orElseThrow().asMap());
    }

    @Test
    void fillsInAPathVariableThatOnlyANestedValueNames() {
        RequestInferrer inferrer = reports(PermissionSpec.builder()
                .resourceId("all")
                .context("ids", List.of("{id}"))).build();

        assertEquals(Map.of("ids", List.of("7")), evaluate(inferrer, report("acme", "7"), PermissionSpec.none())
                .getContext().orElseThrow().asMap());
    }

    @Test
    void takesThePathVariableOfARequestAsItIs() {
        RequestInferrer inferrer = reports(PermissionSpec.builder().resourceId("{id}")).build();

        assertEquals(Resource.of("report", "{tenant}"),
                evaluate(inferrer, report("acme", "{tenant}"), PermissionSpec.none()).getResource());
    }

    @Test
    void takesValuesOfTheEndpointAsTheyAre() {
        RequestInferrer inferrer = reports(PermissionSpec.builder().resourceId("{id}")).build();

        assertEquals(Resource.of("report", "{tenant}"), evaluate(inferrer, report("acme", "7"),
                PermissionSpec.builder().resourceId("{tenant}").build()).getResource());
    }

    @Test
    void refusesInvalidPathVariablesOfARouteOverrideThatNamesOne() {
        RequestInferrer inferrer = reports(PermissionSpec.builder().resourceId("{id}")).build();

        for (RequestDescription request : List.of(report("acme", ""), report("acme", "7\n"), report("a\u0000", "7"),
                report("acme", "x".repeat(1025)))) {
            Inference inference = inferrer.infer(request, PermissionSpec.none());

            assertEquals(Inference.Kind.REFUSED, inference.getKind());
            assertFalse(inference.isMisconfiguration());
        }
        Inference missing = inferrer.infer(request("GET", "/{tenant}/reports/{id}").pathVariable("tenant", "acme").build(),
                PermissionSpec.none());
        assertEquals(Optional.of("Route /{tenant}/reports/{id} has no value for path variable id"), missing.getReason());
        assertTrue(missing.isMisconfiguration());
    }

    @Test
    void limitsPathVariablesOfARouteOverrideAsTheResourceInferrerDoes() {
        RequestInferrer inferrer = reports(PermissionSpec.builder().resourceId("{id}"))
                .resourceInferrer(ResourceInferrer.builder().maxIdLength(3).build())
                .build();

        assertEquals("123", evaluate(inferrer, report("acm", "123"), PermissionSpec.none()).getResource().getId());
        assertEquals(Inference.Kind.REFUSED, inferrer.infer(report("acm", "1234"), PermissionSpec.none()).getKind());
    }

    @Test
    void refusesALongPathVariableOfARouteOverrideWithAnOwnResourceInferrer() {
        RequestInferrer inferrer = reports(PermissionSpec.builder().resourceId("{id}"))
                .resourceInferrer((request, actionGiven) -> InferredResource.single(Resource.of("own", "own")))
                .build();

        assertEquals("7", evaluate(inferrer, report("acme", "7"), PermissionSpec.none()).getResource().getId());
        assertEquals(Inference.Kind.REFUSED,
                inferrer.infer(report("acme", "x".repeat(1025)), PermissionSpec.none()).getKind());
    }

    @Test
    void asksAboutHeadWithThePathVariablesOfAGetOverride() {
        RequestInferrer inferrer = RequestInferrer.builder().overrides(RouteOverrides.builder()
                .route("GET", "/{tenant}/reports/{id}",
                        PermissionSpec.builder().resourceType("report").resourceId("{id}").build())
                .build()).build();

        assertEquals(Resource.of("report", "7"), evaluate(inferrer, request("HEAD", "/{tenant}/reports/{id}")
                .pathVariable("tenant", "acme").pathVariable("id", "7").build(), PermissionSpec.none()).getResource());
    }

    @Test
    void previewsThePathVariablesOfARouteOverrideAsPlaceholders() {
        RoutePreview preview = reports(PermissionSpec.builder().resourceId("{id}")).build()
                .preview("GET", "/{tenant}/reports/{id}", PermissionSpec.none());

        assertEquals(RoutePreview.Kind.EVALUATE, preview.getKind());
        assertEquals(Optional.of("report"), preview.getResourceType());
        assertEquals(Optional.of("{id}"), preview.getResourceId());
    }

    @Test
    void refusesInvalidInputWithoutNamingIt() {
        Inference inference = RequestInferrer.defaults()
                .infer(request("GET", "/documents/{id}").pathVariable("id", "4\n2").build(), PermissionSpec.none());

        assertEquals(Inference.Kind.REFUSED, inference.getKind());
        assertFalse(inference.isMisconfiguration());
        assertFalse(inference.getReason().orElseThrow().contains("4\n2"));
        assertTrue(inference.getRequest().isEmpty());
    }

    @Test
    void refusesAMethodWithoutAnActionAsInvalidInput() {
        Inference inference = RequestInferrer.defaults()
                .infer(request("PROPFIND", "/documents/{id}").pathVariable("id", "42").build(), PermissionSpec.none());

        assertEquals(Inference.Kind.REFUSED, inference.getKind());
        assertFalse(inference.isMisconfiguration(), "the caller chooses the method");
    }

    @Test
    void refusesClaimsWithoutASubject() {
        Inference inference = RequestInferrer.defaults().infer(RequestDescription.builder()
                .method("GET").routePattern("/documents").claims(Map.of("scope", "openid")).build(), PermissionSpec.none());

        assertEquals(Inference.Kind.REFUSED, inference.getKind());
    }

    @Test
    void refusesOptionsUnlessTheActionIsExplicit() {
        RequestDescription options = request("OPTIONS", "/documents/{id}").pathVariable("id", "42").build();

        assertEquals(Inference.Kind.REFUSED,
                RequestInferrer.defaults().infer(options, PermissionSpec.none()).getKind());
        assertEquals(Action.of("describe"), evaluate(RequestInferrer.defaults(), options,
                PermissionSpec.builder().action("describe").build()).getAction());
    }

    @Test
    void doesNotEnforceAnExemptMethodUnlessTheActionIsExplicit() {
        RequestInferrer inferrer = RequestInferrer.builder()
                .actionMapper(ActionMapper.builder().notEnforced("OPTIONS").build())
                .build();
        RequestDescription options = request("OPTIONS", "/documents/{id}").pathVariable("id", "42").build();

        assertEquals(Inference.Kind.NOT_ENFORCED, inferrer.infer(options, PermissionSpec.none()).getKind());
        assertEquals(Action.of("describe"), evaluate(inferrer, options,
                PermissionSpec.builder().action("describe").build()).getAction());
    }

    @ParameterizedTest
    @ValueSource(strings = {"options", "Options"})
    void refusesOtherSpellingsOfAnExemptMethod(String method) {
        RequestInferrer inferrer = RequestInferrer.builder()
                .actionMapper(ActionMapper.builder().notEnforced("OPTIONS").build())
                .build();
        Inference inference = inferrer
                .infer(request(method, "/documents/{id}").pathVariable("id", "42").build(), PermissionSpec.none());

        assertEquals(Inference.Kind.REFUSED, inference.getKind(), "never let an unknown method through unchecked");
    }

    @Test
    void deniesAnonymousCallersWithoutAskingThePdp() {
        RequestDescription anonymous = RequestDescription.builder().method("GET").routePattern("/documents").build();

        Inference inference = RequestInferrer.defaults().infer(anonymous, PermissionSpec.none());

        assertEquals(Inference.Kind.UNAUTHENTICATED, inference.getKind());
        assertTrue(inference.getRequest().isEmpty());
    }

    @Test
    void asksAboutAnonymousCallersAsTheConfiguredSubject() {
        RequestInferrer inferrer = RequestInferrer.builder().anonymousSubject(Subject.of("anonymous", "anonymous")).build();
        RequestDescription anonymous = RequestDescription.builder().method("GET").routePattern("/documents").build();

        assertEquals(Subject.of("anonymous", "anonymous"), evaluate(inferrer, anonymous, PermissionSpec.none()).getSubject());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/documents/{id}", "/documents", "/tenants/{t}/documents"})
    void acceptsInferableRoutesAtStartup(String pattern) {
        assertEquals(Optional.empty(), RequestInferrer.defaults().check("GET", pattern, PermissionSpec.none()));
    }

    @Test
    void reportsRoutesThatWillBeRefusedAtStartup() {
        RequestInferrer inferrer = RequestInferrer.defaults();

        assertTrue(inferrer.check("POST", "/documents/{id}/cancel", PermissionSpec.none()).isPresent());
        assertTrue(inferrer.check("GET", "/{tenant}/documents", PermissionSpec.none()).isPresent());
        assertTrue(inferrer.check("PROPFIND", "/documents", PermissionSpec.none()).isPresent());
        assertEquals(Optional.empty(), inferrer.check("POST", "/documents/{id}/cancel",
                PermissionSpec.builder().action("cancel").build()));
        assertEquals(Optional.empty(), inferrer.check("GET", "/{tenant}/documents",
                PermissionSpec.builder().resourceType("document").resourceId("all").build()));
        assertTrue(inferrer.check("OPTIONS", "/documents/{id}", PermissionSpec.none()).isPresent());
        assertEquals(Optional.empty(), inferrer.check("OPTIONS", "/documents/{id}",
                PermissionSpec.builder().action("describe").build()));
        assertTrue(inferrer.check("GET", "/docs/{id}/comments/{id}", PermissionSpec.none()).isPresent());
    }

    @Test
    void reportsRoutesAtStartupThatTheOverridesFix() {
        RequestInferrer inferrer = RequestInferrer.builder()
                .overrides(RouteOverrides.builder()
                        .route("POST", "/documents/{id}/cancel", PermissionSpec.builder().action("cancel").build())
                        .build())
                .build();

        assertEquals(Optional.empty(), inferrer.check("POST", "/documents/{id}/cancel", PermissionSpec.none()));
    }

    @Test
    void warnsOnceAboutAMisconfiguredRouteAndNeverAboutInvalidInput() {
        RequestInferrer inferrer = RequestInferrer.defaults();
        RequestDescription misconfigured = request("POST", "/documents/{id}/cancel").pathVariable("id", "42").build();
        RequestDescription invalid = request("GET", "/documents/{id}").pathVariable("id", "").build();
        TestLoggerFinder.clearRecords();

        for (int i = 0; i < 3; i++) {
            inferrer.infer(misconfigured, PermissionSpec.none());
            inferrer.infer(invalid, PermissionSpec.none());
        }

        List<String> warnings = TestLoggerFinder.records().stream()
                .filter(record -> record.startsWith("WARNING " + RequestInferrer.class.getName()))
                .toList();
        assertEquals(1, warnings.size(), String.valueOf(warnings));
        assertTrue(warnings.get(0).contains("/documents/{id}/cancel"));
    }

    @Test
    void keepsWarningAboutMisconfigurationsWhateverMethodsCallersSend() {
        RequestInferrer inferrer = RequestInferrer.defaults();
        TestLoggerFinder.clearRecords();

        for (int i = 0; i < 1100; i++) {
            inferrer.infer(request("X" + i, "/documents/{id}").pathVariable("id", "42").build(), PermissionSpec.none());
            inferrer.infer(request(i % 2 == 0 ? "post" : "Post" + i, "/documents/{id}/cancel").pathVariable("id", "42").build(),
                    PermissionSpec.none());
        }
        inferrer.infer(request("GET", "/{tenant}/documents").build(), PermissionSpec.none());

        List<String> warnings = TestLoggerFinder.records().stream()
                .filter(record -> record.startsWith("WARNING " + RequestInferrer.class.getName()))
                .toList();
        assertEquals(2, warnings.size(), String.valueOf(warnings));
        assertTrue(warnings.get(0).contains("/documents/{id}/cancel"));
        assertTrue(warnings.get(1).contains("/{tenant}/documents"), "a later misconfiguration is still a warning");
    }

    @Test
    void describesARequestWithoutItsValues() {
        String text = request("GET\nFORGED", "/documents/{id}").pathVariable("id", "secret-42").build().toString();

        assertFalse(text.contains("\n"), text);
        assertFalse(text.contains("secret-42"), text);
        assertFalse(text.contains("alice-id"), text);
        assertTrue(text.contains("id") && text.contains("sub"), text);
    }

    @Test
    void previewsTheActionAndTheResourceOfARoute() {
        RoutePreview preview = RequestInferrer.defaults().preview("GET", "/documents/{id}", PermissionSpec.none());

        assertEquals(RoutePreview.Kind.EVALUATE, preview.getKind());
        assertEquals(Optional.of("read"), preview.getAction());
        assertEquals(Optional.of("documents"), preview.getResourceType());
        assertEquals(Optional.of("{id}"), preview.getResourceId());
        assertFalse(preview.isCollection());
        assertEquals(List.of(), preview.getAncestors());
        assertEquals(Optional.empty(), preview.getReason());
    }

    @Test
    void previewsANestedCollectionWithItsAncestors() {
        RoutePreview preview = RequestInferrer.defaults().preview("GET", "/tenants/{t}/folders/{f}/documents",
                PermissionSpec.none());

        assertEquals(Optional.of("list"), preview.getAction());
        assertEquals(Optional.of("collection"), preview.getResourceType());
        assertEquals(Optional.of("documents"), preview.getResourceId());
        assertTrue(preview.isCollection());
        assertEquals(List.of(Resource.of("tenants", "{t}"), Resource.of("folders", "{f}")), preview.getAncestors());
    }

    @Test
    void previewsExplicitValuesAndRouteOverrides() {
        RequestInferrer inferrer = RequestInferrer.builder()
                .overrides(RouteOverrides.builder()
                        .route("POST", "/documents/{id}/cancel", PermissionSpec.builder().action("cancel").build())
                        .build())
                .build();

        RoutePreview overridden = inferrer.preview("POST", "/documents/{id}/cancel", PermissionSpec.none());
        RoutePreview explicit = inferrer.preview("GET", "/{tenant}/documents",
                PermissionSpec.builder().resourceType("document").resourceId("all").build());

        assertEquals(Optional.of("cancel"), overridden.getAction());
        assertEquals(Optional.of("{id}"), overridden.getResourceId());
        assertEquals(RoutePreview.Kind.EVALUATE, explicit.getKind());
        assertEquals(Optional.of("document"), explicit.getResourceType());
        assertEquals(Optional.of("all"), explicit.getResourceId());
    }

    @Test
    void previewsAnExemptMethodAsNotEnforcedUnlessTheActionIsExplicit() {
        RequestInferrer inferrer = RequestInferrer.builder()
                .actionMapper(ActionMapper.builder().notEnforced("HEAD").build())
                .build();

        RoutePreview exempt = inferrer.preview("HEAD", "/documents/{id}", PermissionSpec.none());
        RoutePreview explicit = inferrer.preview("HEAD", "/documents/{id}", PermissionSpec.builder().action("read").build());

        assertEquals(RoutePreview.Kind.NOT_ENFORCED, exempt.getKind());
        assertTrue(exempt.getAction().isEmpty() && exempt.getReason().isEmpty());
        assertEquals(Optional.empty(), inferrer.check("HEAD", "/documents/{id}", PermissionSpec.none()));
        assertEquals(RoutePreview.Kind.EVALUATE, explicit.getKind());
    }

    @Test
    void previewsARefusedRouteWithTheReasonThatTheCheckGives() {
        RequestInferrer inferrer = RequestInferrer.defaults();

        RoutePreview preview = inferrer.preview("POST", "/documents/{id}/cancel", PermissionSpec.none());

        assertEquals(RoutePreview.Kind.REFUSED, preview.getKind());
        assertEquals(inferrer.check("POST", "/documents/{id}/cancel", PermissionSpec.none()), preview.getReason());
        assertTrue(preview.getAction().isEmpty() && preview.getResourceType().isEmpty());
    }

    @Test
    void refusesARouteWhoseShapeHasNoAction() {
        ActionMapper singleOnly = (method, collection) -> collection ? Optional.empty() : Optional.of("read");
        RequestInferrer inferrer = RequestInferrer.builder().actionMapper(singleOnly).build();

        RoutePreview collection = inferrer.preview("GET", "/documents", PermissionSpec.none());

        assertEquals(RoutePreview.Kind.REFUSED, collection.getKind());
        assertTrue(collection.getReason().orElseThrow().contains("No action is known for method GET"));
        assertEquals(RoutePreview.Kind.EVALUATE, inferrer.preview("GET", "/documents/{id}", PermissionSpec.none()).getKind());
    }

    @Test
    void previewsTheActionWhenTheResourceInferrerRefusesThePlaceholders() {
        ResourceInferrer uuidsOnly = (request, actionGiven) -> {
            throw new InferenceException("Path variable id is not a UUID", false);
        };
        RequestInferrer inferrer = RequestInferrer.builder().resourceInferrer(uuidsOnly).build();

        RoutePreview inferred = inferrer.preview("GET", "/documents/{id}", PermissionSpec.none());
        RoutePreview explicit = inferrer.preview("GET", "/documents/{id}", PermissionSpec.builder().action("read").build());

        assertEquals(RoutePreview.Kind.EVALUATE, inferred.getKind());
        assertTrue(inferred.getAction().isEmpty() && inferred.getResourceType().isEmpty());
        assertEquals(Optional.of("read"), explicit.getAction());
    }

    @Test
    void previewsAnExplicitResourceOnARouteThatCannotBeParsed() {
        RoutePreview preview = RequestInferrer.defaults().preview("GET", "/files/**",
                PermissionSpec.builder().resourceType("file").resourceId("all").build());

        assertEquals(RoutePreview.Kind.EVALUATE, preview.getKind());
        assertEquals(Optional.of("file"), preview.getResourceType());
        assertEquals(Optional.of("all"), preview.getResourceId());
        assertEquals(Optional.of("read"), preview.getAction());
    }

    @Test
    void leavesOutAncestorsThatAnExplicitPropertyReplaces() {
        RoutePreview preview = RequestInferrer.defaults().preview("GET", "/tenants/{t}/documents/{id}",
                PermissionSpec.builder().resourceProperty("ancestors", List.of("tenant-a")).build());

        assertEquals(Optional.of("{id}"), preview.getResourceId());
        assertEquals(List.of(), preview.getAncestors());
    }
}
