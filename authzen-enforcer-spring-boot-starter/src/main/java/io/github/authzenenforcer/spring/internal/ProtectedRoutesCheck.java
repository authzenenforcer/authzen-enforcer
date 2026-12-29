package io.github.authzenenforcer.spring.internal;

import io.github.authzenenforcer.core.enforce.Enforcer;
import io.github.authzenenforcer.core.enforce.InferenceException;
import io.github.authzenenforcer.core.enforce.PermissionSpec;
import io.github.authzenenforcer.core.enforce.RequestDescription;
import io.github.authzenenforcer.core.enforce.ResourceInferrer;
import io.github.authzenenforcer.core.enforce.RouteOverrides;
import io.github.authzenenforcer.core.enforce.RoutePreview;

import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.util.UriTemplate;

import java.lang.System.Logger.Level;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Checks every enforced route once the application context is ready: it fails the startup for
 * invalid annotations and for configured values that apply to no enforced route, and warns about
 * routes whose requests would be refused, or let through without asking the PDP because the action
 * mapper exempts their method.
 */
public final class ProtectedRoutesCheck implements SmartInitializingSingleton, EnforcedHandlerTypes {

    private static final System.Logger LOGGER = System.getLogger(ProtectedRoutesCheck.class.getName());

    // The methods a mapping without a method condition is checked for; Spring answers OPTIONS for such a mapping
    private static final List<String> ALL_METHODS = List.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE");

    private final Supplier<? extends Collection<Route>> routes;
    private final Enforcer enforcer;
    private final HandlerPermissions permissions;
    private final ResourceInferrer resourceInferrer;
    private final RouteOverrides overrides;
    private final Predicate<String> unchecked;

    /**
     * Creates the check.
     *
     * @param routes           the routes of the handler mappings, read once the context is ready
     * @param enforcer         the enforcer
     * @param permissions      how handlers are enforced
     * @param resourceInferrer tells which routes are collections, or {@code null} not to check that
     * @param overrides        the route overrides of the application
     * @param unchecked        tells which route patterns may be enforced although they are not among
     *                         the routes
     */
    public ProtectedRoutesCheck(Supplier<? extends Collection<Route>> routes, Enforcer enforcer,
            HandlerPermissions permissions, ResourceInferrer resourceInferrer, RouteOverrides overrides,
            Predicate<String> unchecked) {
        this.routes = routes;
        this.enforcer = enforcer;
        this.permissions = permissions;
        this.resourceInferrer = resourceInferrer;
        this.overrides = overrides;
        this.unchecked = unchecked;
    }

    @Override
    public void afterSingletonsInstantiated() {
        int enforced = 0;
        Collection<Route> all = routes.get();
        for (Route route : all) {
            enforced += check(route);
        }
        checkOverrides(all);
        int checked = enforced;
        LOGGER.log(Level.DEBUG, () -> "Checked " + checked + " enforced routes");
    }

    // A value for a route that nothing enforces is lost, and the route left to inference or open
    private void checkOverrides(Collection<Route> all) {
        List<String> ineffective = new ArrayList<>();
        for (RouteOverrides.Entry entry : permissions.getConfiguredRoutes().getEntries()) {
            String problem = problem(entry, all);
            if (problem != null && unchecked.test(entry.getRoutePattern())) {
                LOGGER.log(Level.WARNING, uncheckedMessage(ConfiguredRoutes.PROPERTY, entry));
            } else if (problem != null) {
                ineffective.add(message(entry) + problem);
            }
        }
        if (!ineffective.isEmpty()) {
            throw new IllegalStateException(ConfiguredRoutes.PROPERTY + " sets values that would have no effect: "
                    + String.join("; ", ineffective));
        }
        for (RouteOverrides.Entry entry : overrides.getEntries()) {
            String problem = problem(entry, all);
            if (problem != null) {
                LOGGER.log(Level.WARNING, unchecked.test(entry.getRoutePattern())
                        ? uncheckedMessage("The RouteOverrides bean", entry)
                        : "The RouteOverrides bean sets values that have no effect: " + message(entry) + problem);
            }
        }
    }

    private static String uncheckedMessage(String source, RouteOverrides.Entry entry) {
        return source + " sets values for " + message(entry) + "which may be an endpoint on the management port."
                + " Those are not checked at startup: make sure that the endpoint exists";
    }

    private static String message(RouteOverrides.Entry entry) {
        return entry.getMethod().map(method -> method + " ").orElse("") + entry.getRoutePattern() + ", ";
    }

    // Why no request gets the values of an entry, or null if one can
    private String problem(RouteOverrides.Entry entry, Collection<Route> all) {
        boolean mapped = false;
        boolean mappedToMethod = false;
        for (Route route : all) {
            for (String pattern : route.patterns()) {
                if (!pattern.equals(entry.getRoutePattern())) {
                    continue;
                }
                mapped = true;
                if (servedMethods(route).stream().anyMatch(method -> entry.appliesTo(method, pattern))) {
                    mappedToMethod = true;
                    if (permissions.get(route.handler()).enforces(pattern)) {
                        return null;
                    }
                }
            }
        }
        if (!mapped) {
            return "which no handler is mapped to";
        }
        return mappedToMethod
                ? "whose handler is not enforced; annotate it with @CheckPermission or set authzen.enforcer.enforce-all"
                        + ", and check exclude-paths and @SkipPermissionCheck"
                : "whose handlers are mapped to other methods";
    }

    // Spring serves HEAD with a GET mapping
    private static List<String> servedMethods(Route route) {
        if (route.methods().isEmpty()) {
            return ALL_METHODS;
        }
        if (!route.methods().contains("GET") || route.methods().contains("HEAD")) {
            return route.methods();
        }
        List<String> served = new ArrayList<>(route.methods());
        served.add("HEAD");
        return served;
    }

    // Explicit values that make a collection look like a single resource, or let callers name it.
    // A type with an id from the request and an explicit action names a single resource, as
    // GET /documents/{id}/download does with action = "read", resourceType = "document" and
    // resourceId = "#id". Without the action, the action of a collection, such as list, is inferred
    private void checkCollection(HandlerPermission permission, String pattern, List<String> methods) {
        Set<String> warnings = new LinkedHashSet<>();
        // An application has values of the one or of the other, never of both
        boolean properties = !permissions.getConfiguredRoutes().isEmpty();
        String source = properties ? ConfiguredRoutes.PROPERTY : "The RouteOverrides bean";
        for (String method : methods) {
            PermissionSpec configured = properties
                    ? permissions.getConfiguredRoutes().forCheck(method, pattern)
                    : overrides.forRoute(method, pattern);
            boolean typeConfigured = !permission.setsResourceType() && configured.getResourceType().isPresent();
            boolean idConfigured = !permission.setsResourceId() && ConfiguredRoutes.takesResourceIdFromRequest(configured);
            boolean type = permission.setsResourceType() || typeConfigured;
            boolean idFromRequest = permission.takesResourceIdFromRequest() || idConfigured;
            boolean action = permission.setsAction() || configured.getAction().isPresent();
            boolean namesSingleResource = type && idFromRequest && action;
            if ((!type && !idFromRequest) || namesSingleResource || !isCollection(method, pattern)) {
                continue;
            }
            if (type) {
                warnings.add((typeConfigured ? source : permission.getHandler())
                        + " sets the type of the collection " + pattern
                        + ": the PDP is asked about {type: <that type>, id: <collection>}, as about a single resource"
                        + " of that type with that id. Give collections a type that no single resource has");
            }
            if (idFromRequest) {
                warnings.add((idConfigured ? source : permission.getHandler())
                        + " takes the id of the collection " + pattern
                        + " from the request, so callers choose which collection the PDP is asked about."
                        + " Use a literal id, such as "
                        + (idConfigured ? "documents" : "resourceId = \"'documents'\""));
            }
        }
        warnings.forEach(warning -> LOGGER.log(Level.WARNING, warning));
    }

    private boolean isCollection(String method, String pattern) {
        if (resourceInferrer == null) {
            return false;
        }
        RequestDescription.Builder request = RequestDescription.builder().method(method).routePattern(pattern);
        // Any valid value: only the shape of the route matters
        new UriTemplate(pattern).getVariableNames().forEach(name -> request.pathVariable(name, "x"));
        try {
            return resourceInferrer.infer(request.build(), false).isCollection();
        } catch (InferenceException e) {
            // Reported by the check of the route already
            return false;
        }
    }

    @Override
    public Set<Handler> handlers() {
        Set<Handler> handlers = new HashSet<>();
        for (Route route : routes.get()) {
            handlers.add(new Handler(route.handler().getBeanType(), route.handler().getMethod()));
        }
        return handlers;
    }

    private int check(Route route) {
        HandlerPermission permission = permissions.get(route.handler());
        List<String> methods = route.methods().isEmpty() ? ALL_METHODS : route.methods();
        int enforced = 0;
        for (String pattern : route.patterns()) {
            if (!permission.enforces(pattern)) {
                continue;
            }
            enforced++;
            for (String method : methods) {
                RoutePreview preview = preview(permission, method, pattern);
                preview.getReason().ifPresent(reason -> LOGGER.log(Level.WARNING,
                        "Requests to " + permission.getHandler() + " will be denied: " + reason));
                reportNotEnforced(permission, pattern, method, preview);
            }
            // Spring serves HEAD with a GET mapping, so an exempt HEAD reaches the handler as well
            if (methods.contains("GET") && !methods.contains("HEAD")) {
                reportNotEnforced(permission, pattern, "HEAD", preview(permission, "HEAD", pattern));
            }
            checkCollection(permission, pattern, methods);
        }
        return enforced;
    }

    // With the values that a request gets, the path variables of configured ones as they are written
    private RoutePreview preview(HandlerPermission permission, String method, String pattern) {
        return enforcer.preview(method, pattern, permission.staticSpec()
                .orElse(permissions.getConfiguredRoutes().forCheck(method, pattern)));
    }

    private static void reportNotEnforced(HandlerPermission permission, String pattern, String method,
            RoutePreview preview) {
        if (preview.getKind() == RoutePreview.Kind.NOT_ENFORCED) {
            LOGGER.log(Level.WARNING, "Requests to " + permission.getHandler() + " with method " + method + " on "
                    + pattern + " are let through without asking the PDP: the action mapper exempts the method."
                    + " Set the action of the handler explicitly to enforce them");
        }
    }

    /**
     * A request mapping of a handler method.
     *
     * @param handler  the handler method
     * @param methods  the HTTP methods it is mapped to, empty for every method
     * @param patterns its route patterns
     */
    public record Route(HandlerMethod handler, List<String> methods, Collection<String> patterns) {
    }
}
