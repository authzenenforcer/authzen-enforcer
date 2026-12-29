package io.github.authzenenforcer.spring;

import io.github.authzenenforcer.core.client.AuthZenClient;
import io.github.authzenenforcer.core.enforce.EnforcementResult;
import io.github.authzenenforcer.core.enforce.ResourceInferrer;
import io.github.authzenenforcer.core.enforce.SubjectResolver;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Configuration properties of authzen-enforcer, under the prefix {@code authzen}.
 *
 * <p>Only {@code authzen.pdp.url} is required. A bean of the corresponding type replaces the
 * properties that configure it, for example a {@link SubjectResolver} bean the
 * {@code authzen.enforcer.subject.*} properties.
 */
@ConfigurationProperties("authzen")
public class AuthZenProperties {

    private final Pdp pdp = new Pdp();
    private final Enforcer enforcer = new Enforcer();
    private final Metrics metrics = new Metrics();
    private final Tracing tracing = new Tracing();

    /**
     * Creates the properties.
     */
    public AuthZenProperties() {
        // Bound by Spring Boot
    }

    /**
     * Returns the properties of the PDP connection.
     *
     * @return the properties
     */
    public Pdp getPdp() {
        return pdp;
    }

    /**
     * Returns the properties of enforcement.
     *
     * @return the properties
     */
    public Enforcer getEnforcer() {
        return enforcer;
    }

    /**
     * Returns the properties of the Micrometer metrics.
     *
     * @return the properties
     */
    public Metrics getMetrics() {
        return metrics;
    }

    /**
     * Returns the properties of the OpenTelemetry traces.
     *
     * @return the properties
     */
    public Tracing getTracing() {
        return tracing;
    }

    /**
     * Properties of the PDP connection, under {@code authzen.pdp}.
     */
    public static class Pdp {

        /**
         * Base URL of the PDP, such as https://pdp.example.com. Required: the application does not
         * start without it, unless it defines an AuthZenClient bean of its own.
         */
        private String url;

        /** Timeout for establishing a connection to the PDP. */
        private Duration connectTimeout = AuthZenClient.Builder.DEFAULT_CONNECT_TIMEOUT;

        /** Timeout of a call to the PDP, including its retries. */
        private Duration requestTimeout = AuthZenClient.Builder.DEFAULT_REQUEST_TIMEOUT;

        /** Maximum number of retries of a call that failed transiently, from 0 to 10. */
        private Integer maxRetries;

        /** Whether to discover the endpoints from the PDP's metadata. */
        private boolean discovery = true;

        /**
         * Registration of Spring Security's OAuth 2.0 client, under
         * spring.security.oauth2.client.registration, whose client credentials grant obtains the
         * PEP's token for the PDP. A CredentialProvider bean of the application takes precedence.
         */
        private String clientRegistrationId;

        /**
         * Creates the properties with their defaults.
         */
        public Pdp() {
            // Bound by Spring Boot
        }

        /**
         * Returns the base URL of the PDP.
         *
         * @return the URL, or {@code null} if not set
         */
        public String getUrl() {
            return url;
        }

        /**
         * Sets the base URL of the PDP.
         *
         * @param url the URL
         */
        public void setUrl(String url) {
            this.url = url;
        }

        /**
         * Returns the connect timeout.
         *
         * @return the timeout
         */
        public Duration getConnectTimeout() {
            return connectTimeout;
        }

        /**
         * Sets the connect timeout.
         *
         * @param connectTimeout the timeout
         */
        public void setConnectTimeout(Duration connectTimeout) {
            this.connectTimeout = connectTimeout;
        }

        /**
         * Returns the request timeout.
         *
         * @return the timeout
         */
        public Duration getRequestTimeout() {
            return requestTimeout;
        }

        /**
         * Sets the request timeout.
         *
         * @param requestTimeout the timeout
         */
        public void setRequestTimeout(Duration requestTimeout) {
            this.requestTimeout = requestTimeout;
        }

        /**
         * Returns the maximum number of retries.
         *
         * @return the number, or {@code null} for the client's default
         */
        public Integer getMaxRetries() {
            return maxRetries;
        }

        /**
         * Sets the maximum number of retries.
         *
         * @param maxRetries the number
         */
        public void setMaxRetries(Integer maxRetries) {
            this.maxRetries = maxRetries;
        }

        /**
         * Returns whether endpoints are discovered from the PDP's metadata.
         *
         * @return {@code true} if they are
         */
        public boolean isDiscovery() {
            return discovery;
        }

        /**
         * Sets whether endpoints are discovered from the PDP's metadata.
         *
         * @param discovery whether they are
         */
        public void setDiscovery(boolean discovery) {
            this.discovery = discovery;
        }

        /**
         * Returns the registration of Spring Security's OAuth 2.0 client that obtains the PEP's
         * token.
         *
         * @return the registration id, or {@code null} if not set
         */
        public String getClientRegistrationId() {
            return clientRegistrationId;
        }

        /**
         * Sets the registration of Spring Security's OAuth 2.0 client that obtains the PEP's token.
         *
         * @param clientRegistrationId the registration id
         */
        public void setClientRegistrationId(String clientRegistrationId) {
            this.clientRegistrationId = clientRegistrationId;
        }
    }

    /**
     * Properties of enforcement, under {@code authzen.enforcer}.
     */
    public static class Enforcer {

        /**
         * Whether to enforce every handler method, not only those annotated with @CheckPermission.
         * Handlers annotated with @SkipPermissionCheck, and routes matching exclude-paths, are left
         * out.
         */
        private boolean enforceAll;

        /**
         * Route patterns that enforce-all leaves out, such as /public/**. They are matched against
         * the route pattern of a handler, not against the request path. They do not apply to
         * handlers annotated with @CheckPermission.
         */
        private List<String> excludePaths = new ArrayList<>();

        /**
         * Explicit values of single routes, such as the action of POST /documents/{id}/cancel. They
         * win over what is inferred and lose to the values of @CheckPermission. An entry does not
         * make a route enforced; one that applies to no enforced route fails the startup.
         */
        private List<Route> routes = new ArrayList<>();

        /** HTTP status of a request for which the PDP gave no decision: 403 or 503. */
        private int errorStatus = EnforcementResult.FORBIDDEN;

        /**
         * Whether to let requests through when the PDP is unavailable. Applies to the whole
         * application and is logged; a deny of the PDP still denies.
         */
        private boolean failOpen;

        private final Anonymous anonymous = new Anonymous();
        private final Subject subject = new Subject();
        private final Resource resource = new Resource();

        /**
         * Creates the properties with their defaults.
         */
        public Enforcer() {
            // Bound by Spring Boot
        }

        /**
         * Returns whether every handler is enforced.
         *
         * @return {@code true} if every handler is
         */
        public boolean isEnforceAll() {
            return enforceAll;
        }

        /**
         * Sets whether every handler is enforced.
         *
         * @param enforceAll whether every handler is
         */
        public void setEnforceAll(boolean enforceAll) {
            this.enforceAll = enforceAll;
        }

        /**
         * Returns the route patterns that enforce-all leaves out.
         *
         * @return the patterns
         */
        public List<String> getExcludePaths() {
            return excludePaths;
        }

        /**
         * Sets the route patterns that enforce-all leaves out.
         *
         * @param excludePaths the patterns
         */
        public void setExcludePaths(List<String> excludePaths) {
            this.excludePaths = excludePaths;
        }

        /**
         * Returns the explicit values of single routes.
         *
         * @return the entries
         */
        public List<Route> getRoutes() {
            return routes;
        }

        /**
         * Sets the explicit values of single routes.
         *
         * @param routes the entries
         */
        public void setRoutes(List<Route> routes) {
            this.routes = routes;
        }

        /**
         * Returns the status of a request without a decision.
         *
         * @return 403 or 503
         */
        public int getErrorStatus() {
            return errorStatus;
        }

        /**
         * Sets the status of a request without a decision.
         *
         * @param errorStatus 403 or 503
         */
        public void setErrorStatus(int errorStatus) {
            this.errorStatus = errorStatus;
        }

        /**
         * Returns whether requests are let through when the PDP is unavailable.
         *
         * @return {@code true} for fail-open
         */
        public boolean isFailOpen() {
            return failOpen;
        }

        /**
         * Sets whether requests are let through when the PDP is unavailable.
         *
         * @param failOpen whether they are
         */
        public void setFailOpen(boolean failOpen) {
            this.failOpen = failOpen;
        }

        /**
         * Returns the properties of anonymous callers.
         *
         * @return the properties
         */
        public Anonymous getAnonymous() {
            return anonymous;
        }

        /**
         * Returns the properties of the subject.
         *
         * @return the properties
         */
        public Subject getSubject() {
            return subject;
        }

        /**
         * Returns the properties of the resource.
         *
         * @return the properties
         */
        public Resource getResource() {
            return resource;
        }
    }

    /**
     * Explicit values of a route, an entry of {@code authzen.enforcer.routes}. Every value is
     * optional, but an entry has at least one.
     *
     * <p>A resource id, a resource property or a context value that is exactly a path variable of the
     * pattern in braces, such as <code>&#123;id&#125;</code>, is the value of that variable in the
     * request. In YAML, such a value needs quotes. Any other value is literal.
     */
    public static class Route {

        /** Route pattern as the handler declares it, such as /documents/{id}/cancel. */
        private String pattern;

        /** HTTP methods the entry applies to; without them, it applies to every method. */
        private List<String> methods;

        /** Action name. */
        private String action;

        /** Resource type. */
        private String resourceType;

        /** Resource id: a literal or one path variable, such as {id}. */
        private String resourceId;

        /** Subject type. */
        private String subjectType;

        /**
         * Members of resource.properties: strings, numbers, booleans or path variables. Each one
         * replaces only the inferred property with the same name.
         */
        private Map<String, Object> resourceProperties = new LinkedHashMap<>();

        /** Members of the context: strings, numbers, booleans or path variables. */
        private Map<String, Object> context = new LinkedHashMap<>();

        /**
         * Creates an entry without values.
         */
        public Route() {
            // Bound by Spring Boot
        }

        /**
         * Returns the route pattern.
         *
         * @return the pattern
         */
        public String getPattern() {
            return pattern;
        }

        /**
         * Sets the route pattern.
         *
         * @param pattern the pattern
         */
        public void setPattern(String pattern) {
            this.pattern = pattern;
        }

        /**
         * Returns the HTTP methods the entry applies to.
         *
         * @return the methods, or {@code null} for every method
         */
        public List<String> getMethods() {
            return methods;
        }

        /**
         * Sets the HTTP methods the entry applies to.
         *
         * @param methods the methods
         */
        public void setMethods(List<String> methods) {
            this.methods = methods;
        }

        /**
         * Returns the action name.
         *
         * @return the name, or {@code null} to infer it
         */
        public String getAction() {
            return action;
        }

        /**
         * Sets the action name.
         *
         * @param action the name
         */
        public void setAction(String action) {
            this.action = action;
        }

        /**
         * Returns the resource type.
         *
         * @return the type, or {@code null} to infer it
         */
        public String getResourceType() {
            return resourceType;
        }

        /**
         * Sets the resource type.
         *
         * @param resourceType the type
         */
        public void setResourceType(String resourceType) {
            this.resourceType = resourceType;
        }

        /**
         * Returns the resource id.
         *
         * @return the id or a path variable in braces, or {@code null} to infer it
         */
        public String getResourceId() {
            return resourceId;
        }

        /**
         * Sets the resource id.
         *
         * @param resourceId the id or a path variable in braces
         */
        public void setResourceId(String resourceId) {
            this.resourceId = resourceId;
        }

        /**
         * Returns the subject type.
         *
         * @return the type, or {@code null} to infer it
         */
        public String getSubjectType() {
            return subjectType;
        }

        /**
         * Sets the subject type.
         *
         * @param subjectType the type
         */
        public void setSubjectType(String subjectType) {
            this.subjectType = subjectType;
        }

        /**
         * Returns the resource properties.
         *
         * @return the properties by name
         */
        public Map<String, Object> getResourceProperties() {
            return resourceProperties;
        }

        /**
         * Sets the resource properties.
         *
         * @param resourceProperties the properties by name
         */
        public void setResourceProperties(Map<String, Object> resourceProperties) {
            this.resourceProperties = resourceProperties;
        }

        /**
         * Returns the members of the context.
         *
         * @return the members by name
         */
        public Map<String, Object> getContext() {
            return context;
        }

        /**
         * Sets the members of the context.
         *
         * @param context the members by name
         */
        public void setContext(Map<String, Object> context) {
            this.context = context;
        }
    }

    /**
     * Properties of anonymous callers, under {@code authzen.enforcer.anonymous}.
     */
    public static class Anonymous {

        /**
         * Whether to ask the PDP about anonymous callers with the subject below. Otherwise they are
         * answered with 401 without asking it.
         */
        private boolean enabled;

        /** Type of the subject of anonymous callers. */
        private String type = "anonymous";

        /** Id of the subject of anonymous callers. */
        private String id = "anonymous";

        /**
         * Creates the properties with their defaults.
         */
        public Anonymous() {
            // Bound by Spring Boot
        }

        /**
         * Returns whether anonymous callers are evaluated.
         *
         * @return {@code true} if they are
         */
        public boolean isEnabled() {
            return enabled;
        }

        /**
         * Sets whether anonymous callers are evaluated.
         *
         * @param enabled whether they are
         */
        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        /**
         * Returns the subject type of anonymous callers.
         *
         * @return the type
         */
        public String getType() {
            return type;
        }

        /**
         * Sets the subject type of anonymous callers.
         *
         * @param type the type
         */
        public void setType(String type) {
            this.type = type;
        }

        /**
         * Returns the subject id of anonymous callers.
         *
         * @return the id
         */
        public String getId() {
            return id;
        }

        /**
         * Sets the subject id of anonymous callers.
         *
         * @param id the id
         */
        public void setId(String id) {
            this.id = id;
        }
    }

    /** Built-in sets of subject properties. */
    public enum SubjectProfile {

        /** No properties beyond those mapped explicitly; the profile for Keycloak as the PDP. */
        DEFAULT,

        /**
         * The roles and groups of a Keycloak access token, and type client for service accounts,
         * for Keycloak as the identity provider and another PDP. Keycloak as the PDP denies such
         * service accounts.
         */
        KEYCLOAK
    }

    /**
     * Properties of the subject, under {@code authzen.enforcer.subject}.
     */
    public static class Subject {

        /** Built-in set of subject properties. */
        private SubjectProfile profile = SubjectProfile.DEFAULT;

        /** Claim that holds the subject id. */
        private String idClaim = SubjectResolver.Builder.DEFAULT_ID_CLAIM;

        /** Subject type. */
        private String type = SubjectResolver.Builder.DEFAULT_TYPE;

        /**
         * Claims copied into subject properties, by property name. A claim nested in objects is
         * named by a dotted path, such as realm_access.roles.
         */
        private Map<String, String> properties = new LinkedHashMap<>();

        /** The caller's granted authorities as roles in a subject property. */
        private final Authorities authorities = new Authorities();

        /**
         * Creates the properties with their defaults.
         */
        public Subject() {
            // Bound by Spring Boot
        }

        /**
         * Returns the profile.
         *
         * @return the profile
         */
        public SubjectProfile getProfile() {
            return profile;
        }

        /**
         * Sets the profile.
         *
         * @param profile the profile
         */
        public void setProfile(SubjectProfile profile) {
            this.profile = profile;
        }

        /**
         * Returns the claim that holds the subject id.
         *
         * @return the claim name
         */
        public String getIdClaim() {
            return idClaim;
        }

        /**
         * Sets the claim that holds the subject id.
         *
         * @param idClaim the claim name
         */
        public void setIdClaim(String idClaim) {
            this.idClaim = idClaim;
        }

        /**
         * Returns the subject type.
         *
         * @return the type
         */
        public String getType() {
            return type;
        }

        /**
         * Sets the subject type.
         *
         * @param type the type
         */
        public void setType(String type) {
            this.type = type;
        }

        /**
         * Returns the claims copied into subject properties.
         *
         * @return dotted claim paths by property name
         */
        public Map<String, String> getProperties() {
            return properties;
        }

        /**
         * Sets the claims copied into subject properties.
         *
         * @param properties dotted claim paths by property name
         */
        public void setProperties(Map<String, String> properties) {
            this.properties = properties;
        }

        /**
         * Returns the mapping of the caller's granted authorities.
         *
         * @return the mapping
         */
        public Authorities getAuthorities() {
            return authorities;
        }
    }

    /**
     * The caller's granted authorities as roles in a subject property, under
     * {@code authzen.enforcer.subject.authorities}, for PDPs that evaluate the roles a request
     * carries.
     */
    public static class Authorities {

        /**
         * Subject property that holds the roles, such as roles. Its name is used as it is: a dot
         * makes no nested object. Unset, the authorities are not sent.
         */
        private String property;

        /**
         * Prefix of the authorities that count as roles, such as ROLE_, which is removed. Unset,
         * every authority counts, scopes such as SCOPE_read and factors such as FACTOR_BEARER
         * included.
         */
        private String prefix;

        /**
         * Creates the properties with their defaults.
         */
        public Authorities() {
            // Bound by Spring Boot
        }

        /**
         * Returns the subject property that holds the roles.
         *
         * @return the property name, or null if the authorities are not sent
         */
        public String getProperty() {
            return property;
        }

        /**
         * Sets the subject property that holds the roles.
         *
         * @param property the property name
         */
        public void setProperty(String property) {
            this.property = property;
        }

        /**
         * Returns the prefix of the authorities that count as roles.
         *
         * @return the prefix, or null if every authority counts
         */
        public String getPrefix() {
            return prefix;
        }

        /**
         * Sets the prefix of the authorities that count as roles.
         *
         * @param prefix the prefix
         */
        public void setPrefix(String prefix) {
            this.prefix = prefix;
        }
    }

    /**
     * Properties of the resource, under {@code authzen.enforcer.resource}.
     */
    public static class Resource {

        /** Whether to turn plural route segments into singular resource types. */
        private boolean singularize;

        /** Maximum length of a resource id taken from a path variable; longer ones are denied. */
        private int maxIdLength = ResourceInferrer.Builder.DEFAULT_MAX_ID_LENGTH;

        /** Resource types by route segment, such as analyses: analysis. */
        private Map<String, String> typeNames = new LinkedHashMap<>();

        /**
         * Resource type of a collection route, such as GET /documents; the id is the type of its
         * resources. Use a type that no single resource has.
         */
        private String collectionType = ResourceInferrer.Builder.DEFAULT_COLLECTION_TYPE;

        /**
         * How long a request waits for the ResourcePropertyLoader bean, if there is one; then the
         * request fails.
         */
        private Duration loadTimeout =
                io.github.authzenenforcer.core.enforce.Enforcer.Builder.DEFAULT_RESOURCE_PROPERTY_TIMEOUT;

        /**
         * Creates the properties with their defaults.
         */
        public Resource() {
            // Bound by Spring Boot
        }

        /**
         * Returns whether route segments are singularized.
         *
         * @return {@code true} if they are
         */
        public boolean isSingularize() {
            return singularize;
        }

        /**
         * Sets whether route segments are singularized.
         *
         * @param singularize whether they are
         */
        public void setSingularize(boolean singularize) {
            this.singularize = singularize;
        }

        /**
         * Returns the maximum length of a resource id.
         *
         * @return the length
         */
        public int getMaxIdLength() {
            return maxIdLength;
        }

        /**
         * Sets the maximum length of a resource id.
         *
         * @param maxIdLength the length
         */
        public void setMaxIdLength(int maxIdLength) {
            this.maxIdLength = maxIdLength;
        }

        /**
         * Returns the resource type of collection routes.
         *
         * @return the type
         */
        public String getCollectionType() {
            return collectionType;
        }

        /**
         * Sets the resource type of collection routes.
         *
         * @param collectionType the type
         */
        public void setCollectionType(String collectionType) {
            this.collectionType = collectionType;
        }

        /**
         * Returns the resource types by route segment.
         *
         * @return the types
         */
        public Map<String, String> getTypeNames() {
            return typeNames;
        }

        /**
         * Sets the resource types by route segment.
         *
         * @param typeNames the types
         */
        public void setTypeNames(Map<String, String> typeNames) {
            this.typeNames = typeNames;
        }

        /**
         * Returns how long a request waits for the resource property loader.
         *
         * @return the timeout
         */
        public Duration getLoadTimeout() {
            return loadTimeout;
        }

        /**
         * Sets how long a request waits for the resource property loader.
         *
         * @param loadTimeout the timeout
         */
        public void setLoadTimeout(Duration loadTimeout) {
            this.loadTimeout = loadTimeout;
        }
    }

    /**
     * Properties of the Micrometer metrics, under {@code authzen.metrics}. They apply when
     * authzen-enforcer-micrometer is present and the application has a MeterRegistry bean.
     */
    public static class Metrics {

        /** Whether to record metrics of the client and the enforcer. */
        private boolean enabled = true;

        /**
         * Whether to tag authzen.client.calls with resource.type; only for few and fixed resource
         * types.
         */
        private boolean resourceTypeTag;

        /** Whether to tag authzen.client.calls with action.name; only for few and fixed action names. */
        private boolean actionNameTag;

        /**
         * Creates the properties with their defaults.
         */
        public Metrics() {
            // Bound by Spring Boot
        }

        /**
         * Returns whether metrics are recorded.
         *
         * @return {@code true} if they are
         */
        public boolean isEnabled() {
            return enabled;
        }

        /**
         * Sets whether metrics are recorded.
         *
         * @param enabled whether they are
         */
        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        /**
         * Returns whether calls are tagged with the resource type.
         *
         * @return {@code true} if they are
         */
        public boolean isResourceTypeTag() {
            return resourceTypeTag;
        }

        /**
         * Sets whether calls are tagged with the resource type.
         *
         * @param resourceTypeTag whether they are
         */
        public void setResourceTypeTag(boolean resourceTypeTag) {
            this.resourceTypeTag = resourceTypeTag;
        }

        /**
         * Returns whether calls are tagged with the action name.
         *
         * @return {@code true} if they are
         */
        public boolean isActionNameTag() {
            return actionNameTag;
        }

        /**
         * Sets whether calls are tagged with the action name.
         *
         * @param actionNameTag whether they are
         */
        public void setActionNameTag(boolean actionNameTag) {
            this.actionNameTag = actionNameTag;
        }
    }

    /**
     * Properties of the OpenTelemetry traces, under {@code authzen.tracing}. They apply when
     * authzen-enforcer-opentelemetry is present and the application has an OpenTelemetry bean.
     */
    public static class Tracing {

        /** Whether to trace the calls to the PDP and send their trace context to it. */
        private boolean enabled = true;

        /** Whether spans carry authzen.resource.type. */
        private boolean resourceTypeAttribute = true;

        /** Whether spans carry authzen.action.name. */
        private boolean actionNameAttribute = true;

        /**
         * Creates the properties with their defaults.
         */
        public Tracing() {
            // Bound by Spring Boot
        }

        /**
         * Returns whether calls are traced.
         *
         * @return {@code true} if they are
         */
        public boolean isEnabled() {
            return enabled;
        }

        /**
         * Sets whether calls are traced.
         *
         * @param enabled whether they are
         */
        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        /**
         * Returns whether spans carry the resource type.
         *
         * @return {@code true} if they do
         */
        public boolean isResourceTypeAttribute() {
            return resourceTypeAttribute;
        }

        /**
         * Sets whether spans carry the resource type.
         *
         * @param resourceTypeAttribute whether they do
         */
        public void setResourceTypeAttribute(boolean resourceTypeAttribute) {
            this.resourceTypeAttribute = resourceTypeAttribute;
        }

        /**
         * Returns whether spans carry the action name.
         *
         * @return {@code true} if they do
         */
        public boolean isActionNameAttribute() {
            return actionNameAttribute;
        }

        /**
         * Sets whether spans carry the action name.
         *
         * @param actionNameAttribute whether they do
         */
        public void setActionNameAttribute(boolean actionNameAttribute) {
            this.actionNameAttribute = actionNameAttribute;
        }
    }
}
