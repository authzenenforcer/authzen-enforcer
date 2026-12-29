package io.github.authzenenforcer.spring.internal;

import io.github.authzenenforcer.spring.CheckPermission;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.util.ClassUtils;
import org.springframework.util.ReflectionUtils;

import java.lang.System.Logger.Level;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/**
 * Warns at startup about beans annotated with {@link CheckPermission} that nothing enforces: beans
 * that are not controllers, and every bean of an application without Spring MVC or Spring WebFlux
 * enforcement.
 */
public final class UnenforcedAnnotationsCheck implements SmartInitializingSingleton {

    private static final System.Logger LOGGER = System.getLogger(UnenforcedAnnotationsCheck.class.getName());

    private final ConfigurableListableBeanFactory beans;
    private final ObjectProvider<EnforcedHandlerTypes> enforced;
    private final ConfiguredRoutes routes;

    /**
     * Creates the check.
     *
     * @param beans    the bean factory
     * @param enforced the types a web integration enforces, if there is one
     * @param routes   the explicit values of single routes, which a web integration uses
     */
    public UnenforcedAnnotationsCheck(ConfigurableListableBeanFactory beans,
            ObjectProvider<EnforcedHandlerTypes> enforced, ConfiguredRoutes routes) {
        this.beans = beans;
        this.enforced = enforced;
        this.routes = routes;
    }

    @Override
    public void afterSingletonsInstantiated() {
        EnforcedHandlerTypes integration = enforced.getIfAvailable();
        Set<EnforcedHandlerTypes.Handler> handlers = integration != null ? integration.handlers() : Set.of();
        String why = integration != null
                ? "only handler methods of controllers are enforced"
                : "this application has no Spring MVC or Spring WebFlux enforcement";
        // Not a failure: the same configuration may serve a web application and a job or a test without one
        if (integration == null && !routes.isEmpty()) {
            LOGGER.log(Level.WARNING, ConfiguredRoutes.PROPERTY + " has no effect: " + why);
        }
        Arrays.stream(beans.getBeanDefinitionNames())
                .map(this::type)
                .filter(type -> type != null && !type.getName().startsWith("org.springframework."))
                .map(ClassUtils::getUserClass)
                .distinct()
                .forEach(type -> check(type, handlers, why));
    }

    // A method annotated directly, or any method of a class annotated as a whole, that is no handler
    private static void check(Class<?> type, Set<EnforcedHandlerTypes.Handler> handlers, String why) {
        List<Method> methods = Arrays.asList(
                ReflectionUtils.getUniqueDeclaredMethods(type, ReflectionUtils.USER_DECLARED_METHODS));
        boolean hasHandlers = methods.stream()
                .anyMatch(method -> handlers.contains(new EnforcedHandlerTypes.Handler(type, method)));
        if (AnnotatedElementUtils.hasAnnotation(type, CheckPermission.class) && !hasHandlers) {
            LOGGER.log(Level.WARNING, "@CheckPermission on " + type.getName() + " is not enforced: " + why);
            return;
        }
        methods.stream()
                .filter(method -> AnnotatedElementUtils.hasAnnotation(method, CheckPermission.class)
                        && !handlers.contains(new EnforcedHandlerTypes.Handler(type, method)))
                .forEach(method -> LOGGER.log(Level.WARNING, "@CheckPermission on " + type.getName() + "."
                        + method.getName() + " is not enforced: " + why));
    }

    private Class<?> type(String name) {
        try {
            return beans.getType(name, false);
        } catch (RuntimeException e) {
            // A bean whose type cannot be determined without creating it is not checked
            return null;
        }
    }

}
