package com.netflix.jifa.security;

import com.netflix.springboot.sso.caller.SsoCaller;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

import java.util.List;

/**
 * Netflix security configuration for JIFA.
 *
 * <p>Spring Boot loads this class from the Netflix-owned
 * {@code META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports} file. It composes
 * with the upstream JIFA configuration and changes no upstream file.</p>
 */
@AutoConfiguration
@ConditionalOnClass(SsoCaller.class)
public class NetflixSecurityAutoConfiguration {

    /** Origins allowed to open the STOMP endpoint. Read by the upstream {@code StompConfigurer}. */
    public static final String STOMP_ALLOWED_ORIGINS = "jifa.stomp-allowed-origins";

    public NetflixSecurityAutoConfiguration(Environment environment) {
        requireExplicitStompOrigins(environment);
    }

    /**
     * Fails startup unless the STOMP origins are set explicitly.
     *
     * <p>The upstream default is {@code *}. Netflix deployments must list the JIFA origins instead.</p>
     */
    static void requireExplicitStompOrigins(Environment environment) {
        List<String> origins = Binder.get(environment)
                                     .bind(STOMP_ALLOWED_ORIGINS, Bindable.listOf(String.class))
                                     .orElse(List.of());
        if (origins.isEmpty()) {
            throw new IllegalStateException(STOMP_ALLOWED_ORIGINS + " must list the JIFA origins");
        }
        for (String origin : origins) {
            if (origin == null || origin.isBlank() || origin.contains("*")) {
                throw new IllegalStateException(
                        STOMP_ALLOWED_ORIGINS + " must list explicit origins, without wildcards: " + origins);
            }
        }
    }
}
