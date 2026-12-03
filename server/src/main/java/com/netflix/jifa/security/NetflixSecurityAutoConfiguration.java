package com.netflix.jifa.security;

import com.netflix.gandalf.agent.AuthorizationClient;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcer;
import com.netflix.springboot.sso.caller.SsoCaller;
import org.eclipse.jifa.autoconfigure.JifaServiceAutoConfiguration;
import org.eclipse.jifa.server.repository.ExternalLoginDataRepo;
import org.eclipse.jifa.server.repository.LoginDataRepo;
import org.eclipse.jifa.server.repository.UserRepo;
import org.eclipse.jifa.server.service.CipherService;
import org.eclipse.jifa.server.service.JwtService;
import org.eclipse.jifa.server.service.impl.UserServiceImpl;
import com.netflix.jifa.flamecommander.FlameCommanderEventClient;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterProperties;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.core.env.Environment;
import org.springframework.messaging.simp.config.ChannelRegistration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.socket.config.annotation.WebSocketMessageBrokerConfigurer;

import java.util.List;

/**
 * Netflix security configuration for JIFA.
 *
 * <p>Spring Boot loads this class from the Netflix-owned
 * {@code META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports} file. It composes
 * with the upstream JIFA configuration and changes no upstream file.</p>
 */
@AutoConfiguration(after = JifaServiceAutoConfiguration.class)
@ConditionalOnClass(SsoCaller.class)
// Upstream enables method security only with its own filter chain, which Netflix turns off.
@EnableMethodSecurity
public class NetflixSecurityAutoConfiguration {

    /** Origins allowed to open the STOMP endpoint. Read by the upstream {@code StompConfigurer}. */
    public static final String STOMP_ALLOWED_ORIGINS = "jifa.stomp-allowed-origins";

    /** Members of this group may complete a Stairmaster step-up when Gandalf denies access. */
    public static final String STEP_UP_ELIGIBILITY_GROUP = "${fc.adminGroup}";

    public NetflixSecurityAutoConfiguration(Environment environment) {
        requireExplicitStompOrigins(environment);
    }

    /**
     * The Gandalf client. Tests replace it, because the constructor and {@code status()} reach the Gandalf agent.
     */
    @Bean
    @ConditionalOnMissingBean
    public AuthorizationClient gandalfAuthorizationClient() {
        AuthorizationClient client = new AuthorizationClient();
        client.status();
        return client;
    }

    @Bean
    @ConditionalOnMissingBean
    public FlameCommanderEventClient flameCommanderEventClient(
            @Value("${fc.flamecommanderApi}") String flameCommanderApi) {
        return new FlameCommanderEventClient(flameCommanderApi);
    }

    /**
     * The per-dump access decision. {@code @PreAuthorize} expressions call it as {@code @heapDumpAccess}.
     */
    @Bean
    public HeapDumpAccess heapDumpAccess(AuthorizationClient gandalf,
                                         StepUpEnforcer stepUpEnforcer,
                                         FlameCommanderEventClient flameCommander,
                                         @Value("${fc.authPolicyPrefix}") String authPolicyPrefix) {
        return new HeapDumpAccess(gandalf, stepUpEnforcer, flameCommander, authPolicyPrefix);
    }

    /**
     * Maps the SBN caller to a JIFA user, and {@code fc.adminGroup} to the local JIFA admin flag.
     *
     * <p>It replaces the upstream {@code UserServiceImpl} wherever a {@code UserService} is injected. It needs the
     * upstream user beans, which every JIFA server context has.</p>
     */
    @Bean
    @Primary
    @ConditionalOnBean(UserServiceImpl.class)
    public NetflixUserService netflixUserService(TransactionTemplate transactionTemplate,
                                                 UserRepo userRepo,
                                                 LoginDataRepo loginDataRepo,
                                                 ExternalLoginDataRepo externalLoginDataRepo,
                                                 CipherService cipherService,
                                                 PasswordEncoder encoder,
                                                 JwtService jwtService,
                                                 @Value(STEP_UP_ELIGIBILITY_GROUP) String adminGroup) {
        return new NetflixUserService(transactionTemplate, userRepo, loginDataRepo, externalLoginDataRepo,
                                      cipherService, encoder, jwtService, adminGroup);
    }

    /**
     * Maps the access denials to REST responses, before the upstream exception handler.
     */
    @Bean
    public NetflixExceptionHandler netflixExceptionHandler() {
        return new NetflixExceptionHandler();
    }

    /**
     * Adds the step-up authorities to each HTTP request.
     *
     * <p>The filter runs right after the Spring Security filter chain, which authenticates the caller.</p>
     */
    @Bean
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    public FilterRegistrationBean<StepUpAuthenticationFilter> stepUpAuthenticationFilter(
            SecurityFilterProperties securityFilterProperties,
            @Value(STEP_UP_ELIGIBILITY_GROUP) String eligibilityGroup) {
        FilterRegistrationBean<StepUpAuthenticationFilter> registration = new FilterRegistrationBean<>(
                new StepUpAuthenticationFilter(SecurityContextHolder.getContextHolderStrategy(), eligibilityGroup));
        // The Spring Security chain runs at the configured order. SBN registers its
        // PerRequestSecurityContextFilter one place later, so the step-up filter takes the next place
        // and reads a caller context that both have already populated.
        registration.setOrder(securityFilterProperties.getOrder() + 2);
        return registration;
    }

    /**
     * Adds the step-up authorities to each STOMP {@code SEND} message.
     */
    @Bean
    public WebSocketMessageBrokerConfigurer stepUpChannelInterceptorConfigurer(
            @Value(STEP_UP_ELIGIBILITY_GROUP) String eligibilityGroup) {
        StepUpChannelInterceptor interceptor = new StepUpChannelInterceptor(eligibilityGroup);
        return new WebSocketMessageBrokerConfigurer() {
            @Override
            public void configureClientInboundChannel(ChannelRegistration registration) {
                registration.interceptors(interceptor);
            }
        };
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
