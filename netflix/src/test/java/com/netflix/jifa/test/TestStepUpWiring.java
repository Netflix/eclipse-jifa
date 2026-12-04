package com.netflix.jifa.test;

import org.eclipse.jifa.server.Launcher;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcer;
import com.netflix.jifa.security.StepUpAuthenticationFilter;
import com.netflix.jifa.security.StepUpAuthority;
import com.netflix.jifa.security.StepUpSsoCaller;
import com.netflix.springboot.sso.caller.SsoCaller;
import com.netflix.springboot.sso.caller.SsoCallerResolver;
import com.netflix.springboot.sso.ingress.config.AppIngressSsoConfigurer;
import org.eclipse.jifa.server.service.AnalysisApiService;
import com.netflix.jifa.flamecommander.FlameCommanderEventClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.boot.web.servlet.DelegatingFilterProxyRegistrationBean;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletContextInitializer;
import org.springframework.boot.web.servlet.ServletContextInitializerBeans;
import org.springframework.context.ApplicationContext;
import org.springframework.core.Ordered;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.FilterChainProxy;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.boot.test.context.SpringBootTest.WebEnvironment.DEFINED_PORT;

/**
 * Guards the assumptions that the step-up components make about the real SBN and Stairmaster wiring.
 *
 * <p>The test context loads the real SBN security configuration. Only the identity source differs: the test
 * chain turns test headers into an {@code SsoCaller}. These tests check the parts that do not depend on the
 * identity source.</p>
 */
@SpringBootTest(classes = {Launcher.class, TestIdentitySecurityConfiguration.class}, webEnvironment = DEFINED_PORT)
public class TestStepUpWiring {

    // Same mocks as the other full-context STOMP tests, so Spring reuses the cached context.
    @MockitoBean
    private AnalysisApiService apiService;

    @MockitoBean
    private FlameCommanderEventClient gandalfUserAccessService;

    @MockitoBean
    private com.netflix.gandalf.agent.AuthorizationClient gandalfAuthorizationClient;

    @Autowired
    private ApplicationContext context;

    @Autowired
    private StepUpEnforcer stepUpEnforcer;

    @Autowired
    private SsoCallerResolver ssoCallerResolver;

    @Autowired
    private org.eclipse.jifa.server.service.UserService userService;

    @Value("${fc.adminGroup}")
    private String adminGroup;

    @AfterEach
    public void after() {
        SecurityContextHolder.clearContext();
    }

    /**
     * SBN authenticates the caller inside {@code springSecurityFilterChain}. The step-up filter must run after it.
     * An SBN upgrade that moves authentication out of that chain must fail this test.
     */
    @Test
    public void stepUpFilterRunsAfterAllSbnAuthentication() {
        List<ServletContextInitializer> initializers = new ArrayList<>();
        new ServletContextInitializerBeans(context).forEach(initializers::add);

        int securityChainOrder = initializers.stream()
                                             .filter(DelegatingFilterProxyRegistrationBean.class::isInstance)
                                             .map(DelegatingFilterProxyRegistrationBean.class::cast)
                                             .filter(r -> "springSecurityFilterChain".equals(r.getFilterName()))
                                             .mapToInt(DelegatingFilterProxyRegistrationBean::getOrder)
                                             .findFirst()
                                             .orElseThrow(() -> new AssertionError("springSecurityFilterChain is not registered"));

        int stepUpFilterOrder = initializers.stream()
                                            .filter(FilterRegistrationBean.class::isInstance)
                                            .map(FilterRegistrationBean.class::cast)
                                            .filter(r -> r.getFilter() instanceof StepUpAuthenticationFilter)
                                            .mapToInt(FilterRegistrationBean::getOrder)
                                            .findFirst()
                                            .orElseThrow(() -> new AssertionError("StepUpAuthenticationFilter is not registered"));

        assertTrue(stepUpFilterOrder > securityChainOrder,
                   "step-up filter order " + stepUpFilterOrder + " must be after the security chain " + securityChainOrder);

        // SBN's ingress authentication is a chain inside springSecurityFilterChain.
        FilterChainProxy proxy = context.getBean(FilterChainProxy.class);
        assertTrue(proxy.getFilterChains().stream().anyMatch(AppIngressSsoConfigurer.class::isInstance),
                   "SBN's AppIngressSsoConfigurer is not inside springSecurityFilterChain");

        // SBN registers PerRequestSecurityContextFilter outside springSecurityFilterChain. Every such
        // filter must run before the step-up filter, which reads the caller that they establish.
        //
        // XAccessTokenWarningFilter is the one exception. It only logs a warning and counts a metric,
        // it never reads or writes the security context, and SBN registers it at LOWEST_PRECEDENCE.
        // Remove it from this set if it ever gains authentication behaviour.
        Set<String> nonAuthenticatingFilters =
                Set.of("com.netflix.springboot.sso.ingress.migration.XAccessTokenWarningFilter");

        for (ServletContextInitializer initializer : initializers) {
            if (initializer instanceof FilterRegistrationBean<?> registration) {
                String filter = registration.getFilter().getClass().getName();
                if (!filter.startsWith("com.netflix.springboot.sso")
                    && !filter.startsWith("org.springframework.security")) {
                    continue;
                }
                if (nonAuthenticatingFilters.contains(filter)) {
                    continue;
                }
                int order = ((Ordered) registration).getOrder();
                assertTrue(order < stepUpFilterOrder,
                           "authentication filter " + filter + " at order " + order
                           + " must run before the step-up filter at order " + stepUpFilterOrder);
            }
        }
    }

    /**
     * The Netflix user service replaces the upstream one wherever a {@code UserService} is injected.
     */
    @Test
    public void netflixUserServiceReplacesTheDefaultUserService() {
        assertInstanceOf(com.netflix.jifa.security.NetflixUserService.class, userService);

        SecurityContextHolder.getContext().setAuthentication(TestIdentity.caller("admin@example.com", adminGroup));
        assertEquals("admin@example.com", userService.getCurrentUser().getName());
        assertTrue(userService.getCurrentUser().isAdmin());
        assertTrue(userService.getCurrentUserRef().isAdmin());
    }

    /**
     * Stairmaster resolves the caller's user id from the {@code SecurityContext}. The wrapper must give the same
     * answer as the original caller.
     */
    @Test
    public void stairmasterResolvesTheSameUserFromTheWrapper() throws Exception {
        SsoCaller caller = TestIdentity.caller("admin@example.com", adminGroup);
        Authentication wrapped = StepUpSsoCaller.enrich(caller, adminGroup,
                                                        StepUpAuthority.ofPresentedToken("header.payload.signature"));
        assertInstanceOf(StepUpSsoCaller.class, wrapped);

        String original = stairmasterCallerUserId(caller);
        String throughWrapper = stairmasterCallerUserId(wrapped);

        assertNotNull(original);
        assertEquals("uid-admin@example.com", original);
        assertEquals(original, throughWrapper);
    }

    /**
     * SBN's caller resolver returns the wrapper, with the same identities as the original caller.
     */
    @Test
    public void sbnCallerResolverSeesTheWrapper() {
        SsoCaller caller = TestIdentity.caller("admin@example.com", adminGroup);
        Authentication wrapped = StepUpSsoCaller.enrich(caller, adminGroup, null);
        SecurityContextHolder.getContext().setAuthentication(wrapped);

        SsoCaller resolved = assertInstanceOf(SsoCaller.class, ssoCallerResolver.get());

        assertSame(caller.getInitial(), resolved.getInitial());
        assertSame(caller.getDirect(), resolved.getDirect());
    }

    /**
     * Calls Stairmaster's own caller lookup. It reads the {@code SecurityContext} and makes no network call.
     */
    private String stairmasterCallerUserId(Authentication authentication) throws Exception {
        SecurityContextHolder.getContext().setAuthentication(authentication);
        StepUpEnforcer.StepUpEnforcement enforcement = stepUpEnforcer.requireStepUp();
        Method lookup = enforcement.getClass().getDeclaredMethod("getCallerUserId");
        lookup.setAccessible(true);
        return (String) lookup.invoke(enforcement);
    }
}
