package com.netflix.jifa.security;

import com.netflix.infosec.stairmaster.enforcement.client.StepUpConstants;
import com.netflix.springboot.sso.caller.SsoCaller;
import org.eclipse.jifa.server.netflix.test.TestIdentity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;

import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The REST filter adds the step-up authorities for one request, and restores the previous context.
 */
public class TestStepUpAuthenticationFilter {

    private static final String GROUP = "stepup-admins@example.com";

    private final SecurityContextHolderStrategy holder = SecurityContextHolder.getContextHolderStrategy();

    private final StepUpAuthenticationFilter filter = new StepUpAuthenticationFilter(holder, GROUP);

    @AfterEach
    public void after() {
        holder.clearContext();
    }

    @Test
    public void stepUpHeaderIsAttachedForTheRequestOnly() throws Exception {
        SecurityContext previous = authenticate(TestIdentity.caller("alice@example.com", null));
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME, "header.payload.signature");

        Authentication seen = run(request);

        StepUpSsoCaller enriched = assertInstanceOf(StepUpSsoCaller.class, seen);
        assertTrue(enriched.getStepUpAuthority().isPresent());
        assertFalse(enriched.isStepUpEligible());
        assertSame(previous, holder.getContext(), "the previous context was not restored");
    }

    @Test
    public void groupMemberIsEnrichedWithoutAHeader() throws Exception {
        SecurityContext previous = authenticate(TestIdentity.caller("admin@example.com", GROUP));

        StepUpSsoCaller enriched = assertInstanceOf(StepUpSsoCaller.class, run(new MockHttpServletRequest()));

        assertTrue(enriched.isStepUpEligible());
        assertTrue(enriched.getStepUpAuthority().isEmpty());
        assertSame(previous, holder.getContext());
    }

    @Test
    public void nothingToAddLeavesTheContextAlone() throws Exception {
        SsoCaller caller = TestIdentity.caller("alice@example.com", null);
        SecurityContext previous = authenticate(caller);

        assertSame(caller, run(new MockHttpServletRequest()));
        assertSame(previous, holder.getContext());
    }

    @Test
    public void unauthenticatedRequestPassesThrough() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME, "header.payload.signature");

        assertNull(run(request));
    }

    private SecurityContext authenticate(Authentication authentication) {
        SecurityContext context = holder.createEmptyContext();
        context.setAuthentication(authentication);
        holder.setContext(context);
        return context;
    }

    private Authentication run(MockHttpServletRequest request) throws Exception {
        AtomicReference<Authentication> seen = new AtomicReference<>();
        filter.doFilter(request, new MockHttpServletResponse(),
                        (req, res) -> seen.set(holder.getContext().getAuthentication()));
        return seen.get();
    }
}
