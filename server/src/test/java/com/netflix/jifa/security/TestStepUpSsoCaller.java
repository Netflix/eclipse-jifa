package com.netflix.jifa.security;

import com.netflix.springboot.sso.caller.CallerIdentity;
import com.netflix.springboot.sso.caller.SsoCaller;
import org.eclipse.jifa.server.netflix.test.TestIdentity;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * {@link StepUpSsoCaller} adds the step-up authorities and passes everything else through.
 */
@SuppressWarnings("deprecation")
public class TestStepUpSsoCaller {

    private static final String GROUP = "stepup-admins@example.com";

    private static final String TOKEN = "header.payload.signature";

    @Test
    public void otherAuthenticationsPassThroughUnchanged() {
        Authentication other = new UsernamePasswordAuthenticationToken("alice", "secret", List.of());
        assertSame(other, StepUpSsoCaller.enrich(other, GROUP, StepUpAuthority.ofPresentedToken(TOKEN)));
        assertNull(StepUpSsoCaller.enrich(null, GROUP, StepUpAuthority.ofPresentedToken(TOKEN)));
    }

    @Test
    public void callerWithNothingToAddIsReturnedUnchanged() {
        SsoCaller caller = TestIdentity.caller("alice@example.com", "other@example.com");
        assertSame(caller, StepUpSsoCaller.enrich(caller, GROUP, null));
    }

    @Test
    public void groupMemberGetsTheEligibilityAuthority() {
        SsoCaller caller = TestIdentity.caller("admin@example.com", GROUP);

        StepUpSsoCaller enriched = assertInstanceOf(StepUpSsoCaller.class, StepUpSsoCaller.enrich(caller, GROUP, null));

        assertTrue(enriched.isStepUpEligible());
        assertTrue(enriched.getAuthorities().contains(StepUpSsoCaller.STEP_UP_ELIGIBLE));
        assertTrue(enriched.getStepUpAuthority().isEmpty());
    }

    @Test
    public void presentedTokenBecomesAStepUpAuthority() {
        SsoCaller caller = TestIdentity.caller("alice@example.com", null);

        StepUpSsoCaller enriched = assertInstanceOf(StepUpSsoCaller.class,
                                                    StepUpSsoCaller.enrich(caller, GROUP, StepUpAuthority.ofPresentedToken(TOKEN)));

        assertFalse(enriched.isStepUpEligible());
        assertTrue(enriched.getStepUpAuthority().isPresent());
        assertTrue(enriched.getAuthorities().stream().anyMatch(StepUpAuthority.class::isInstance));
    }

    @Test
    public void initialIdentityAuthoritiesAreKept() {
        SsoCaller caller = mock(SsoCaller.class);
        CallerIdentity identity = mock(CallerIdentity.class);
        when(caller.getInitial()).thenReturn(identity);
        when(identity.getUser()).thenReturn(Optional.empty());
        when(identity.getAuthorities()).thenAnswer(i -> List.of(StepUpSsoCaller.STEP_UP_ELIGIBLE));

        Authentication enriched = StepUpSsoCaller.enrich(caller, GROUP, StepUpAuthority.ofPresentedToken(TOKEN));

        assertEquals(2, enriched.getAuthorities().size());
        // SBN deprecates the caller-level authorities, and logs a warning when they are read.
        verify(caller, never()).getAuthorities();
    }

    @Test
    public void authoritiesOfARawCallerAvoidTheDeprecatedLookup() {
        SsoCaller caller = mock(SsoCaller.class);
        CallerIdentity identity = mock(CallerIdentity.class);
        when(caller.getInitial()).thenReturn(identity);
        when(identity.getAuthorities()).thenAnswer(i -> List.of(StepUpSsoCaller.STEP_UP_ELIGIBLE));

        assertEquals(List.of(StepUpSsoCaller.STEP_UP_ELIGIBLE), List.copyOf(StepUpSsoCaller.authoritiesOf(caller)));
        verify(caller, never()).getAuthorities();
    }

    @Test
    public void authoritiesOfOtherAuthenticationsAreTheirOwn() {
        Authentication other = new TestingAuthenticationToken("alice", null, "ROLE_X");

        assertEquals("ROLE_X", StepUpSsoCaller.authoritiesOf(other).iterator().next().getAuthority());
    }

    @Test
    public void callerWithoutAnInitialIdentityHasNoAuthorities() {
        SsoCaller caller = mock(SsoCaller.class);

        assertTrue(StepUpSsoCaller.authoritiesOf(caller).isEmpty());
    }

    @Test
    public void everyCallerMethodPassesThrough() {
        SsoCaller caller = TestIdentity.caller("admin@example.com", GROUP);

        StepUpSsoCaller enriched = assertInstanceOf(StepUpSsoCaller.class,
                                                    StepUpSsoCaller.enrich(caller, GROUP, StepUpAuthority.ofPresentedToken(TOKEN)));

        assertEquals(caller.getName(), enriched.getName());
        assertSame(caller.getInitial(), enriched.getInitial());
        assertSame(caller.getDirect(), enriched.getDirect());
        assertEquals(caller.getRealm(), enriched.getRealm());
        assertEquals(caller.getRequestE2EToken(), enriched.getRequestE2EToken());
        assertEquals(caller.getPrincipal(), enriched.getPrincipal());
        assertEquals(caller.getCredentials(), enriched.getCredentials());
        assertEquals(caller.getDetails(), enriched.getDetails());
        assertEquals(caller.isAuthenticated(), enriched.isAuthenticated());
    }

    @Test
    public void enrichingAgainReplacesTheAddedAuthoritiesWithoutNesting() {
        SsoCaller caller = TestIdentity.caller("alice@example.com", null);
        Authentication first = StepUpSsoCaller.enrich(caller, GROUP, StepUpAuthority.ofPresentedToken(TOKEN));

        Authentication second = StepUpSsoCaller.enrich(first, GROUP, null);

        assertSame(caller, second);
    }

    @Test
    public void applicationIdentityIsNeverEligible() {
        SsoCaller caller = mock(SsoCaller.class);
        CallerIdentity app = mock(CallerIdentity.class);
        when(caller.getInitial()).thenReturn(app);
        when(app.getUser()).thenReturn(Optional.empty());

        assertSame(caller, StepUpSsoCaller.enrich(caller, GROUP, null));
    }

    @Test
    public void toStringDoesNotContainTheToken() {
        SsoCaller caller = TestIdentity.caller("alice@example.com", null);
        String text = StepUpSsoCaller.enrich(caller, GROUP, StepUpAuthority.ofPresentedToken(TOKEN)).toString();
        assertFalse(text.contains(TOKEN), text);
    }
}
