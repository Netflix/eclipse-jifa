package com.netflix.jifa.security;

import com.google.gson.JsonObject;
import com.netflix.gandalf.agent.AuthorizationClient;
import com.netflix.gandalf.agent.GandalfException;
import com.netflix.gandalf.agent.protogen.AuthorizationResponse;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcementException;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcer;
import org.eclipse.jifa.common.domain.exception.ErrorCode;
import org.eclipse.jifa.common.domain.exception.ErrorCodeException;
import org.eclipse.jifa.common.enums.CommonErrorCode;
import org.eclipse.jifa.server.enums.ServerErrorCode;
import org.eclipse.jifa.server.netflix.test.TestIdentity;
import org.eclipse.jifa.server.service.impl.netflix.InstanceCommand;
import org.eclipse.jifa.server.service.impl.netflix.NetflixGandalfUserAccessService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

import java.io.IOException;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The per-dump authorization decision.
 *
 * <p>These cases moved from the characterization tests of the old access service. They pin the five persona
 * outcomes, the Gandalf subject and policy, the Stairmaster scope and lifetime, and the fail-closed paths. Each
 * case builds the caller as an {@link Authentication}, the way the edge components do.</p>
 */
public class TestHeapDumpAccess {

    private static final String INSTANCE_ID = "i-0123abcd";

    private static final String COMMAND_ID = "5f0c6e2a-1111-2222-3333-444455556666";

    private static final String UNIQUE_NAME = "s3!" + INSTANCE_ID + "!" + COMMAND_ID + "!1234";

    private static final String USER = "alice@example.com";

    private static final String ELIGIBILITY_GROUP = "test-admins@example.com";

    private static final String TOKEN = "header.payload.signature";

    private AuthorizationClient gandalf;

    private StepUpEnforcer stepUpEnforcer;

    private StepUpEnforcer.StepUpEnforcement enforcement;

    private NetflixGandalfUserAccessService flamecommander;

    private HeapDumpAccess access;

    @BeforeEach
    public void before() throws IOException {
        gandalf = mock(AuthorizationClient.class);

        stepUpEnforcer = mock(StepUpEnforcer.class);
        enforcement = mock(StepUpEnforcer.StepUpEnforcement.class);
        when(stepUpEnforcer.requireStepUp()).thenReturn(enforcement);
        when(enforcement.withScopes(anyString())).thenReturn(enforcement);
        when(enforcement.withMaxLifetime(any())).thenReturn(enforcement);
        when(enforcement.withStepUpToken(any())).thenReturn(enforcement);

        flamecommander = mock(NetflixGandalfUserAccessService.class);
        when(flamecommander.loadFlamecommanderEvent(any())).thenReturn(fcEvent("myapp"));

        access = new HeapDumpAccess(gandalf, stepUpEnforcer, flamecommander, "TEST-POLICY-");
    }

    // Outcome 1: Gandalf allows the user. No step-up.
    @Test
    public void gandalfAllowSucceedsWithoutStepUp() throws Exception {
        gandalfAllows(true);

        assertTrue(access.check(UNIQUE_NAME, caller(false, null)));

        ArgumentCaptor<JsonObject> subject = ArgumentCaptor.forClass(JsonObject.class);
        verify(gandalf).isAuthorized(eq("TEST-POLICY-myapp"), subject.capture(), isNull());
        assertEquals(USER, subject.getValue().getAsJsonObject("user").get("email").getAsString());
        verify(stepUpEnforcer, never()).requireStepUp();
    }

    // Outcome 1, eligible variant: an eligible user that Gandalf allows does not need step-up either.
    @Test
    public void gandalfAllowSkipsStepUpForEligibleUser() throws Exception {
        gandalfAllows(true);

        assertTrue(access.check(UNIQUE_NAME, caller(true, TOKEN)));
        verify(stepUpEnforcer, never()).requireStepUp();
    }

    // Outcome 2: Gandalf denies a user who is not eligible for step-up.
    @Test
    public void gandalfDenyForNonEligibleUserIsAccessDenied() throws Exception {
        gandalfAllows(false);

        // A token does not help a user who is not eligible.
        assertDenied(HeapDumpAccessDeniedException.class, ServerErrorCode.ACCESS_DENIED, caller(false, TOKEN));
        verify(stepUpEnforcer, never()).requireStepUp();
    }

    // Eligibility comes from the authority alone. Group membership without the authority does not count.
    @Test
    public void groupMembershipWithoutTheAuthorityIsNotEligible() throws Exception {
        gandalfAllows(false);
        Authentication member = TestIdentity.caller(USER, ELIGIBILITY_GROUP);

        assertDenied(HeapDumpAccessDeniedException.class, ServerErrorCode.ACCESS_DENIED, member);
        verify(stepUpEnforcer, never()).requireStepUp();
    }

    // Outcome 3: Gandalf denies an eligible user who has no token. The caller gets a step-up challenge.
    @Test
    public void gandalfDenyForEligibleUserWithoutTokenIsStepUpChallenge() throws Exception {
        gandalfAllows(false);
        StepUpEnforcementException challenge = new StepUpEnforcementException(
                "https://stairmaster.invalid/stepup?x=1", new JsonObject());
        doThrow(challenge).when(enforcement).enforce();

        ErrorCodeException e = assertDenied(StepUpRequiredException.class, NetflixErrorCode.ACCESS_DENIED_STEPUP,
                                            caller(true, null));
        // The frontend parses the Stairmaster URL from the message, so the message must pass through unchanged.
        assertEquals(challenge.getMessage(), e.getMessage());
        // A cause would replace the message in the JSON error body.
        assertNull(e.getCause());
        // Without a token, Stairmaster falls back to the HTTP header of the current request.
        verify(enforcement).withStepUpToken(isNull());
    }

    // Outcome 4: Gandalf denies an eligible user who presents a valid, correctly scoped token.
    @Test
    public void gandalfDenyForEligibleUserWithValidTokenSucceeds() throws Exception {
        gandalfAllows(false);

        assertTrue(access.check(UNIQUE_NAME, caller(true, TOKEN)));

        verify(enforcement).withScopes("instanceId:" + INSTANCE_ID);
        verify(enforcement).withMaxLifetime(Duration.ofMinutes(90));
        verify(enforcement).withStepUpToken(TOKEN);
        verify(enforcement).enforce();
    }

    // Outcome 5: Stairmaster rejects the token, for any reason. The caller gets a new step-up challenge.
    @Test
    public void gandalfDenyForEligibleUserWithRejectedTokenIsStepUpChallenge() throws Exception {
        gandalfAllows(false);
        StepUpEnforcementException rejection =
                new StepUpEnforcementException("https://stairmaster.invalid/stepup?y=2", new JsonObject());
        doThrow(rejection).when(enforcement).enforce();

        ErrorCodeException e = assertDenied(StepUpRequiredException.class, NetflixErrorCode.ACCESS_DENIED_STEPUP,
                                            caller(true, TOKEN));
        assertEquals(rejection.getMessage(), e.getMessage());
        verify(enforcement).withStepUpToken(TOKEN);
    }

    @Test
    public void gandalfErrorFailsClosed() throws Exception {
        when(gandalf.isAuthorized(anyString(), any(JsonObject.class), isNull()))
                .thenThrow(new GandalfException("agent down"));

        assertErrorCode(ServerErrorCode.UNAVAILABLE, caller(true, TOKEN));
        verify(stepUpEnforcer, never()).requireStepUp();
    }

    @Test
    public void flamecommanderErrorFailsClosed() throws Exception {
        when(flamecommander.loadFlamecommanderEvent(any())).thenThrow(new IOException("connection refused"));

        assertErrorCode(ServerErrorCode.FILE_NOT_FOUND, caller(true, null));
        verify(gandalf, never()).isAuthorized(anyString(), any(JsonObject.class), any());
    }

    @Test
    public void missingFlamecommanderEventFailsClosed() throws Exception {
        // loadFlamecommanderEvent returns null for zero or several events.
        when(flamecommander.loadFlamecommanderEvent(any())).thenReturn(null);

        assertErrorCode(ServerErrorCode.FILE_NOT_FOUND, caller(true, null));
        verify(gandalf, never()).isAuthorized(anyString(), any(JsonObject.class), any());
    }

    @Test
    public void flamecommanderLookupUsesInstanceAndCommand() throws Exception {
        gandalfAllows(true);

        access.check(UNIQUE_NAME, caller(false, null));

        ArgumentCaptor<InstanceCommand> ic = ArgumentCaptor.forClass(InstanceCommand.class);
        verify(flamecommander).loadFlamecommanderEvent(ic.capture());
        assertEquals(INSTANCE_ID, ic.getValue().instanceId());
        assertEquals(COMMAND_ID, ic.getValue().commandId());
    }

    @Test
    public void malformedUniqueNameIsRejected() throws Exception {
        ErrorCodeException e = assertThrows(ErrorCodeException.class,
                                            () -> access.check("../../etc/passwd", caller(true, null)));
        assertEquals(CommonErrorCode.ILLEGAL_ARGUMENT, e.getErrorCode());
        verify(flamecommander, never()).loadFlamecommanderEvent(any());
    }

    @Test
    public void missingAuthenticationIsAccessDenied() throws Exception {
        assertDenied(HeapDumpAccessDeniedException.class, ServerErrorCode.ACCESS_DENIED, null);
        verify(flamecommander, never()).loadFlamecommanderEvent(any());
        verify(gandalf, never()).isAuthorized(anyString(), any(JsonObject.class), any());
    }

    @Test
    public void anonymousAuthenticationIsAccessDenied() throws Exception {
        Authentication anonymous = new AnonymousAuthenticationToken(
                "key", "anonymous", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

        assertDenied(HeapDumpAccessDeniedException.class, ServerErrorCode.ACCESS_DENIED, anonymous);
        verify(gandalf, never()).isAuthorized(anyString(), any(JsonObject.class), any());
    }

    /**
     * @param eligible whether the caller carries the step-up eligibility authority
     * @param token    the presented step-up token, or {@code null}
     */
    private static Authentication caller(boolean eligible, String token) {
        Authentication authentication = StepUpSsoCaller.enrich(TestIdentity.caller(USER, eligible ? ELIGIBILITY_GROUP : null),
                                                               ELIGIBILITY_GROUP,
                                                               StepUpAuthority.ofPresentedToken(token));
        assertEquals(USER, authentication.getName());
        return authentication;
    }

    private void gandalfAllows(boolean allowed) throws GandalfException {
        when(gandalf.isAuthorized(anyString(), any(JsonObject.class), isNull()))
                .thenReturn(AuthorizationResponse.newBuilder().setAllowed(allowed).build());
    }

    private static NetflixGandalfUserAccessService.FcEvent fcEvent(String application) {
        NetflixGandalfUserAccessService.FcEvent event = new NetflixGandalfUserAccessService.FcEvent();
        event.setApplication(application);
        return event;
    }

    private ErrorCodeException assertDenied(Class<? extends ErrorCodeException> type, ErrorCode expected,
                                            Authentication authentication) {
        ErrorCodeException e = assertThrows(ErrorCodeException.class, () -> access.check(UNIQUE_NAME, authentication));
        assertInstanceOf(type, e);
        assertEquals(expected, e.getErrorCode());
        return e;
    }

    private void assertErrorCode(ErrorCode expected, Authentication authentication) {
        ErrorCodeException e = assertThrows(ErrorCodeException.class, () -> access.check(UNIQUE_NAME, authentication));
        assertEquals(expected, e.getErrorCode());
    }
}
