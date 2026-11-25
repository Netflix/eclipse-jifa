package org.eclipse.jifa.server.service.impl.netflix;

import com.google.gson.JsonObject;
import com.netflix.gandalf.agent.AuthorizationClient;
import com.netflix.gandalf.agent.GandalfException;
import com.netflix.gandalf.agent.protogen.AuthorizationResponse;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcementException;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcer;
import org.eclipse.jifa.common.domain.exception.ErrorCodeException;
import org.eclipse.jifa.common.enums.CommonErrorCode;
import org.eclipse.jifa.common.domain.exception.ErrorCode;
import org.eclipse.jifa.server.domain.entity.shared.file.BaseFileEntity;
import org.eclipse.jifa.server.domain.entity.shared.user.UserEntity;
import org.eclipse.jifa.server.enums.ServerErrorCode;
import org.eclipse.jifa.server.service.UserService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.mockito.MockedConstruction;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Characterization tests for the current per-dump authorization decision.
 *
 * <p>Phase 1a moves this decision behind {@code @PreAuthorize}. These tests pin the behavior
 * that the move must keep: the five persona outcomes, the Gandalf subject and policy, the
 * Stairmaster scope and lifetime, and the fail-closed paths.</p>
 */
public class TestNetflixGandalfUserAccessService {

    private static final String INSTANCE_ID = "i-0123abcd";

    private static final String COMMAND_ID = "5f0c6e2a-1111-2222-3333-444455556666";

    private static final String UNIQUE_NAME = "s3!" + INSTANCE_ID + "!" + COMMAND_ID + "!1234";

    private static final String USER = "alice@example.com";

    private static final String TOKEN = "header.payload.signature";

    private MockedConstruction<AuthorizationClient> gandalfConstruction;

    private NetflixGandalfUserAccessService service;

    private AuthorizationClient gandalf;

    private UserService userService;

    private StepUpEnforcer.StepUpEnforcement enforcement;

    @BeforeEach
    public void before() throws IOException {
        // The constructor creates an AuthorizationClient and calls status(). Keep it off the network.
        gandalfConstruction = Mockito.mockConstruction(AuthorizationClient.class);

        service = spy(new NetflixGandalfUserAccessService());
        gandalf = gandalfConstruction.constructed().get(0);
        ReflectionTestUtils.setField(service, "flamecommanderApi", "https://fc.invalid/");
        ReflectionTestUtils.setField(service, "authPolicyPrefix", "TEST-POLICY-");

        userService = mock(UserService.class);
        service.userService = userService;

        StepUpEnforcer enforcer = mock(StepUpEnforcer.class);
        enforcement = mock(StepUpEnforcer.StepUpEnforcement.class);
        when(enforcer.requireStepUp()).thenReturn(enforcement);
        when(enforcement.withScopes(anyString())).thenReturn(enforcement);
        when(enforcement.withMaxLifetime(any())).thenReturn(enforcement);
        when(enforcement.withStepUpToken(any())).thenReturn(enforcement);
        service.stepUpEnforcer = enforcer;

        doReturn(fcEvent("myapp")).when(service).loadFlamecommanderEvent(any());
    }

    @AfterEach
    public void after() {
        NetflixGandalfUserAccessService.STEP_UP_TOKEN.remove();
        gandalfConstruction.close();
    }

    // Outcome 1: Gandalf allows the user. No step-up.
    @Test
    public void gandalfAllowSucceedsWithoutStepUp() throws Exception {
        currentUser(USER, false);
        gandalfAllows(true);

        assertDoesNotThrow(() -> service.checkAuthorityForCurrentUser(file()));

        ArgumentCaptor<JsonObject> subject = ArgumentCaptor.forClass(JsonObject.class);
        verify(gandalf).isAuthorized(eq("TEST-POLICY-myapp"), subject.capture(), isNull());
        assertEquals(USER, subject.getValue().getAsJsonObject("user").get("email").getAsString());
        verify(service.stepUpEnforcer, never()).requireStepUp();
    }

    // Outcome 1, admin variant: an admin that Gandalf allows does not need step-up either.
    @Test
    public void gandalfAllowSkipsStepUpForAdmin() throws Exception {
        currentUser(USER, true);
        gandalfAllows(true);

        assertDoesNotThrow(() -> service.checkAuthorityForCurrentUser(file()));
        verify(service.stepUpEnforcer, never()).requireStepUp();
    }

    // Outcome 2: Gandalf denies a user who is not eligible for step-up.
    @Test
    public void gandalfDenyForNonAdminIsAccessDenied() throws Exception {
        currentUser(USER, false);
        gandalfAllows(false);
        NetflixGandalfUserAccessService.STEP_UP_TOKEN.set(TOKEN);

        assertErrorCode(ServerErrorCode.ACCESS_DENIED, () -> service.checkAuthorityForCurrentUser(file()));
        // A token does not help a user who is not eligible.
        verify(service.stepUpEnforcer, never()).requireStepUp();
    }

    // Outcome 3: Gandalf denies an eligible user who has no token. The caller gets a step-up challenge.
    @Test
    public void gandalfDenyForAdminWithoutTokenIsStepUpChallenge() throws Exception {
        currentUser(USER, true);
        gandalfAllows(false);
        StepUpEnforcementException challenge = new StepUpEnforcementException(
                "Step-up required, visit the URL to continue: https://stairmaster.invalid/stepup?x=1", new JsonObject());
        doThrow(challenge).when(enforcement).enforce();

        ErrorCodeException e = assertErrorCode(ServerErrorCode.ACCESS_DENIED_STEPUP,
                                               () -> service.checkAuthorityForCurrentUser(file()));
        // The frontend parses the Stairmaster URL from the message, so the message must pass through unchanged.
        assertEquals(challenge.getMessage(), e.getMessage());
        verify(enforcement).withStepUpToken(isNull());
    }

    // Outcome 4: Gandalf denies an eligible user who presents a valid, correctly scoped token.
    @Test
    public void gandalfDenyForAdminWithValidTokenSucceeds() throws Exception {
        currentUser(USER, true);
        gandalfAllows(false);
        NetflixGandalfUserAccessService.STEP_UP_TOKEN.set(TOKEN);

        assertDoesNotThrow(() -> service.checkAuthorityForCurrentUser(file()));

        verify(enforcement).withScopes("instanceId:" + INSTANCE_ID);
        verify(enforcement).withMaxLifetime(Duration.ofMinutes(90));
        verify(enforcement).withStepUpToken(TOKEN);
        verify(enforcement).enforce();
    }

    // Outcome 5: the token has the wrong scope or has expired. Today this is a new step-up challenge.
    @Test
    public void gandalfDenyForAdminWithRejectedTokenIsStepUpChallenge() throws Exception {
        currentUser(USER, true);
        gandalfAllows(false);
        NetflixGandalfUserAccessService.STEP_UP_TOKEN.set(TOKEN);
        doThrow(new StepUpEnforcementException("token rejected", new JsonObject())).when(enforcement).enforce();

        assertErrorCode(ServerErrorCode.ACCESS_DENIED_STEPUP, () -> service.checkAuthorityForCurrentUser(file()));
        verify(enforcement).withStepUpToken(TOKEN);
    }

    @Test
    public void gandalfErrorFailsClosed() throws Exception {
        currentUser(USER, true);
        when(gandalf.isAuthorized(anyString(), any(JsonObject.class), isNull()))
                .thenThrow(new GandalfException("agent down"));

        assertErrorCode(ServerErrorCode.UNAVAILABLE, () -> service.checkAuthorityForCurrentUser(file()));
        verify(service.stepUpEnforcer, never()).requireStepUp();
    }

    @Test
    public void flamecommanderErrorFailsClosed() throws Exception {
        currentUser(USER, true);
        doThrow(new IOException("connection refused")).when(service).loadFlamecommanderEvent(any());

        assertErrorCode(ServerErrorCode.FILE_NOT_FOUND, () -> service.checkAuthorityForCurrentUser(file()));
        verify(gandalf, never()).isAuthorized(anyString(), any(JsonObject.class), any());
    }

    @Test
    public void missingFlamecommanderEventFailsClosed() throws Exception {
        currentUser(USER, true);
        // loadFlamecommanderEvent returns null for zero or several events.
        doReturn(null).when(service).loadFlamecommanderEvent(any());

        assertErrorCode(ServerErrorCode.FILE_NOT_FOUND, () -> service.checkAuthorityForCurrentUser(file()));
        verify(gandalf, never()).isAuthorized(anyString(), any(JsonObject.class), any());
    }

    @Test
    public void malformedUniqueNameIsRejected() throws Exception {
        currentUser(USER, true);
        BaseFileEntity file = new BaseFileEntity();
        file.setUniqueName("../../etc/passwd");

        assertErrorCode(CommonErrorCode.ILLEGAL_ARGUMENT, () -> service.checkAuthorityForCurrentUser(file));
        verify(service, never()).loadFlamecommanderEvent(any());
    }

    @Test
    public void missingUserNameIsAccessDenied() throws Exception {
        currentUser(null, true);

        assertErrorCode(ServerErrorCode.ACCESS_DENIED, () -> service.checkAuthorityForCurrentUser(file()));
        verify(gandalf, never()).isAuthorized(anyString(), any(JsonObject.class), any());
    }

    @Test
    public void flamecommanderLookupUrlUsesInstanceAndCommand() {
        assertEquals("https://fc.invalid/api/jifa/fc-event/" + INSTANCE_ID + "/" + COMMAND_ID,
                     service.getFcProfileLookupUrl(InstanceCommand.parseParam(UNIQUE_NAME)));
    }

    private void currentUser(String name, boolean admin) {
        UserEntity user = new UserEntity();
        user.setName(name);
        user.setAdmin(admin);
        when(userService.getCurrentUser()).thenReturn(user);
    }

    private void gandalfAllows(boolean allowed) throws GandalfException {
        when(gandalf.isAuthorized(anyString(), any(JsonObject.class), isNull()))
                .thenReturn(AuthorizationResponse.newBuilder().setAllowed(allowed).build());
    }

    private static BaseFileEntity file() {
        BaseFileEntity file = new BaseFileEntity();
        file.setUniqueName(UNIQUE_NAME);
        return file;
    }

    private static NetflixGandalfUserAccessService.FcEvent fcEvent(String application) {
        NetflixGandalfUserAccessService.FcEvent event = new NetflixGandalfUserAccessService.FcEvent();
        event.application = application;
        return event;
    }

    private static ErrorCodeException assertErrorCode(ErrorCode expected, Runnable call) {
        ErrorCodeException e = assertThrows(ErrorCodeException.class, call::run);
        assertEquals(expected, e.getErrorCode());
        return e;
    }
}
