package com.netflix.jifa.test;

import org.eclipse.jifa.server.Launcher;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.netflix.gandalf.agent.AuthorizationClient;
import com.netflix.gandalf.agent.protogen.AuthorizationResponse;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpConstants;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcementException;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcer;
import com.netflix.jifa.security.StepUpSsoCaller;
import org.eclipse.jifa.server.Constant;
import org.eclipse.jifa.server.service.UserService;
import com.netflix.jifa.flamecommander.FlameCommanderEventClient;
import com.netflix.jifa.service.PathLookupService;
import com.netflix.jifa.service.ReadAheadService;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.messaging.MessageHeaders;
import org.springframework.messaging.converter.ByteArrayMessageConverter;
import org.springframework.messaging.simp.stomp.StompHeaders;
import org.springframework.messaging.simp.stomp.StompSession;
import org.springframework.messaging.simp.stomp.StompSessionHandlerAdapter;
import org.springframework.scheduling.concurrent.ConcurrentTaskScheduler;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.util.MimeType;
import org.springframework.web.socket.WebSocketHttpHeaders;
import org.springframework.web.socket.client.standard.StandardWebSocketClient;
import org.springframework.web.socket.messaging.WebSocketStompClient;

import java.io.IOException;
import java.lang.reflect.Type;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.boot.test.context.SpringBootTest.WebEnvironment.DEFINED_PORT;

/**
 * Characterization tests for the authorization boundary over REST and STOMP.
 *
 * <p>The real controllers, {@code AnalysisApiService}, {@code ReadOnlyFileServiceImpl}, method security, and
 * {@code HeapDumpAccess} run. Only the remote parts are mocked: the FlameCommander lookup, the Gandalf client,
 * Stairmaster, the path lookup, and read-ahead. The unit test {@code TestHeapDumpAccess} covers the decision
 * itself.</p>
 *
 * <p>These tests pin what Phase 1a must keep:</p>
 * <ul>
 *   <li>the check runs synchronously, on the request thread, with the caller's identity;</li>
 *   <li>{@code fc.adminGroup} maps to step-up eligibility;</li>
 *   <li>the REST and STOMP step-up headers reach Stairmaster, and do not outlive the request or message;</li>
 *   <li>the REST and STOMP denial wire format, which the frontend parses.</li>
 * </ul>
 *
 * <p>This class uses its own mock set, so it gets its own context. The other full-context tests keep
 * their context open on {@link Constant#DEFAULT_PORT} and the SBN Metatron port, so this class binds
 * free ports instead. JIFA sets the server port from {@code jifa.port}, and that value must be positive.</p>
 */
@SpringBootTest(classes = {Launcher.class, TestIdentitySecurityConfiguration.class}, webEnvironment = DEFINED_PORT)
public class TestAuthorizationBoundary {

    private static final int HTTP_PORT = freePort();

    private static final int METATRON_PORT = freePort();

    @DynamicPropertySource
    static void ports(DynamicPropertyRegistry registry) {
        registry.add("jifa.port", () -> HTTP_PORT);
        // SBN also opens its Metatron listener in every context, on 8443 by default.
        registry.add("server.metatron-port", () -> METATRON_PORT);
    }

    private static int freePort() {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static final String UNIQUE_NAME = "s3!i-0123abcd!5f0c6e2a-1111-2222-3333-444455556666!1234";

    /** A second dump, on another instance, so that it needs a step-up token with another scope. */
    private static final String UNIQUE_NAME_B = "s3!i-0456efab!7a1d9b3c-1111-2222-3333-444455556666!5678";


    private static final String TOKEN = "header.payload.signature";

    private static final String STEP_UP_URL = "https://stairmaster.invalid/x";

    // Stairmaster builds the message from the URL. The frontend reads the URL from the 10th word.
    private static final String STEP_UP_MESSAGE =
            new StepUpEnforcementException(STEP_UP_URL, new JsonObject()).getMessage();

    @LocalServerPort
    private int port;

    @MockitoBean
    private FlameCommanderEventClient flamecommander;

    @MockitoBean
    private AuthorizationClient gandalf;

    @MockitoBean
    private StepUpEnforcer stepUpEnforcer;

    @MockitoBean
    private PathLookupService pathLookupService;

    @MockitoBean
    private ReadAheadService readAheadService;

    @Autowired
    private UserService userService;

    // Read from configuration. In the Newt build, the packaged application-test.yml sets a different group.
    @Value("${fc.adminGroup}")
    private String adminGroup;

    @Value("${fc.authPolicyPrefix}")
    private String authPolicyPrefix;

    @TempDir
    Path tempDir;

    /**
     * What the access check saw, captured inside the Gandalf call.
     *
     * @param eligible the caller carried the {@code NETFLIX_STEPUP_ELIGIBLE} authority
     * @param stepUpAttached the caller carried a {@code StepUpAuthority}
     */
    private record Observed(String user, boolean admin, String thread, boolean eligible, boolean stepUpAttached) {
    }

    private final AtomicReference<Observed> observed = new AtomicReference<>();

    private StepUpEnforcer.StepUpEnforcement enforcement;

    @BeforeEach
    public void before() throws Exception {
        Path dump = Files.writeString(tempDir.resolve("heapdump.hprof"), "not a real dump");
        Mockito.when(pathLookupService.lookupFile(any(), any(), any())).thenReturn(dump);

        FlameCommanderEventClient.FcEvent event = new FlameCommanderEventClient.FcEvent();
        event.setApplication("myapp");
        Mockito.when(flamecommander.loadEvent(any())).thenReturn(event);

        enforcement = Mockito.mock(StepUpEnforcer.StepUpEnforcement.class);
        Mockito.when(stepUpEnforcer.requireStepUp()).thenReturn(enforcement);
        Mockito.when(enforcement.withScopes(anyString())).thenReturn(enforcement);
        Mockito.when(enforcement.withMaxLifetime(any())).thenReturn(enforcement);
        Mockito.when(enforcement.withStepUpToken(any())).thenReturn(enforcement);
    }

    @AfterEach
    public void after() {
        observed.set(null);
    }

    // ---- REST ----

    @Test
    public void restAllowRunsCheckOnRequestThreadWithCallerIdentity() throws Exception {
        allow();

        HttpResponse<String> response = rest("alice@example.com", null);

        Observed o = observed.get();
        assertNotNull(o, "the access check did not run");
        assertEquals("alice@example.com", o.user());
        assertTrue(o.thread().startsWith("http-nio-"), "expected a servlet thread, got " + o.thread());
        // The check passed. The request then fails later, because the test API does not exist.
        assertEquals("UNSUPPORTED_API", errorCode(response.body()), response.body());
        verify(readAheadService).issueForPath(any());
    }

    @Test
    public void restMapsAdminGroupToStepUpEligibility() throws Exception {
        allow();

        rest("admin@example.com", adminGroup);
        assertTrue(observed.get().admin());
        assertTrue(observed.get().eligible());

        rest("alice@example.com", "other@example.com");
        assertTrue(!observed.get().admin());
        assertTrue(!observed.get().eligible());
    }

    @Test
    public void restStepUpHeaderAttachesAuthorityForThatRequestOnly() throws Exception {
        allow();

        rest("admin@example.com", adminGroup, TOKEN);
        assertTrue(observed.get().stepUpAttached());

        rest("admin@example.com", adminGroup, null);
        assertTrue(!observed.get().stepUpAttached());
    }

    @Test
    public void restValidStepUpTokenReachesStairmasterAndSucceeds() throws Exception {
        stepUpAccepted();

        HttpResponse<String> response = rest("admin@example.com", adminGroup, TOKEN);

        assertTrue(observed.get().stepUpAttached());
        verify(enforcement).withScopes("instanceId:i-0123abcd");
        verify(enforcement).withStepUpToken(TOKEN);
        verify(enforcement).enforce();
        // The check passed. The request then fails later, because the test API does not exist.
        assertEquals("UNSUPPORTED_API", errorCode(response.body()), response.body());
    }

    @Test
    public void restRejectedStepUpTokenIs403WithMessageUnchanged() throws Exception {
        stepUpRequired();

        HttpResponse<String> response = rest("admin@example.com", adminGroup, TOKEN);

        assertEquals(403, response.statusCode());
        assertEquals(STEP_UP_MESSAGE, JsonParser.parseString(response.body()).getAsJsonObject().get("message").getAsString());
        verify(enforcement).withStepUpToken(TOKEN);
        Mockito.verifyNoInteractions(readAheadService);
    }

    @Test
    public void restDenyIs401AccessDenied() throws Exception {
        gandalfDenies();

        List<String> errors = new CopyOnWriteArrayList<>();
        HttpResponse<String> response = withErrorLogCapture(errors, () -> rest("alice@example.com", null));

        assertEquals(401, response.statusCode());
        assertEquals("ACCESS_DENIED", errorCode(response.body()));
        Mockito.verifyNoInteractions(readAheadService);
        // An ordinary denial is an expected outcome, not an error.
        assertEquals(List.of(), errors);
    }

    @Test
    public void restStepUpIs403WithMessageUnchanged() throws Exception {
        stepUpRequired();

        HttpResponse<String> response = rest("admin@example.com", adminGroup);

        assertEquals(403, response.statusCode());
        JsonObject body = JsonParser.parseString(response.body()).getAsJsonObject();
        assertEquals("ACCESS_DENIED_STEPUP", body.get("errorCode").getAsString());
        assertEquals(STEP_UP_MESSAGE, body.get("message").getAsString());
        assertEquals("application/problem+json", response.headers().firstValue("content-type").orElse(""));
        JsonObject standard = JsonParser.parseString(
                new StepUpEnforcementException(STEP_UP_URL, stepUpContext()).getResponseBody()).getAsJsonObject();
        assertEquals(standard.get("type"), body.get("type"));
        assertEquals(stepUpContext(), body.getAsJsonObject("stepUpContext"));
        Mockito.verifyNoInteractions(readAheadService);
    }

    @Test
    public void restRejectedTokenDoesNotAppearInTheChallenge() throws Exception {
        stepUpRequired();

        HttpResponse<String> response = rest("admin@example.com", adminGroup, TOKEN);

        assertEquals(403, response.statusCode());
        assertTrue(!response.body().contains(TOKEN));
        assertEquals(stepUpContext(), JsonParser.parseString(response.body()).getAsJsonObject().getAsJsonObject("stepUpContext"));
        verify(enforcement).withStepUpToken(TOKEN);
    }

    @Test
    public void restWithoutIdentityIs401BeforeTheCheck() throws Exception {
        allow();

        HttpResponse<String> response = rest(null, null);

        assertEquals(401, response.statusCode());
        assertNull(observed.get());
        Mockito.verifyNoInteractions(gandalf);
    }

    @Test
    public void stepUpMessageCarriesTheUrlAsTheTenthWord() {
        assertEquals(STEP_UP_URL, STEP_UP_MESSAGE.split(" ")[9]);
    }

    // ---- REST file view ----
    //
    // The frontend calls GET /jifa-api/files/<target> first. FileController reaches the check through
    // getFileViewByUniqueName, which calls getFileByUniqueName on "this" and skips the proxy. Both methods
    // carry @PreAuthorize, so these tests fail if the view method loses its own check.

    @Test
    public void fileViewAllowReturnsTheFileAfterTheCheck() throws Exception {
        allow();

        HttpResponse<String> response = restFileView("alice@example.com", null);

        assertEquals(200, response.statusCode(), response.body());
        assertEquals(UNIQUE_NAME, JsonParser.parseString(response.body()).getAsJsonObject().get("uniqueName").getAsString());
        assertNotNull(observed.get(), "the access check did not run");
        assertEquals("alice@example.com", observed.get().user());
    }

    @Test
    public void fileViewDenyIs401AccessDenied() throws Exception {
        gandalfDenies();

        List<String> errors = new CopyOnWriteArrayList<>();
        HttpResponse<String> response = withErrorLogCapture(errors, () -> restFileView("alice@example.com", null));

        assertEquals(401, response.statusCode());
        assertEquals(List.of(), errors);
        assertEquals("ACCESS_DENIED", errorCode(response.body()));
        Mockito.verifyNoInteractions(readAheadService);
    }

    @Test
    public void fileViewStepUpIs403WithMessageUnchanged() throws Exception {
        stepUpRequired();

        HttpResponse<String> response = restFileView("admin@example.com", adminGroup);

        assertEquals(403, response.statusCode());
        JsonObject body = JsonParser.parseString(response.body()).getAsJsonObject();
        assertEquals("ACCESS_DENIED_STEPUP", body.get("errorCode").getAsString());
        assertEquals(STEP_UP_MESSAGE, body.get("message").getAsString());
        assertEquals("application/problem+json", response.headers().firstValue("content-type").orElse(""));
        assertEquals(stepUpContext(), body.getAsJsonObject("stepUpContext"));
    }

    // ---- STOMP ----

    @Test
    public void stompAllowRunsCheckWithCallerIdentity() throws Exception {
        allow();

        try (Stomp stomp = stomp("alice@example.com", null)) {
            Frame frame = stomp.send(null);

            Observed o = observed.get();
            assertNotNull(o, "the access check did not run");
            assertEquals("alice@example.com", o.user());
            assertEquals("false", frame.success());
            assertEquals("UNSUPPORTED_API", errorCode(frame.body()), frame.body());
        }
    }

    @Test
    public void stompMapsAdminGroupToStepUpEligibility() throws Exception {
        allow();

        try (Stomp stomp = stomp("admin@example.com", adminGroup)) {
            stomp.send(null);
            assertTrue(observed.get().admin());
        }
    }

    @Test
    public void stompSendStepUpHeaderReachesStairmasterForThatMessageOnly() throws Exception {
        stepUpAccepted();

        try (Stomp stomp = stomp("admin@example.com", adminGroup)) {
            Frame frame = stomp.send(TOKEN);
            verify(enforcement).withStepUpToken(TOKEN);
            verify(enforcement, never()).withStepUpToken(isNull());
            assertTrue(observed.get().stepUpAttached());
            assertTrue(observed.get().eligible());
            // The check passed. The request then fails later, because the test API does not exist.
            assertEquals("UNSUPPORTED_API", errorCode(frame.body()), frame.body());

            // The next message has no header. The previous message's token must not carry over.
            stomp.send(null);
            verify(enforcement).withStepUpToken(isNull());
            verify(enforcement).withStepUpToken(TOKEN);
            assertTrue(!observed.get().stepUpAttached());
            assertTrue(observed.get().eligible());
        }
    }

    // ---- STOMP step-up token isolation ----

    @Test
    public void stompSessionsOfOneUserKeepTheirOwnStepUpTokens() throws Exception {
        stepUpAcceptsOnly(Map.of("instanceId:i-0123abcd", "token-for-a", "instanceId:i-0456efab", "token-for-b"));

        try (Stomp a = stomp("admin@example.com", adminGroup); Stomp b = stomp("admin@example.com", adminGroup)) {
            // Both sessions are open at the same time, with tokens for different dumps.
            assertEquals("UNSUPPORTED_API", errorCode(a.send("token-for-a", UNIQUE_NAME).body()));
            assertEquals("UNSUPPORTED_API", errorCode(b.send("token-for-b", UNIQUE_NAME_B).body()));
            assertEquals("UNSUPPORTED_API", errorCode(a.send("token-for-a", UNIQUE_NAME).body()));

            // A token does not open the other dump.
            assertEquals("ACCESS_DENIED_STEPUP", errorCode(a.send("token-for-a", UNIQUE_NAME_B).body()));
            assertEquals("ACCESS_DENIED_STEPUP", errorCode(b.send("token-for-b", UNIQUE_NAME).body()));
        }
    }

    @Test
    public void stompSendWithoutATokenDoesNotSeeAConnectToken() throws Exception {
        stepUpAcceptsOnly(Map.of("instanceId:i-0123abcd", "token-for-a"));

        try (Stomp withConnectToken = stomp("admin@example.com", adminGroup, "token-for-a");
             Stomp other = stomp("admin@example.com", adminGroup)) {
            // Only a token on the SEND frame counts. A token on CONNECT never applies, in any session.
            assertEquals("ACCESS_DENIED_STEPUP", errorCode(other.send(null).body()));
            assertEquals("ACCESS_DENIED_STEPUP", errorCode(withConnectToken.send(null).body()));
            assertEquals("UNSUPPORTED_API", errorCode(withConnectToken.send("token-for-a").body()));
        }
    }

    @Test
    public void stompRejectedStepUpTokenIsErrorFrameWithMessageUnchanged() throws Exception {
        stepUpRequired();

        try (Stomp stomp = stomp("admin@example.com", adminGroup)) {
            Frame frame = stomp.send(TOKEN);

            assertEquals("false", frame.success());
            JsonObject body = JsonParser.parseString(frame.body()).getAsJsonObject();
            assertEquals("ACCESS_DENIED_STEPUP", body.get("errorCode").getAsString());
            assertEquals(STEP_UP_MESSAGE, body.get("message").getAsString());
            assertEquals(stepUpContext(), body.getAsJsonObject("details").getAsJsonObject("stepUpContext"));
            assertTrue(!frame.body().contains(TOKEN));
            verify(enforcement).withStepUpToken(TOKEN);
        }
    }

    @Test
    public void stompDenyIsErrorFrameWithAccessDenied() throws Exception {
        gandalfDenies();

        try (Stomp stomp = stomp("alice@example.com", null)) {
            Frame frame = stomp.send(null);

            assertEquals("false", frame.success());
            assertEquals("ACCESS_DENIED", errorCode(frame.body()));
            assertTrue(!JsonParser.parseString(frame.body()).getAsJsonObject().has("details"));
            Mockito.verifyNoInteractions(readAheadService);
        }
    }

    @Test
    public void stompStepUpIsErrorFrameWithMessageUnchanged() throws Exception {
        stepUpRequired();

        try (Stomp stomp = stomp("admin@example.com", adminGroup)) {
            Frame frame = stomp.send(null);

            assertEquals("false", frame.success());
            JsonObject body = JsonParser.parseString(frame.body()).getAsJsonObject();
            assertEquals("ACCESS_DENIED_STEPUP", body.get("errorCode").getAsString());
            assertEquals(STEP_UP_MESSAGE, body.get("message").getAsString());
            JsonObject details = body.getAsJsonObject("details");
            JsonObject standard = JsonParser.parseString(
                    new StepUpEnforcementException(STEP_UP_URL, stepUpContext()).getResponseBody()).getAsJsonObject();
            assertEquals(standard.get("type"), details.get("type"));
            assertEquals(stepUpContext(), details.getAsJsonObject("stepUpContext"));
        }
    }

    // ---- helpers ----

    /** Runs the call, and collects the ERROR log messages that it writes. */
    private static <T> T withErrorLogCapture(List<String> errors, Callable<T> call) throws Exception {
        AbstractAppender capture = new AbstractAppender("boundary-error-capture", null, null, true, Property.EMPTY_ARRAY) {
            @Override
            public void append(LogEvent event) {
                errors.add(event.getLoggerName() + " " + event.getMessage().getFormattedMessage());
            }
        };
        capture.start();
        LoggerContext context = (LoggerContext) LogManager.getContext(false);
        context.getConfiguration().getRootLogger().addAppender(capture, Level.ERROR, null);
        context.updateLoggers();
        try {
            return call.call();
        } finally {
            context.getConfiguration().getRootLogger().removeAppender(capture.getName());
            context.updateLoggers();
            capture.stop();
        }
    }

    /** Outcome 1: Gandalf allows the user. */
    private void allow() throws Exception {
        gandalfAnswers(true);
    }

    /** Outcome 2 for a caller who is not eligible. An eligible caller gets a step-up instead. */
    private void gandalfDenies() throws Exception {
        gandalfAnswers(false);
    }

    /** Outcomes 3 and 5: Gandalf denies, and Stairmaster rejects the missing or presented token. */
    private void stepUpRequired() throws Exception {
        gandalfAnswers(false);
        doThrow(new StepUpEnforcementException(STEP_UP_URL, stepUpContext())).when(enforcement).enforce();
    }

    private static JsonObject stepUpContext() {
        JsonObject context = new JsonObject();
        context.addProperty("environment", "test");
        context.addProperty("origin", "https://jifa.invalid");
        context.add("scopes", JsonParser.parseString("[\"instanceId:i-0123abcd\"]"));
        context.addProperty("maxLifetime", 5400);
        return context;
    }

    /** Outcome 4: Gandalf denies, and Stairmaster accepts the token. */
    private void stepUpAccepted() throws Exception {
        gandalfAnswers(false);
    }

    /**
     * Gandalf denies, and Stairmaster accepts a token only for its own scope. Each call to {@code requireStepUp}
     * gets its own requirement, as with the real library.
     */
    private void stepUpAcceptsOnly(Map<String, String> tokenByScope) throws Exception {
        gandalfAnswers(false);
        Mockito.when(stepUpEnforcer.requireStepUp()).thenAnswer(call -> {
            AtomicReference<String> scope = new AtomicReference<>();
            AtomicReference<String> token = new AtomicReference<>();
            StepUpEnforcer.StepUpEnforcement requirement = Mockito.mock(StepUpEnforcer.StepUpEnforcement.class);
            Mockito.when(requirement.withScopes(anyString())).thenAnswer(i -> {
                scope.set(i.getArgument(0));
                return requirement;
            });
            Mockito.when(requirement.withMaxLifetime(any())).thenReturn(requirement);
            Mockito.when(requirement.withStepUpToken(any())).thenAnswer(i -> {
                token.set(i.getArgument(0));
                return requirement;
            });
            Mockito.doAnswer(i -> {
                if (token.get() == null || !token.get().equals(tokenByScope.get(scope.get()))) {
                    throw new StepUpEnforcementException(STEP_UP_URL, new JsonObject());
                }
                return null;
            }).when(requirement).enforce();
            return requirement;
        });
    }

    private void gandalfAnswers(boolean allowed) throws Exception {
        Mockito.when(gandalf.isAuthorized(eq(authPolicyPrefix + "myapp"), any(JsonObject.class), isNull()))
               .thenAnswer(invocation -> {
                   record();
                   return AuthorizationResponse.newBuilder().setAllowed(allowed).build();
               });
    }

    private void record() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        var user = userService.getCurrentUser();
        StepUpSsoCaller enriched = auth instanceof StepUpSsoCaller s ? s : null;
        observed.set(new Observed(auth == null ? null : auth.getName(),
                                  user != null && user.isAdmin(),
                                  Thread.currentThread().getName(),
                                  enriched != null && enriched.isStepUpEligible(),
                                  enriched != null && enriched.getStepUpAuthority().isPresent()));
    }

    private static String requestBody() {
        return requestBody(UNIQUE_NAME);
    }

    private static String requestBody(String target) {
        JsonObject body = new JsonObject();
        body.addProperty(Constant.ANALYSIS_API_REQUEST_NAMESPACE_KEY, "heap-dump");
        body.addProperty(Constant.ANALYSIS_API_REQUEST_API_KEY, "no-such-api");
        body.addProperty(Constant.ANALYSIS_API_REQUEST_TARGET_KEY, target);
        return body.toString();
    }

    private static String errorCode(String body) {
        return JsonParser.parseString(body).getAsJsonObject().get("errorCode").getAsString();
    }

    private HttpResponse<String> rest(String user, String groups) throws Exception {
        return rest(user, groups, null);
    }

    private HttpResponse<String> rest(String user, String groups, String stepUpToken) throws Exception {
        HttpRequest.Builder request = HttpRequest
                .newBuilder(URI.create("http://localhost:" + port + Constant.HTTP_API_PREFIX + Constant.HTTP_ANALYSIS_API_MAPPING))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(requestBody()));
        if (user != null) {
            request.header(TestIdentity.USER_HEADER, user);
        }
        if (groups != null) {
            request.header(TestIdentity.GROUPS_HEADER, groups);
        }
        if (stepUpToken != null) {
            request.header(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME, stepUpToken);
        }
        return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> restFileView(String user, String groups) throws Exception {
        HttpRequest.Builder request = HttpRequest
                .newBuilder(URI.create("http://localhost:" + port + Constant.HTTP_API_PREFIX + "/files/" + UNIQUE_NAME))
                .GET();
        if (user != null) {
            request.header(TestIdentity.USER_HEADER, user);
        }
        if (groups != null) {
            request.header(TestIdentity.GROUPS_HEADER, groups);
        }
        return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private record Frame(String success, String body) {
    }

    private Stomp stomp(String user, String groups) throws Exception {
        return stomp(user, groups, null);
    }

    /**
     * @param connectStepUpToken a step-up token to send on the STOMP {@code CONNECT} frame, or {@code null}
     */
    private Stomp stomp(String user, String groups, String connectStepUpToken) throws Exception {
        WebSocketStompClient client = new WebSocketStompClient(new StandardWebSocketClient());
        // Send and receive raw JSON bytes, whatever the content type.
        client.setMessageConverter(new ByteArrayMessageConverter() {
            @Override
            protected boolean supportsMimeType(MessageHeaders headers) {
                return true;
            }
        });
        client.setTaskScheduler(new ConcurrentTaskScheduler());
        WebSocketHttpHeaders headers = groups == null
                                       ? TestIdentity.handshakeHeaders(user)
                                       : TestIdentity.handshakeHeaders(user, groups);
        StompHeaders connect = new StompHeaders();
        if (connectStepUpToken != null) {
            connect.set(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME, connectStepUpToken);
        }
        StompSession session = client
                .connectAsync(URI.create(String.format("ws://localhost:%d/%s", port, Constant.STOMP_ENDPOINT)), headers,
                              connect, new StompSessionHandlerAdapter() {})
                .get(10, TimeUnit.SECONDS);
        return new Stomp(session);
    }

    private static final class Stomp implements AutoCloseable {

        private final StompSession session;

        private final BlockingQueue<Frame> frames = new LinkedBlockingQueue<>();

        Stomp(StompSession session) throws Exception {
            this.session = session;
            StompHeaders subscribe = new StompHeaders();
            subscribe.setDestination(Constant.STOMP_USER_DESTINATION_PREFIX + "/" + Constant.STOMP_ANALYSIS_API_MAPPING);
            subscribe.setReceipt(UUID.randomUUID().toString());
            AtomicReference<Boolean> subscribed = new AtomicReference<>(false);
            Object lock = new Object();
            StompSession.Receiptable receipt = session.subscribe(subscribe, new StompSessionHandlerAdapter() {
                @Override
                public Type getPayloadType(StompHeaders headers) {
                    return byte[].class;
                }

                @Override
                public void handleFrame(StompHeaders headers, Object payload) {
                    frames.add(new Frame(headers.getFirst(Constant.STOMP_ANALYSIS_API_RESPONSE_SUCCESS_KEY),
                                         new String((byte[]) payload, StandardCharsets.UTF_8)));
                }
            });
            receipt.addReceiptTask(() -> {
                synchronized (lock) {
                    subscribed.set(true);
                    lock.notifyAll();
                }
            });
            synchronized (lock) {
                long deadline = System.currentTimeMillis() + 10_000;
                while (!subscribed.get() && System.currentTimeMillis() < deadline) {
                    lock.wait(500);
                }
            }
            assertTrue(subscribed.get(), "no SUBSCRIBE receipt");
        }

        Frame send(String stepUpToken) throws InterruptedException {
            return send(stepUpToken, UNIQUE_NAME);
        }

        Frame send(String stepUpToken, String target) throws InterruptedException {
            StompHeaders headers = new StompHeaders();
            headers.setDestination(Constant.STOMP_APPLICATION_DESTINATION_PREFIX + "/" + Constant.STOMP_ANALYSIS_API_MAPPING);
            headers.set(Constant.STOMP_ANALYSIS_API_REQUEST_ID_KEY, UUID.randomUUID().toString());
            headers.setContentType(new MimeType("application", "json", StandardCharsets.UTF_8));
            if (stepUpToken != null) {
                headers.set(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME, stepUpToken);
            }
            session.send(headers, requestBody(target).getBytes(StandardCharsets.UTF_8));
            Frame frame = frames.poll(10, TimeUnit.SECONDS);
            assertNotNull(frame, "no reply frame");
            return frame;
        }

        @Override
        public void close() {
            session.disconnect();
        }
    }
}
