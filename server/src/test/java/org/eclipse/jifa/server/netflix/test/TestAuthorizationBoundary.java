package org.eclipse.jifa.server.netflix.test;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.netflix.jifa.security.StepUpSsoCaller;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpConstants;
import org.eclipse.jifa.common.util.Validate;
import org.eclipse.jifa.server.Constant;
import org.eclipse.jifa.server.domain.entity.shared.file.BaseFileEntity;
import org.eclipse.jifa.server.enums.ServerErrorCode;
import org.eclipse.jifa.server.service.UserService;
import org.eclipse.jifa.server.service.impl.netflix.NetflixGandalfUserAccessService;
import org.eclipse.jifa.server.service.impl.netflix.PathLookupService;
import org.eclipse.jifa.server.service.impl.netflix.ReadAheadService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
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
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.verify;
import static org.springframework.boot.test.context.SpringBootTest.WebEnvironment.DEFINED_PORT;

/**
 * Characterization tests for the authorization boundary over REST and STOMP.
 *
 * <p>The real controllers, {@code AnalysisApiService}, and {@code ReadOnlyFileServiceImpl} run. Only the
 * per-dump decision, the path lookup, and read-ahead are mocked. The unit test
 * {@code TestNetflixGandalfUserAccessService} covers the decision itself.</p>
 *
 * <p>These tests pin what Phase 1a must keep:</p>
 * <ul>
 *   <li>the check runs synchronously, on the request thread, with the caller's identity;</li>
 *   <li>{@code fc.adminGroup} maps to step-up eligibility;</li>
 *   <li>the STOMP {@code SEND} step-up header reaches the check, and does not outlive the message;</li>
 *   <li>the REST and STOMP denial wire format, which the frontend parses.</li>
 * </ul>
 *
 * <p>This class uses its own mock set, so it gets its own context. The other full-context tests keep
 * their context open on {@link Constant#DEFAULT_PORT} and the SBN Metatron port, so this class binds
 * free ports instead. JIFA sets the server port from {@code jifa.port}, and that value must be positive.</p>
 */
@SpringBootTest(webEnvironment = DEFINED_PORT)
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


    private static final String TOKEN = "header.payload.signature";

    // The frontend reads the Stairmaster URL from the 10th word of this message.
    private static final String STEP_UP_MESSAGE =
            "Step-up is required for this resource, open this link to continue: https://stairmaster.invalid/x";

    @LocalServerPort
    private int port;

    @MockBean
    private NetflixGandalfUserAccessService accessService;

    @MockBean
    private PathLookupService pathLookupService;

    @MockBean
    private ReadAheadService readAheadService;

    @Autowired
    private UserService userService;

    // Read from configuration. In the Newt build, the packaged application-test.yml sets a different group.
    @Value("${fc.adminGroup}")
    private String adminGroup;

    @TempDir
    Path tempDir;

    /** What the access check saw, captured inside the check. */
    /**
     * @param eligible the caller carried the {@code NETFLIX_STEPUP_ELIGIBLE} authority
     * @param stepUpAttached the caller carried a {@code StepUpAuthority}
     */
    private record Observed(String user, boolean admin, String token, String thread,
                            boolean eligible, boolean stepUpAttached) {
    }

    private final AtomicReference<Observed> observed = new AtomicReference<>();

    @BeforeEach
    public void before() throws IOException {
        Path dump = Files.writeString(tempDir.resolve("heapdump.hprof"), "not a real dump");
        Mockito.when(pathLookupService.lookupFile(any(), any(), any())).thenReturn(dump);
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
    public void restDenyIs401AccessDenied() throws Exception {
        deny(ServerErrorCode.ACCESS_DENIED, "Access denied by gandalf");

        HttpResponse<String> response = rest("alice@example.com", null);

        assertEquals(401, response.statusCode());
        assertEquals("ACCESS_DENIED", errorCode(response.body()));
        Mockito.verifyNoInteractions(readAheadService);
    }

    @Test
    public void restStepUpIs403WithMessageUnchanged() throws Exception {
        deny(ServerErrorCode.ACCESS_DENIED_STEPUP, STEP_UP_MESSAGE);

        HttpResponse<String> response = rest("admin@example.com", adminGroup);

        assertEquals(403, response.statusCode());
        JsonObject body = JsonParser.parseString(response.body()).getAsJsonObject();
        assertEquals("ACCESS_DENIED_STEPUP", body.get("errorCode").getAsString());
        assertEquals(STEP_UP_MESSAGE, body.get("message").getAsString());
        Mockito.verifyNoInteractions(readAheadService);
    }

    @Test
    public void restWithoutIdentityIs401BeforeTheCheck() throws Exception {
        allow();

        HttpResponse<String> response = rest(null, null);

        assertEquals(401, response.statusCode());
        assertNull(observed.get());
    }

    // ---- REST file view ----
    //
    // The frontend calls GET /jifa-api/files/<target> first. FileController reaches the check through
    // getFileViewByUniqueName, which calls getFileByUniqueName on "this". Phase 1a must annotate both methods.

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
        deny(ServerErrorCode.ACCESS_DENIED, "Access denied by gandalf");

        HttpResponse<String> response = restFileView("alice@example.com", null);

        assertEquals(401, response.statusCode());
        assertEquals("ACCESS_DENIED", errorCode(response.body()));
        Mockito.verifyNoInteractions(readAheadService);
    }

    @Test
    public void fileViewStepUpIs403WithMessageUnchanged() throws Exception {
        deny(ServerErrorCode.ACCESS_DENIED_STEPUP, STEP_UP_MESSAGE);

        HttpResponse<String> response = restFileView("admin@example.com", adminGroup);

        assertEquals(403, response.statusCode());
        JsonObject body = JsonParser.parseString(response.body()).getAsJsonObject();
        assertEquals("ACCESS_DENIED_STEPUP", body.get("errorCode").getAsString());
        assertEquals(STEP_UP_MESSAGE, body.get("message").getAsString());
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
    public void stompSendStepUpHeaderReachesCheckForThatMessageOnly() throws Exception {
        allow();

        try (Stomp stomp = stomp("admin@example.com", adminGroup)) {
            stomp.send(TOKEN);
            assertEquals(TOKEN, observed.get().token());
            assertTrue(observed.get().stepUpAttached());
            assertTrue(observed.get().eligible());

            // The next message has no header. The previous message's token must not carry over.
            stomp.send(null);
            assertNull(observed.get().token());
            assertTrue(!observed.get().stepUpAttached());
            assertTrue(observed.get().eligible());
        }
    }

    @Test
    public void stompDenyIsErrorFrameWithAccessDenied() throws Exception {
        deny(ServerErrorCode.ACCESS_DENIED, "Access denied by gandalf");

        try (Stomp stomp = stomp("alice@example.com", null)) {
            Frame frame = stomp.send(null);

            assertEquals("false", frame.success());
            assertEquals("ACCESS_DENIED", errorCode(frame.body()));
            Mockito.verifyNoInteractions(readAheadService);
        }
    }

    @Test
    public void stompStepUpIsErrorFrameWithMessageUnchanged() throws Exception {
        deny(ServerErrorCode.ACCESS_DENIED_STEPUP, STEP_UP_MESSAGE);

        try (Stomp stomp = stomp("admin@example.com", adminGroup)) {
            Frame frame = stomp.send(null);

            assertEquals("false", frame.success());
            JsonObject body = JsonParser.parseString(frame.body()).getAsJsonObject();
            assertEquals("ACCESS_DENIED_STEPUP", body.get("errorCode").getAsString());
            assertEquals(STEP_UP_MESSAGE, body.get("message").getAsString());
        }
    }

    // ---- helpers ----

    private void allow() {
        doAnswer(invocation -> {
            record(invocation.getArgument(0));
            return null;
        }).when(accessService).checkAuthorityForCurrentUser(any());
    }

    private void deny(ServerErrorCode code, String message) {
        doAnswer(invocation -> {
            record(invocation.getArgument(0));
            Validate.error(code, message);
            return null;
        }).when(accessService).checkAuthorityForCurrentUser(any());
    }

    private void record(BaseFileEntity file) {
        assertEquals(UNIQUE_NAME, file.getUniqueName());
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        var user = userService.getCurrentUser();
        StepUpSsoCaller enriched = auth instanceof StepUpSsoCaller s ? s : null;
        observed.set(new Observed(auth == null ? null : auth.getName(),
                                  user != null && user.isAdmin(),
                                  NetflixGandalfUserAccessService.STEP_UP_TOKEN.get(),
                                  Thread.currentThread().getName(),
                                  enriched != null && enriched.isStepUpEligible(),
                                  enriched != null && enriched.getStepUpAuthority().isPresent()));
    }

    private static String requestBody() {
        JsonObject body = new JsonObject();
        body.addProperty(Constant.ANALYSIS_API_REQUEST_NAMESPACE_KEY, "heap-dump");
        body.addProperty(Constant.ANALYSIS_API_REQUEST_API_KEY, "no-such-api");
        body.addProperty(Constant.ANALYSIS_API_REQUEST_TARGET_KEY, UNIQUE_NAME);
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
        StompSession session = client
                .connectAsync(String.format("ws://localhost:%d/%s", port, Constant.STOMP_ENDPOINT), headers,
                              new StompSessionHandlerAdapter() {})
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
            StompHeaders headers = new StompHeaders();
            headers.setDestination(Constant.STOMP_APPLICATION_DESTINATION_PREFIX + "/" + Constant.STOMP_ANALYSIS_API_MAPPING);
            headers.set(Constant.STOMP_ANALYSIS_API_REQUEST_ID_KEY, UUID.randomUUID().toString());
            headers.setContentType(new MimeType("application", "json", StandardCharsets.UTF_8));
            if (stepUpToken != null) {
                headers.set(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME, stepUpToken);
            }
            session.send(headers, requestBody().getBytes(StandardCharsets.UTF_8));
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
