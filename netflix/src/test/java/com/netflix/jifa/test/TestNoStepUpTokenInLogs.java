package com.netflix.jifa.test;

import org.eclipse.jifa.server.Launcher;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpConstants;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.eclipse.jifa.server.Constant;
import org.eclipse.jifa.server.service.AnalysisApiService;
import com.netflix.jifa.flamecommander.FlameCommanderEventClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.slf4j.LoggerFactory;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.messaging.simp.stomp.StompHeaders;
import org.springframework.messaging.simp.stomp.StompSession;
import org.springframework.messaging.simp.stomp.StompSessionHandlerAdapter;
import org.springframework.scheduling.concurrent.ConcurrentTaskScheduler;
import org.springframework.util.MimeType;
import org.springframework.web.socket.WebSocketHttpHeaders;
import org.springframework.web.socket.client.standard.StandardWebSocketClient;
import org.springframework.web.socket.messaging.WebSocketStompClient;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.boot.test.context.SpringBootTest.WebEnvironment.DEFINED_PORT;

/**
 * JIFA logs at INFO by default, and never logs a step-up token.
 *
 * <p>The test sends a step-up token on a STOMP {@code CONNECT}, on a STOMP {@code SEND}, and on a REST request.
 * It captures every log message at every enabled level, and checks that no message contains the token.</p>
 */
@SpringBootTest(classes = {Launcher.class, TestIdentitySecurityConfiguration.class}, webEnvironment = DEFINED_PORT)
public class TestNoStepUpTokenInLogs {

    // Same mocks as the other full-context STOMP tests, so Spring reuses the cached context.
    @MockitoBean
    private AnalysisApiService apiService;

    @MockitoBean
    private FlameCommanderEventClient gandalfUserAccessService;

    @MockitoBean
    private com.netflix.gandalf.agent.AuthorizationClient gandalfAuthorizationClient;

    private static final String TOKEN = "eyJtest.eyJstep-up-token-" + UUID.randomUUID() + ".signature";

    private final List<String> messages = new CopyOnWriteArrayList<>();

    private AbstractAppender capture;

    @BeforeEach
    public void before() {
        Mockito.when(apiService.invoke(Mockito.any())).thenAnswer(invocation -> CompletableFuture.completedFuture("ok"));

        capture = new AbstractAppender("step-up-token-capture", null, null, true, Property.EMPTY_ARRAY) {
            @Override
            public void append(LogEvent event) {
                messages.add(event.getLoggerName() + " " + event.getMessage().getFormattedMessage());
            }
        };
        capture.start();
        LoggerContext context = (LoggerContext) LogManager.getContext(false);
        context.getConfiguration().getRootLogger().addAppender(capture, Level.ALL, null);
        context.updateLoggers();
    }

    @AfterEach
    public void after() {
        LoggerContext context = (LoggerContext) LogManager.getContext(false);
        context.getConfiguration().getRootLogger().removeAppender(capture.getName());
        context.updateLoggers();
        capture.stop();
    }

    @Test
    public void logLevelIsInfoExceptForTheNetflixPackages() {
        assertFalse(LoggerFactory.getLogger("org.springframework.web.servlet.DispatcherServlet").isDebugEnabled());
        assertFalse(LoggerFactory.getLogger("org.springframework.security.web.FilterChainProxy").isDebugEnabled());
        assertFalse(LoggerFactory.getLogger("com.netflix.springboot.sso.Example").isDebugEnabled());
        assertFalse(LoggerFactory.getLogger("org.eclipse.jifa.server.controller.Example").isDebugEnabled());
        assertTrue(LoggerFactory.getLogger("org.eclipse.jifa.server.controller.Example").isInfoEnabled());

        assertTrue(LoggerFactory.getLogger("com.netflix.jifa.security.Example").isDebugEnabled());
        assertTrue(LoggerFactory.getLogger("com.netflix.jifa.service.Example").isDebugEnabled());
    }

    @Test
    public void stompConnectAndSendDoNotLogTheToken() throws Exception {
        WebSocketHttpHeaders handshake = TestIdentity.handshakeHeaders();
        StompHeaders connect = new StompHeaders();
        connect.set(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME, TOKEN);

        WebSocketStompClient client = new WebSocketStompClient(new StandardWebSocketClient());
        client.setTaskScheduler(new ConcurrentTaskScheduler());
        StompSession session = client
                .connectAsync(URI.create(String.format("ws://localhost:%d/%s", Constant.DEFAULT_PORT, Constant.STOMP_ENDPOINT)),
                              handshake, connect, new StompSessionHandlerAdapter() {})
                .get(10, TimeUnit.SECONDS);
        try {
            StompHeaders send = new StompHeaders();
            send.setDestination(Constant.STOMP_APPLICATION_DESTINATION_PREFIX + "/" + Constant.STOMP_ANALYSIS_API_MAPPING);
            send.setContentType(new MimeType("application", "json", StandardCharsets.UTF_8));
            send.set(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME, TOKEN);
            session.send(send, "{\"namespace\":\"heap-dump\",\"api\":\"x\",\"target\":\"t\"}".getBytes(StandardCharsets.UTF_8));

            // The controller runs on another thread. Wait until it calls the service.
            Mockito.verify(apiService, Mockito.timeout(10_000)).invoke(Mockito.any());
        } finally {
            session.disconnect();
        }

        assertNoToken();
    }

    @Test
    public void restDoesNotLogTheToken() throws Exception {
        HttpRequest request = HttpRequest
                .newBuilder(URI.create("http://localhost:" + Constant.DEFAULT_PORT + Constant.HTTP_API_PREFIX
                                       + Constant.HTTP_ANALYSIS_API_MAPPING))
                .header("Content-Type", "application/json")
                .header(TestIdentity.USER_HEADER, TestIdentity.DEFAULT_USER)
                .header(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME, TOKEN)
                .POST(HttpRequest.BodyPublishers.ofString("{\"namespace\":\"heap-dump\",\"api\":\"x\",\"target\":\"t\"}"))
                .build();
        HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());

        assertNoToken();
    }

    private void assertNoToken() {
        assertFalse(messages.isEmpty(), "no log messages were captured");
        for (String message : messages) {
            assertFalse(message.contains(TOKEN) || message.contains("step-up-token-"),
                        "a log message contains the step-up token: " + message.replace(TOKEN, "<token>"));
        }
    }
}
