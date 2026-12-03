package com.netflix.jifa.test;

import org.eclipse.jifa.server.Launcher;
import org.eclipse.jifa.server.Configuration;
import org.eclipse.jifa.server.Constant;
import org.eclipse.jifa.server.service.AnalysisApiService;
import com.netflix.jifa.flamecommander.FlameCommanderEventClient;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.messaging.simp.stomp.StompSession;
import org.springframework.messaging.simp.stomp.StompSessionHandlerAdapter;
import org.springframework.scheduling.concurrent.ConcurrentTaskScheduler;
import org.springframework.web.socket.WebSocketHttpHeaders;
import org.springframework.web.socket.client.standard.StandardWebSocketClient;
import org.springframework.web.socket.messaging.WebSocketStompClient;

import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.boot.test.context.SpringBootTest.WebEnvironment.DEFINED_PORT;

/**
 * Only the configured JIFA origin can open the STOMP endpoint from a browser.
 *
 * <p>The test reads the allowed origin from {@code jifa.stomp-allowed-origins}. The test configuration sets
 * {@code https://jifa.invalid}. In the Newt build, the packaged {@code application-test.yml} sets the mgmttest
 * origin instead. Browsers always send an {@code Origin} header on a WebSocket handshake. Non-browser clients usually do not,
 * and Spring checks the origin only when the header is present.</p>
 */
@SpringBootTest(classes = {Launcher.class, TestIdentitySecurityConfiguration.class}, webEnvironment = DEFINED_PORT)
public class TestStompOriginAllowlist {

    // Same mocks as the other full-context STOMP tests, so Spring reuses the cached context.
    @MockitoBean
    private AnalysisApiService apiService;

    @MockitoBean
    private FlameCommanderEventClient gandalfUserAccessService;

    @MockitoBean
    private com.netflix.gandalf.agent.AuthorizationClient gandalfAuthorizationClient;

    @Autowired
    private Configuration config;

    @Test
    public void foreignOriginIsRejected() {
        ExecutionException e = assertThrows(ExecutionException.class,
                                             () -> connect(withOrigin("https://evil.example")));
        assertTrue(String.valueOf(e.getCause().getMessage()).contains("403"),
                   "expected HTTP 403 from the handshake, got: " + e.getCause());
    }

    @Test
    public void allowedOriginConnects() throws Exception {
        StompSession session = connect(withOrigin(config.getStompAllowedOrigins()[0]));
        assertTrue(session.isConnected());
        session.disconnect();
    }

    @Test
    public void handshakeWithoutOriginConnects() throws Exception {
        StompSession session = connect(TestIdentity.handshakeHeaders());
        assertTrue(session.isConnected());
        session.disconnect();
    }

    private static WebSocketHttpHeaders withOrigin(String origin) {
        WebSocketHttpHeaders headers = TestIdentity.handshakeHeaders();
        headers.setOrigin(origin);
        return headers;
    }

    private static StompSession connect(WebSocketHttpHeaders headers) throws Exception {
        WebSocketStompClient client = new WebSocketStompClient(new StandardWebSocketClient());
        client.setTaskScheduler(new ConcurrentTaskScheduler());
        return client.connectAsync(String.format("ws://localhost:%d/%s", Constant.DEFAULT_PORT, Constant.STOMP_ENDPOINT),
                                   headers,
                                   new StompSessionHandlerAdapter() {})
                     .get(10, TimeUnit.SECONDS);
    }
}
