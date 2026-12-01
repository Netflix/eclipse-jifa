package com.netflix.jifa.tracing;

import org.eclipse.jifa.server.Constant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.MessageHandler;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.MessageBuilder;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;

/**
 * The interceptor sets the request ID while one STOMP {@code SEND} is handled.
 */
public class TestRequestIdChannelInterceptor {

    private final RequestIdChannelInterceptor interceptor = new RequestIdChannelInterceptor();

    private final MessageChannel channel = mock(MessageChannel.class);

    private final MessageHandler handler = mock(MessageHandler.class);

    @AfterEach
    public void after() {
        MDC.clear();
    }

    @Test
    public void sendUsesTheFrameRequestIdUntilItIsHandled() {
        Message<byte[]> send = message(StompCommand.SEND, "frame-id-1");

        interceptor.beforeHandle(send, channel, handler);
        assertEquals("frame-id-1", MDC.get(RequestIds.MDC_KEY));

        interceptor.afterMessageHandled(send, channel, handler, null);
        assertNull(MDC.get(RequestIds.MDC_KEY), "the request ID leaked after the message");
    }

    @Test
    public void sendWithoutARequestIdGetsARandomOne() {
        interceptor.beforeHandle(message(StompCommand.SEND, null), channel, handler);

        assertDoesNotThrow(() -> UUID.fromString(MDC.get(RequestIds.MDC_KEY)));
    }

    @Test
    public void invalidRequestIdIsReplaced() {
        interceptor.beforeHandle(message(StompCommand.SEND, "x\nFAKE LOG LINE"), channel, handler);

        assertDoesNotThrow(() -> UUID.fromString(MDC.get(RequestIds.MDC_KEY)));
    }

    @Test
    public void otherCommandsLeaveTheMdcAlone() {
        for (StompCommand command : new StompCommand[] {StompCommand.CONNECT, StompCommand.SUBSCRIBE, StompCommand.DISCONNECT}) {
            Message<byte[]> other = message(command, "frame-id-2");
            interceptor.beforeHandle(other, channel, handler);
            interceptor.afterMessageHandled(other, channel, handler, null);
            assertNull(MDC.get(RequestIds.MDC_KEY), command.name());
        }
    }

    private static Message<byte[]> message(StompCommand command, String requestId) {
        StompHeaderAccessor accessor = StompHeaderAccessor.create(command);
        if (requestId != null) {
            accessor.setNativeHeader(Constant.STOMP_ANALYSIS_API_REQUEST_ID_KEY, requestId);
        }
        return MessageBuilder.createMessage(new byte[0], accessor.getMessageHeaders());
    }
}
