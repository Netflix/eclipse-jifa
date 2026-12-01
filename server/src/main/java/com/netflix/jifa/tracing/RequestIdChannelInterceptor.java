package com.netflix.jifa.tracing;

import org.eclipse.jifa.server.Constant;
import org.slf4j.MDC;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.MessageHandler;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.ExecutorChannelInterceptor;
import org.springframework.messaging.support.MessageHeaderAccessor;

/**
 * Puts the request ID in the MDC while JIFA handles one STOMP {@code SEND}.
 *
 * <p>It runs on the thread that handles the message. It uses the frame's {@code request-id} header if it is valid,
 * or a new random ID. The reply still carries the client's own header value, as before.</p>
 */
public class RequestIdChannelInterceptor implements ExecutorChannelInterceptor {

    @SuppressWarnings("NullableProblems")
    @Override
    public Message<?> beforeHandle(Message<?> message, MessageChannel channel, MessageHandler handler) {
        if (isSend(message)) {
            StompHeaderAccessor accessor = MessageHeaderAccessor.getAccessor(message, StompHeaderAccessor.class);
            MDC.put(RequestIds.MDC_KEY,
                    RequestIds.accept(accessor.getFirstNativeHeader(Constant.STOMP_ANALYSIS_API_REQUEST_ID_KEY)));
        }
        return message;
    }

    @SuppressWarnings("NullableProblems")
    @Override
    public void afterMessageHandled(Message<?> message, MessageChannel channel, MessageHandler handler, Exception ex) {
        if (isSend(message)) {
            MDC.remove(RequestIds.MDC_KEY);
        }
    }

    private static boolean isSend(Message<?> message) {
        StompHeaderAccessor accessor = MessageHeaderAccessor.getAccessor(message, StompHeaderAccessor.class);
        return accessor != null && StompCommand.SEND.equals(accessor.getCommand());
    }
}
