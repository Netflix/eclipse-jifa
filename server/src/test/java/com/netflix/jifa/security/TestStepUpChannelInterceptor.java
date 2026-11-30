package com.netflix.jifa.security;

import com.netflix.infosec.stairmaster.enforcement.client.StepUpConstants;
import com.netflix.springboot.sso.caller.SsoCaller;
import org.eclipse.jifa.server.netflix.test.TestIdentity;
import org.junit.jupiter.api.Test;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.MessageBuilder;

import java.security.Principal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * The STOMP interceptor adds the step-up authorities to one {@code SEND} message only.
 */
public class TestStepUpChannelInterceptor {

    private static final String GROUP = "stepup-admins@example.com";

    private static final String TOKEN = "header.payload.signature";

    private final StepUpChannelInterceptor interceptor = new StepUpChannelInterceptor(GROUP);

    private final MessageChannel channel = mock(MessageChannel.class);

    @Test
    public void sendWithTokenGetsAnEnrichedUserOnACopy() {
        SsoCaller caller = TestIdentity.caller("alice@example.com", null);
        Message<byte[]> original = message(StompCommand.SEND, caller, TOKEN);

        Message<?> result = interceptor.preSend(original, channel);

        StepUpSsoCaller enriched = assertInstanceOf(StepUpSsoCaller.class, userOf(result));
        assertTrue(enriched.getStepUpAuthority().isPresent());
        assertSame(caller, userOf(original), "the original message user changed");
        assertEquals("session-1", StompHeaderAccessor.wrap(result).getSessionId());
        assertSame(original.getPayload(), result.getPayload());
    }

    @Test
    public void sendFromAGroupMemberIsEnrichedWithoutAToken() {
        Message<?> result = interceptor.preSend(
                message(StompCommand.SEND, TestIdentity.caller("admin@example.com", GROUP), null), channel);

        StepUpSsoCaller enriched = assertInstanceOf(StepUpSsoCaller.class, userOf(result));
        assertTrue(enriched.isStepUpEligible());
        assertFalse(enriched.getStepUpAuthority().isPresent());
    }

    @Test
    public void sendWithNothingToAddIsUnchanged() {
        Message<byte[]> original = message(StompCommand.SEND, TestIdentity.caller("alice@example.com", null), null);
        assertSame(original, interceptor.preSend(original, channel));
    }

    @Test
    public void otherCommandsAreUnchanged() {
        for (StompCommand command : new StompCommand[]{StompCommand.CONNECT, StompCommand.SUBSCRIBE}) {
            Message<byte[]> original = message(command, TestIdentity.caller("alice@example.com", null), TOKEN);
            assertSame(original, interceptor.preSend(original, channel), command.name());
        }
    }

    @Test
    public void sendWithoutAnAuthenticatedUserIsUnchanged() {
        Message<byte[]> original = message(StompCommand.SEND, () -> "not-an-authentication", TOKEN);
        assertSame(original, interceptor.preSend(original, channel));
    }

    private static Message<byte[]> message(StompCommand command, Principal user, String token) {
        StompHeaderAccessor accessor = StompHeaderAccessor.create(command);
        accessor.setSessionId("session-1");
        accessor.setDestination("/ad/analysis");
        accessor.setUser(user);
        if (token != null) {
            accessor.setNativeHeader(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME, token);
        }
        accessor.setLeaveMutable(true);
        return MessageBuilder.createMessage(new byte[]{1, 2, 3}, accessor.getMessageHeaders());
    }

    private static Principal userOf(Message<?> message) {
        return StompHeaderAccessor.wrap(message).getUser();
    }
}
