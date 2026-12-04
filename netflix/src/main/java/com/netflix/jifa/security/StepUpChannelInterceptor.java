package com.netflix.jifa.security;

import com.netflix.infosec.stairmaster.enforcement.client.StepUpConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.ChannelInterceptor;
import org.springframework.messaging.support.MessageBuilder;
import org.springframework.messaging.support.MessageHeaderAccessor;
import org.springframework.security.core.Authentication;

import java.security.Principal;

/**
 * Adds the Netflix step-up authorities to the caller of one STOMP {@code SEND} message.
 *
 * <p>It returns a copy of the message whose user is a {@link StepUpSsoCaller}. The session principal does not
 * change, so a token on one message never reaches a later message. It reads the step-up header, but does not
 * validate the token. Other STOMP commands pass through unchanged.</p>
 */
public class StepUpChannelInterceptor implements ChannelInterceptor {

    private static final Logger log = LoggerFactory.getLogger(StepUpChannelInterceptor.class);

    private final String eligibilityGroup;

    public StepUpChannelInterceptor(String eligibilityGroup) {
        this.eligibilityGroup = eligibilityGroup;
    }

    @SuppressWarnings("NullableProblems")
    @Override
    public Message<?> preSend(Message<?> message, MessageChannel channel) {
        StompHeaderAccessor accessor = MessageHeaderAccessor.getAccessor(message, StompHeaderAccessor.class);
        if (accessor == null || !StompCommand.SEND.equals(accessor.getCommand())) {
            return message;
        }

        Principal user = accessor.getUser();
        if (!(user instanceof Authentication current)) {
            return message;
        }
        StepUpAuthority stepUp = StepUpAuthority.ofPresentedToken(
                accessor.getFirstNativeHeader(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME));
        Authentication enriched = StepUpSsoCaller.enrich(current, eligibilityGroup, stepUp);
        if (enriched == current) {
            return message;
        }

        StepUpSsoCaller.logAttached(log, "stomp", enriched);

        StompHeaderAccessor copy = StompHeaderAccessor.wrap(message);
        copy.setUser(enriched);
        return MessageBuilder.createMessage(message.getPayload(), copy.getMessageHeaders());
    }
}
