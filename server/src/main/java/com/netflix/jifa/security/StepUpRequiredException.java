package com.netflix.jifa.security;

import org.eclipse.jifa.common.domain.exception.ErrorCodeException;

import java.io.Serial;

/**
 * The caller may read the heap dump after a Stairmaster step-up.
 *
 * <p>It carries {@link NetflixErrorCode#ACCESS_DENIED_STEPUP} and the unchanged Stairmaster message. The
 * frontend reads the step-up URL from that message. REST returns 403, and STOMP returns an error frame with the
 * same error code and message.</p>
 */
public class StepUpRequiredException extends ErrorCodeException {

    @Serial
    private static final long serialVersionUID = 1L;

    /**
     * @param stairmasterMessage the message of the Stairmaster challenge
     */
    public StepUpRequiredException(String stairmasterMessage) {
        // No cause: the JSON error body takes the message of the deepest cause, which would replace this one.
        super(NetflixErrorCode.ACCESS_DENIED_STEPUP, stairmasterMessage);
    }
}
