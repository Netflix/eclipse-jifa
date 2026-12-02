package com.netflix.jifa.security;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcementException;
import org.eclipse.jifa.common.domain.exception.ErrorCodeException;
import org.eclipse.jifa.server.domain.exception.ErrorDetailsAccessor;

import java.io.Serial;

/**
 * The caller may read the heap dump after a Stairmaster step-up.
 *
 * <p>It preserves the Stairmaster challenge without retaining the enforcement exception as a cause.
 * REST returns the problem body alongside the existing error code and message.</p>
 */
public class StepUpRequiredException extends ErrorCodeException implements ErrorDetailsAccessor {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String problemBody;

    public StepUpRequiredException(StepUpEnforcementException challenge) {
        // No cause: the JSON error body takes the message of the deepest cause.
        super(NetflixErrorCode.ACCESS_DENIED_STEPUP, challenge.getMessage());
        this.problemBody = challenge.getResponseBody();
    }

    @Override
    public JsonObject errorDetails() {
        return problemResponse();
    }

    JsonObject problemResponse() {
        JsonObject body = JsonParser.parseString(problemBody).getAsJsonObject();
        body.addProperty("errorCode", NetflixErrorCode.ACCESS_DENIED_STEPUP.name());
        body.addProperty("message", getMessage());
        return body;
    }
}
