package com.netflix.jifa.security;

import org.eclipse.jifa.common.domain.exception.ErrorCode;

/**
 * Netflix error codes.
 *
 * <p>The JSON error body carries {@link #name()}, so these names are part of the wire format. The frontend
 * reads {@code ACCESS_DENIED_STEPUP}.</p>
 */
public enum NetflixErrorCode implements ErrorCode {

    ACCESS_DENIED_STEPUP("Access denied, try step-up"),
    ;

    private final String message;

    NetflixErrorCode(String message) {
        this.message = message;
    }

    @Override
    public String message() {
        return message;
    }
}
