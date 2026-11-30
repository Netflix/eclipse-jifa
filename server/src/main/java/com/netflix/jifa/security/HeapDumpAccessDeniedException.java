package com.netflix.jifa.security;

import org.eclipse.jifa.common.domain.exception.ErrorCodeException;
import org.eclipse.jifa.server.enums.ServerErrorCode;

import java.io.Serial;

/**
 * The caller may not read the heap dump, and a step-up does not help.
 *
 * <p>It carries {@link ServerErrorCode#ACCESS_DENIED}. REST returns 401, and STOMP returns an error frame with
 * the same error code.</p>
 */
public class HeapDumpAccessDeniedException extends ErrorCodeException {

    @Serial
    private static final long serialVersionUID = 1L;

    public HeapDumpAccessDeniedException(String message) {
        super(ServerErrorCode.ACCESS_DENIED, message);
    }
}
