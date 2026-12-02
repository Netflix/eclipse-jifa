package com.netflix.jifa.security;

import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.eclipse.jifa.common.domain.exception.ErrorCodeException;
import org.eclipse.jifa.server.enums.ServerErrorCode;
import org.eclipse.jifa.server.util.ErrorUtil;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Maps the Netflix access denials to REST responses.
 *
 * <p>It runs before the upstream {@code GlobalExceptionHandler}, which handles every other exception. The body
 * has the upstream format, so the frontend reads it unchanged.</p>
 * <ul>
 *   <li>{@link HeapDumpAccessDeniedException}: 401 with {@code ACCESS_DENIED}. The upstream handler returns the
 *       same response, but logs a denial as an error with a stack trace.</li>
 *   <li>{@link StepUpRequiredException}: 403 with {@code ACCESS_DENIED_STEPUP} and the Stairmaster message.</li>
 *   <li>A Spring {@link AccessDeniedException}: 401 with {@code ACCESS_DENIED}. {@link HeapDumpAccess} does not
 *       throw it, but method security can.</li>
 * </ul>
 */
@ControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
@Slf4j
public class NetflixExceptionHandler implements Ordered {

    @ExceptionHandler(HeapDumpAccessDeniedException.class)
    public void handleHeapDumpAccessDenied(HeapDumpAccessDeniedException e, HttpServletResponse response)
            throws IOException {
        log.info("heap dump access denied: {}", e.getMessage());
        write(response, HttpServletResponse.SC_UNAUTHORIZED, e);
    }

    @ExceptionHandler(StepUpRequiredException.class)
    public void handleStepUpRequired(StepUpRequiredException e, HttpServletResponse response) throws IOException {
        log.info("step-up required: {}", e.getMessage());
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("application/problem+json");
        response.getOutputStream().write(e.problemResponse().toString().getBytes(StandardCharsets.UTF_8));
    }

    @ExceptionHandler(AccessDeniedException.class)
    public void handleAccessDenied(AccessDeniedException e, HttpServletResponse response) throws IOException {
        log.warn("access denied: {}", e.getMessage());
        write(response, HttpServletResponse.SC_UNAUTHORIZED,
              new ErrorCodeException(ServerErrorCode.ACCESS_DENIED, "Access denied"));
    }

    private static void write(HttpServletResponse response, int status, Throwable error) throws IOException {
        // Same as the upstream handler: status and body only.
        response.setStatus(status);
        response.getOutputStream().write(ErrorUtil.toJson(error));
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }
}
