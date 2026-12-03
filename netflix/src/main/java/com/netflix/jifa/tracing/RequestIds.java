package com.netflix.jifa.tracing;

import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The request ID that JIFA puts in the logging MDC for each HTTP request and each STOMP {@code SEND}.
 *
 * <p>The log pattern prints it as {@code req=%X{requestId}}. The analysis executors copy the MDC to their worker
 * threads, so the analysis log lines carry it too.</p>
 */
public final class RequestIds {

    /** The MDC key. */
    public static final String MDC_KEY = "requestId";

    /** The HTTP header that a client may set. The frontend sends it on analysis requests. */
    public static final String HTTP_HEADER = "X-Request-ID";

    /** Accept only a short, plain value, so that a client can not inject text into the logs. */
    private static final Pattern VALID = Pattern.compile("[A-Za-z0-9._:-]{1,128}");

    private RequestIds() {
    }

    /**
     * @param presented the ID that the client sent, or {@code null}
     * @return the presented ID if it is valid, or a new random ID
     */
    public static String accept(String presented) {
        if (presented != null && VALID.matcher(presented).matches()) {
            return presented;
        }
        return UUID.randomUUID().toString();
    }
}
