package com.netflix.jifa.tracing;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * The filter sets the request ID for the request, and leaves no ID behind.
 */
public class TestRequestIdFilter {

    private final RequestIdFilter filter = new RequestIdFilter();

    @AfterEach
    public void after() {
        MDC.clear();
    }

    @Test
    public void headerValueIsUsedDuringTheRequestOnly() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(RequestIds.HTTP_HEADER, "client-id-1");

        assertEquals("client-id-1", idSeenBy(request));
        assertNull(MDC.get(RequestIds.MDC_KEY), "the request ID leaked after the request");
    }

    @Test
    public void missingHeaderGetsARandomId() throws Exception {
        String seen = idSeenBy(new MockHttpServletRequest());

        assertDoesNotThrow(() -> UUID.fromString(seen));
        assertNull(MDC.get(RequestIds.MDC_KEY));
    }

    @Test
    public void invalidHeaderIsReplaced() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(RequestIds.HTTP_HEADER, "x\nFAKE LOG LINE");

        assertDoesNotThrow(() -> UUID.fromString(idSeenBy(request)));
    }

    @Test
    public void previousValueIsRestored() throws Exception {
        MDC.put(RequestIds.MDC_KEY, "outer");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(RequestIds.HTTP_HEADER, "inner");

        assertEquals("inner", idSeenBy(request));
        assertEquals("outer", MDC.get(RequestIds.MDC_KEY));
    }

    private String idSeenBy(MockHttpServletRequest request) throws Exception {
        AtomicReference<String> seen = new AtomicReference<>();
        MockFilterChain chain = new MockFilterChain() {
            @Override
            public void doFilter(jakarta.servlet.ServletRequest req, jakarta.servlet.ServletResponse res) {
                seen.set(MDC.get(RequestIds.MDC_KEY));
            }
        };
        filter.doFilter(request, new MockHttpServletResponse(), chain);
        return seen.get();
    }
}
