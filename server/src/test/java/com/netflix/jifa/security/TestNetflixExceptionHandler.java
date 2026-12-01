package com.netflix.jifa.security;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The Netflix denials keep the upstream status codes and JSON body.
 */
public class TestNetflixExceptionHandler {

    private final NetflixExceptionHandler handler = new NetflixExceptionHandler();

    @Test
    public void heapDumpAccessDenialIs401AccessDenied() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.handleHeapDumpAccessDenied(new HeapDumpAccessDeniedException("Access denied by gandalf"), response);

        assertEquals(401, response.getStatus());
        JsonObject body = body(response);
        assertEquals("ACCESS_DENIED", body.get("errorCode").getAsString());
        assertEquals("Access denied by gandalf", body.get("message").getAsString());
    }

    @Test
    public void stepUpIs403WithTheStairmasterMessage() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.handleStepUpRequired(new StepUpRequiredException("visit https://stairmaster.invalid/x"), response);

        assertEquals(403, response.getStatus());
        JsonObject body = body(response);
        assertEquals("ACCESS_DENIED_STEPUP", body.get("errorCode").getAsString());
        assertEquals("visit https://stairmaster.invalid/x", body.get("message").getAsString());
    }

    @Test
    public void springAccessDeniedIs401AccessDenied() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.handleAccessDenied(new AccessDeniedException("Access Denied"), response);

        assertEquals(401, response.getStatus());
        assertEquals("ACCESS_DENIED", body(response).get("errorCode").getAsString());
    }

    private static JsonObject body(MockHttpServletResponse response) throws Exception {
        return JsonParser.parseString(response.getContentAsString()).getAsJsonObject();
    }
}
