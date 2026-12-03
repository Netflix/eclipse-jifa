package com.netflix.jifa.security;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcementException;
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

        JsonObject context = new JsonObject();
        context.addProperty("environment", "test");
        context.addProperty("origin", "https://jifa.invalid");
        StepUpEnforcementException challenge = new StepUpEnforcementException("https://stairmaster.invalid/x", context);
        handler.handleStepUpRequired(new StepUpRequiredException(challenge), response);

        assertEquals(403, response.getStatus());
        assertEquals("application/problem+json", response.getContentType());
        JsonObject body = body(response);
        assertEquals("ACCESS_DENIED_STEPUP", body.get("errorCode").getAsString());
        assertEquals(challenge.getMessage(), body.get("message").getAsString());
        assertEquals(JsonParser.parseString(challenge.getResponseBody()).getAsJsonObject().get("type"), body.get("type"));
        assertEquals(context, body.getAsJsonObject("stepUpContext"));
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
