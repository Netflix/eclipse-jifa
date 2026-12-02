package com.netflix.jifa.flamecommander;

import org.eclipse.jifa.server.service.impl.netflix.InstanceCommand;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.net.SocketTimeoutException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Tests the FlameCommander metadata lookup and its fail-closed response handling. */
public class TestFlameCommanderEventClient {
    private static final InstanceCommand COMMAND = InstanceCommand.parseParam(
            "s3!i-0123abcd!5f0c6e2a-1111-2222-3333-444455556666!1234");

    @Test
    public void flamecommanderLookupUrlUsesInstanceAndCommand() {
        FlameCommanderEventClient service = new FlameCommanderEventClient();
        ReflectionTestUtils.setField(service, "flamecommanderApi", "https://fc.invalid/");

        assertEquals("https://fc.invalid/api/jifa/fc-event/i-0123abcd/5f0c6e2a-1111-2222-3333-444455556666",
                     service.getFcProfileLookupUrl(COMMAND));
    }

    @Test
    public void notFoundReturnsNoEvent() throws Exception {
        FlameCommanderEventClient service = service(404, "");

        assertNull(service.loadEvent(COMMAND));
    }

    @Test
    public void serverFailureFailsClosed() {
        FlameCommanderEventClient service = service(503, "");

        assertThrows(IOException.class, () -> service.loadEvent(COMMAND));
    }

    @Test
    public void timeoutFailsClosed() {
        FlameCommanderEventClient service = new FlameCommanderEventClient("https://fc.invalid/",
                url -> { throw new SocketTimeoutException("read timed out"); });

        assertThrows(SocketTimeoutException.class, () -> service.loadEvent(COMMAND));
    }

    @Test
    public void malformedBodyFailsClosed() {
        FlameCommanderEventClient service = service(200, "not-json");

        assertThrows(IOException.class, () -> service.loadEvent(COMMAND));
    }

    @Test
    public void missingApplicationFailsClosed() {
        FlameCommanderEventClient service = service(200, "[{\"account_id\":\"a\"}]");

        assertThrows(IOException.class, () -> service.loadEvent(COMMAND));
    }

    @Test
    public void validEventReturnsApplication() throws Exception {
        FlameCommanderEventClient service = service(200, "[{\"application\":\"my-app\"}]");

        assertEquals("my-app", service.loadEvent(COMMAND).getApplication());
    }

    private static FlameCommanderEventClient service(int status, String body) {
        return new FlameCommanderEventClient("https://fc.invalid/",
                url -> new FlameCommanderEventClient.EventTransport.Response(status, body));
    }
}
