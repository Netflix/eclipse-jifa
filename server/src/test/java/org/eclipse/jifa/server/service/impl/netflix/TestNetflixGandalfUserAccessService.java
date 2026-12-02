package org.eclipse.jifa.server.service.impl.netflix;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Tests the FlameCommander metadata lookup and its fail-closed response handling. */
public class TestNetflixGandalfUserAccessService {
    private static final InstanceCommand COMMAND = InstanceCommand.parseParam(
            "s3!i-0123abcd!5f0c6e2a-1111-2222-3333-444455556666!1234");

    @Test
    public void flamecommanderLookupUrlUsesInstanceAndCommand() {
        NetflixGandalfUserAccessService service = new NetflixGandalfUserAccessService();
        ReflectionTestUtils.setField(service, "flamecommanderApi", "https://fc.invalid/");

        assertEquals("https://fc.invalid/api/jifa/fc-event/i-0123abcd/5f0c6e2a-1111-2222-3333-444455556666",
                     service.getFcProfileLookupUrl(COMMAND));
    }

    @Test
    public void notFoundReturnsNoEvent() throws Exception {
        NetflixGandalfUserAccessService service = service(404, "");

        assertNull(service.loadFlamecommanderEvent(COMMAND));
    }

    @Test
    public void serverFailureFailsClosed() {
        NetflixGandalfUserAccessService service = service(503, "");

        assertThrows(IOException.class, () -> service.loadFlamecommanderEvent(COMMAND));
    }

    @Test
    public void malformedBodyFailsClosed() {
        NetflixGandalfUserAccessService service = service(200, "not-json");

        assertThrows(IOException.class, () -> service.loadFlamecommanderEvent(COMMAND));
    }

    @Test
    public void missingApplicationFailsClosed() {
        NetflixGandalfUserAccessService service = service(200, "[{\"account_id\":\"a\"}]");

        assertThrows(IOException.class, () -> service.loadFlamecommanderEvent(COMMAND));
    }

    @Test
    public void validEventReturnsApplication() throws Exception {
        NetflixGandalfUserAccessService service = service(200, "[{\"application\":\"my-app\"}]");

        assertEquals("my-app", service.loadFlamecommanderEvent(COMMAND).getApplication());
    }

    private static NetflixGandalfUserAccessService service(int status, String body) {
        return new NetflixGandalfUserAccessService("https://fc.invalid/",
                url -> new NetflixGandalfUserAccessService.EventTransport.Response(status, body));
    }
}
