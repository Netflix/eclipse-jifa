package org.eclipse.jifa.server.service.impl.netflix;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The FlameCommander lookup. {@code com.netflix.jifa.security.TestHeapDumpAccess} covers the access decision.
 */
public class TestNetflixGandalfUserAccessService {

    @Test
    public void flamecommanderLookupUrlUsesInstanceAndCommand() {
        NetflixGandalfUserAccessService service = new NetflixGandalfUserAccessService();
        ReflectionTestUtils.setField(service, "flamecommanderApi", "https://fc.invalid/");

        assertEquals("https://fc.invalid/api/jifa/fc-event/i-0123abcd/5f0c6e2a-1111-2222-3333-444455556666",
                     service.getFcProfileLookupUrl(
                             InstanceCommand.parseParam("s3!i-0123abcd!5f0c6e2a-1111-2222-3333-444455556666!1234")));
    }
}
