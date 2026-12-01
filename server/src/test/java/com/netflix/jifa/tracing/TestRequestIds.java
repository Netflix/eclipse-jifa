package com.netflix.jifa.tracing;

import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * Only short, plain request IDs reach the logs.
 */
public class TestRequestIds {

    @Test
    public void plainIdIsKept() {
        assertEquals("abc-123_x.y:z", RequestIds.accept("abc-123_x.y:z"));
        String uuid = UUID.randomUUID().toString();
        assertEquals(uuid, RequestIds.accept(uuid));
    }

    @Test
    public void missingIdBecomesARandomUuid() {
        assertDoesNotThrow(() -> UUID.fromString(RequestIds.accept(null)));
        assertDoesNotThrow(() -> UUID.fromString(RequestIds.accept("")));
    }

    @Test
    public void idThatCouldInjectLogTextIsReplaced() {
        for (String bad : new String[] {"a\nFAKE LOG LINE", "a b", "a\"b", "${jndi:x}", "a%0Ab", "x".repeat(129)}) {
            String accepted = RequestIds.accept(bad);
            assertNotEquals(bad, accepted, bad);
            assertDoesNotThrow(() -> UUID.fromString(accepted), bad);
        }
    }
}
