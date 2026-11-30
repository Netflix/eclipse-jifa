package com.netflix.jifa.security;

import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcer;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The presented step-up token stays private.
 */
public class TestStepUpAuthority {

    private static final String TOKEN = "header.payload.signature";

    @Test
    public void missingOrBlankTokenGivesNoAuthority() {
        assertNull(StepUpAuthority.ofPresentedToken(null));
        assertNull(StepUpAuthority.ofPresentedToken(""));
        assertNull(StepUpAuthority.ofPresentedToken("   "));
    }

    @Test
    public void authorityNameDoesNotCarryTheToken() {
        StepUpAuthority authority = StepUpAuthority.ofPresentedToken(TOKEN);
        assertNotNull(authority);
        assertEquals(StepUpAuthority.AUTHORITY, authority.getAuthority());
    }

    @Test
    public void toStringIsRedacted() {
        String text = StepUpAuthority.ofPresentedToken(TOKEN).toString();
        assertFalse(text.contains(TOKEN), text);
        assertTrue(text.contains("redacted"), text);
    }

    @Test
    public void equalsAndHashCodeIgnoreTheToken() {
        StepUpAuthority a = StepUpAuthority.ofPresentedToken("token-a");
        StepUpAuthority b = StepUpAuthority.ofPresentedToken("token-b");
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
    }

    @Test
    public void enforcePassesTheTrimmedTokenToStairmaster() {
        StepUpEnforcer.StepUpEnforcement requirement = mock(StepUpEnforcer.StepUpEnforcement.class);
        when(requirement.withStepUpToken(any())).thenReturn(requirement);

        StepUpAuthority.ofPresentedToken("  " + TOKEN + "  ").enforce(requirement);

        verify(requirement).withStepUpToken(TOKEN);
        verify(requirement).enforce();
    }

    @Test
    public void serializedStateDoesNotContainTheToken() throws Exception {
        StepUpAuthority authority = StepUpAuthority.ofPresentedToken(TOKEN);

        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(authority);
        }
        assertFalse(new String(bytes.toByteArray(), StandardCharsets.ISO_8859_1).contains(TOKEN));

        StepUpAuthority copy;
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            copy = (StepUpAuthority) in.readObject();
        }
        assertTrue(authority.hasToken());
        assertFalse(copy.hasToken());
    }
}
