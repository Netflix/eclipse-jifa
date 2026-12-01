package com.netflix.jifa.security;

import com.netflix.springboot.sso.caller.CallerIdentity;
import com.netflix.springboot.sso.caller.SsoCaller;
import org.eclipse.jifa.server.domain.entity.shared.user.UserEntity;
import org.eclipse.jifa.server.netflix.test.TestIdentity;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The SBN caller becomes a JIFA user, and {@code fc.adminGroup} sets the local admin flag.
 */
public class TestNetflixUserService {

    private static final String GROUP = "test-admins@example.com";

    @Test
    public void groupMemberIsAnAdmin() {
        UserEntity user = NetflixUserService.userOf(TestIdentity.caller("admin@example.com", GROUP), GROUP);

        assertEquals("admin@example.com", user.getName());
        assertTrue(user.isAdmin());
    }

    @Test
    public void otherUserIsNotAnAdmin() {
        UserEntity user = NetflixUserService.userOf(TestIdentity.caller("alice@example.com", "other@example.com"), GROUP);

        assertEquals("alice@example.com", user.getName());
        assertFalse(user.isAdmin());
    }

    @Test
    public void enrichedCallerKeepsTheMapping() {
        SsoCaller caller = TestIdentity.caller("admin@example.com", GROUP);

        UserEntity user = NetflixUserService.userOf(StepUpSsoCaller.enrich(caller, GROUP, null), GROUP);

        assertEquals("admin@example.com", user.getName());
        assertTrue(user.isAdmin());
    }

    @Test
    public void applicationIdentityIsNotAnAdmin() {
        SsoCaller caller = mock(SsoCaller.class);
        CallerIdentity app = mock(CallerIdentity.class);
        when(caller.getInitial()).thenReturn(app);
        when(app.getUser()).thenReturn(Optional.empty());
        when(caller.getName()).thenReturn("someapp");

        assertFalse(NetflixUserService.userOf(caller, GROUP).isAdmin());
    }

    @Test
    public void otherAuthenticationIsNotAnAdmin() {
        UserEntity user = NetflixUserService.userOf(new TestingAuthenticationToken("bob", null), GROUP);

        assertEquals("bob", user.getName());
        assertFalse(user.isAdmin());
    }
}
