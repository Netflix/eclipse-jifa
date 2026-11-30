package com.netflix.jifa.security;

import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcementException;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcer;
import org.springframework.security.core.GrantedAuthority;

import java.io.Serial;

/**
 * The Stairmaster step-up token that a request or a STOMP message presented.
 *
 * <p>The edge components attach this authority without validating the token. {@code HeapDumpAccess}
 * validates it through {@link #enforce(StepUpEnforcer.StepUpEnforcement)}, so the Stairmaster library makes the
 * only token decision.</p>
 *
 * <p>The token stays private:</p>
 * <ul>
 *   <li>{@link #toString()} is redacted;</li>
 *   <li>{@link #equals(Object)} and {@link #hashCode()} ignore it;</li>
 *   <li>the field is transient, so serialized state does not contain it.</li>
 * </ul>
 *
 * <p>An instance lives for one request or one message.</p>
 */
public final class StepUpAuthority implements GrantedAuthority {

    @Serial
    private static final long serialVersionUID = 1L;

    /** The authority name. It does not carry the token. */
    public static final String AUTHORITY = "NETFLIX_STEPUP_TOKEN";

    private final transient String token;

    private StepUpAuthority(String token) {
        this.token = token;
    }

    /**
     * @return the authority for the presented token, or {@code null} if the token is missing or blank
     */
    public static StepUpAuthority ofPresentedToken(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        return new StepUpAuthority(token.trim());
    }

    @Override
    public String getAuthority() {
        return AUTHORITY;
    }

    /**
     * Validates the presented token against the given requirement.
     *
     * @param requirement the scope and lifetime that the caller needs, without a token
     * @throws StepUpEnforcementException if the token does not satisfy the requirement
     */
    void enforce(StepUpEnforcer.StepUpEnforcement requirement) throws StepUpEnforcementException {
        requirement.withStepUpToken(token).enforce();
    }

    /**
     * @return whether this instance still holds its token. A deserialized copy does not.
     */
    boolean hasToken() {
        return token != null;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof StepUpAuthority;
    }

    @Override
    public int hashCode() {
        return AUTHORITY.hashCode();
    }

    @Override
    public String toString() {
        return "StepUpAuthority[token=<redacted>]";
    }
}
