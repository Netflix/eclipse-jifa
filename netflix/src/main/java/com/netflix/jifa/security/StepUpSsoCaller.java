package com.netflix.jifa.security;

import com.netflix.nflxe2etokens.validation.E2eToken;
import com.netflix.springboot.sso.caller.CallerIdentity;
import com.netflix.springboot.sso.caller.SsoCaller;
import com.netflix.springboot.sso.caller.UserAttributes;
import org.slf4j.Logger;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.io.Serial;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * An {@link SsoCaller} with the Netflix step-up authorities added.
 *
 * <p>It passes every method through to the original caller, so code that needs an {@code SsoCaller} keeps
 * working. It changes only {@link #getAuthorities()}. That method starts from the initial identity's
 * authorities, because SBN deprecates the authorities of the caller itself. It adds these authorities:</p>
 * <ul>
 *   <li>{@link #STEP_UP_ELIGIBLE}, if the initial user is in the step-up eligibility group;</li>
 *   <li>{@link StepUpAuthority}, if the request or message presented a step-up token.</li>
 * </ul>
 *
 * <p>An instance lives for one request or one message. The session principal never changes.</p>
 */
// SBN deprecates the Authentication methods on SsoCaller. The wrapper must still pass them through.
@SuppressWarnings("deprecation")
public final class StepUpSsoCaller implements SsoCaller {

    @Serial
    private static final long serialVersionUID = 1L;

    /** The initial user may complete a Stairmaster step-up when Gandalf denies access. */
    public static final GrantedAuthority STEP_UP_ELIGIBLE = new SimpleGrantedAuthority("NETFLIX_STEPUP_ELIGIBLE");

    private final SsoCaller delegate;

    private final List<GrantedAuthority> addedAuthorities;

    private StepUpSsoCaller(SsoCaller delegate, List<GrantedAuthority> addedAuthorities) {
        this.delegate = delegate;
        this.addedAuthorities = addedAuthorities;
    }

    /**
     * Adds the Netflix step-up authorities to an authentication.
     *
     * @param authentication the current authentication, possibly {@code null}
     * @param eligibilityGroup the group whose members may complete a step-up
     * @param stepUp the presented step-up token, or {@code null}
     * @return the enriched caller, or {@code authentication} unchanged if it is not an {@code SsoCaller} or
     *         there is nothing to add
     */
    public static Authentication enrich(Authentication authentication, String eligibilityGroup, StepUpAuthority stepUp) {
        if (!(authentication instanceof SsoCaller caller)) {
            return authentication;
        }
        SsoCaller original = caller instanceof StepUpSsoCaller enriched ? enriched.delegate : caller;

        List<GrantedAuthority> added = new ArrayList<>(2);
        if (isInGroup(original, eligibilityGroup)) {
            added.add(STEP_UP_ELIGIBLE);
        }
        if (stepUp != null) {
            added.add(stepUp);
        }
        if (added.isEmpty()) {
            return original;
        }
        return new StepUpSsoCaller(original, Collections.unmodifiableList(added));
    }

    private static boolean isInGroup(SsoCaller caller, String group) {
        if (group == null || group.isBlank()) {
            return false;
        }
        CallerIdentity initial = caller.getInitial();
        // An application identity has no user and is never eligible.
        Optional<UserAttributes> user = initial == null ? Optional.empty() : initial.getUser();
        return user.map(UserAttributes::getGroups).map(groups -> groups.contains(group)).orElse(false);
    }

    /**
     * Logs which step-up authorities an edge component attached, at DEBUG. Never logs the token.
     */
    static void logAttached(Logger log, String protocol, Authentication enriched) {
        if (log.isDebugEnabled() && enriched instanceof StepUpSsoCaller caller) {
            log.debug("step-up authorities attached: protocol={}, user={}, eligible={}, tokenPresent={}",
                      protocol, caller.getName(), caller.isStepUpEligible(), caller.getStepUpAuthority().isPresent());
        }
    }

    /**
     * @return the step-up token that this caller presented, if any
     */
    public Optional<StepUpAuthority> getStepUpAuthority() {
        return addedAuthorities.stream()
                               .filter(StepUpAuthority.class::isInstance)
                               .map(StepUpAuthority.class::cast)
                               .findFirst();
    }

    /**
     * @return whether the initial user may complete a step-up
     */
    public boolean isStepUpEligible() {
        return addedAuthorities.contains(STEP_UP_ELIGIBLE);
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        List<GrantedAuthority> all = new ArrayList<>(initialAuthorities(delegate));
        all.addAll(addedAuthorities);
        return Collections.unmodifiableList(all);
    }

    /**
     * Returns the authorities of any authentication, without the deprecated SBN caller-level lookup.
     *
     * <p>For an {@code SsoCaller} that is not enriched, it returns the initial identity's authorities. SBN's
     * caller-level {@code getAuthorities()} returns the same set, but logs a deprecation warning.</p>
     */
    public static Collection<? extends GrantedAuthority> authoritiesOf(Authentication authentication) {
        if (authentication instanceof SsoCaller caller && !(caller instanceof StepUpSsoCaller)) {
            return initialAuthorities(caller);
        }
        return authentication.getAuthorities();
    }

    private static Collection<? extends GrantedAuthority> initialAuthorities(SsoCaller caller) {
        CallerIdentity initial = caller.getInitial();
        if (initial == null || initial.getAuthorities() == null) {
            return List.of();
        }
        return initial.getAuthorities();
    }

    @Override
    public CallerIdentity getInitial() {
        return delegate.getInitial();
    }

    @Override
    public CallerIdentity getDirect() {
        return delegate.getDirect();
    }

    @Override
    public Optional<String> getRealm() {
        return delegate.getRealm();
    }

    @Override
    public Optional<E2eToken> getRequestE2EToken() {
        return delegate.getRequestE2EToken();
    }

    @Override
    public String getName() {
        return delegate.getName();
    }

    @Override
    public Object getCredentials() {
        return delegate.getCredentials();
    }

    @Override
    public Object getPrincipal() {
        return delegate.getPrincipal();
    }

    @Override
    public Object getDetails() {
        return delegate.getDetails();
    }

    @Override
    public boolean isAuthenticated() {
        return delegate.isAuthenticated();
    }

    @Override
    public void setAuthenticated(boolean authenticated) {
        delegate.setAuthenticated(authenticated);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof StepUpSsoCaller that
               && delegate.equals(that.delegate)
               && addedAuthorities.equals(that.addedAuthorities);
    }

    @Override
    public int hashCode() {
        return Objects.hash(delegate, addedAuthorities);
    }

    @Override
    public String toString() {
        return "StepUpSsoCaller[" + delegate + ", added=" + addedAuthorities + "]";
    }
}
