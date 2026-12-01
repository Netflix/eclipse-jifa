package com.netflix.jifa.security;

import com.google.gson.JsonObject;
import com.netflix.gandalf.agent.AuthorizationClient;
import com.netflix.gandalf.agent.GandalfException;
import com.netflix.gandalf.agent.protogen.AuthorizationResponse;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcementException;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcer;
import lombok.extern.slf4j.Slf4j;
import org.eclipse.jifa.common.util.Validate;
import org.eclipse.jifa.server.service.impl.netflix.InstanceCommand;
import org.eclipse.jifa.server.service.impl.netflix.NetflixGandalfUserAccessService;
import org.eclipse.jifa.server.service.impl.netflix.NetflixGandalfUserAccessService.FcEvent;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

import java.io.IOException;
import java.time.Duration;
import java.util.Optional;

import static org.eclipse.jifa.common.enums.CommonErrorCode.ILLEGAL_ARGUMENT;
import static org.eclipse.jifa.server.enums.ServerErrorCode.FILE_NOT_FOUND;
import static org.eclipse.jifa.server.enums.ServerErrorCode.UNAVAILABLE;

/**
 * Decides whether the caller may read a heap dump. Method security calls it as {@code @heapDumpAccess}.
 *
 * <p>It decides from the {@link Authentication} alone, in these steps:</p>
 * <ol>
 *   <li>Look up the dump's source application in FlameCommander.</li>
 *   <li>Ask Gandalf whether the initial user may read that application. If yes, allow.</li>
 *   <li>If the caller does not have {@link StepUpSsoCaller#STEP_UP_ELIGIBLE}, deny.</li>
 *   <li>Otherwise, require a Stairmaster step-up for the dump's instance.</li>
 * </ol>
 *
 * <p>It returns {@code true} or throws. It never returns {@code false}, because Spring would then throw its own
 * {@code AccessDeniedException}, which the upstream handlers do not map. It throws these exceptions:</p>
 * <ul>
 *   <li>{@link HeapDumpAccessDeniedException}, if the caller may not read the dump;</li>
 *   <li>{@link StepUpRequiredException}, if a step-up is missing or Stairmaster rejects the token;</li>
 *   <li>an {@code ErrorCodeException} with {@code ILLEGAL_ARGUMENT}, {@code FILE_NOT_FOUND}, or
 *       {@code UNAVAILABLE}, if it can not decide. It fails closed.</li>
 * </ul>
 */
@Slf4j
public class HeapDumpAccess {

    /** The longest age of a step-up token that this check accepts. */
    static final Duration STEP_UP_MAX_LIFETIME = Duration.ofMinutes(90);

    private final AuthorizationClient gandalf;

    private final StepUpEnforcer stepUpEnforcer;

    private final NetflixGandalfUserAccessService flamecommander;

    private final String authPolicyPrefix;

    public HeapDumpAccess(AuthorizationClient gandalf,
                          StepUpEnforcer stepUpEnforcer,
                          NetflixGandalfUserAccessService flamecommander,
                          String authPolicyPrefix) {
        this.gandalf = gandalf;
        this.stepUpEnforcer = stepUpEnforcer;
        this.flamecommander = flamecommander;
        this.authPolicyPrefix = authPolicyPrefix;
    }

    /**
     * @param uniqueName     the unique name of the heap dump
     * @param authentication the caller
     * @return {@code true} if the caller may read the heap dump
     */
    public boolean check(String uniqueName, Authentication authentication) {
        String user = userOf(authentication);

        log.info("Checking authority for file '{}' and user '{}'", uniqueName, user);

        InstanceCommand ic = InstanceCommand.parseParam(uniqueName);
        Validate.notNull(ic, ILLEGAL_ARGUMENT, "Not an s3! formed pathname: " + uniqueName);

        String policyName = authPolicyPrefix + flamecommanderEvent(ic).getApplication();
        if (gandalfAllows(policyName, user)) {
            return true;
        }

        if (!isStepUpEligible(authentication)) {
            throw new HeapDumpAccessDeniedException("Access denied by gandalf");
        }

        log.debug("gandalf denied an eligible user, enforcing step-up: user={}, policyName={}", user, policyName);
        enforceStepUp(ic, authentication);
        return true;
    }

    private static String userOf(Authentication authentication) {
        if (authentication == null
            || authentication instanceof AnonymousAuthenticationToken
            || !authentication.isAuthenticated()
            || authentication.getName() == null) {
            throw new HeapDumpAccessDeniedException("No user identity found");
        }
        return authentication.getName();
    }

    private FcEvent flamecommanderEvent(InstanceCommand ic) {
        final FcEvent fcEvent;
        try {
            fcEvent = flamecommander.loadFlamecommanderEvent(ic);
        } catch (IOException e) {
            log.error("flamecommander api error, sending error", e);
            return Validate.error(FILE_NOT_FOUND, "flamecommander api error: " + e.getMessage());
        }
        log.debug("flamecommander ic: {} received event: {}", ic, fcEvent);
        Validate.notNull(fcEvent, FILE_NOT_FOUND,
                         String.format("No event found in flamecommander for instanceId=%s, commandId=%s",
                                       ic.instanceId(), ic.commandId()));
        return fcEvent;
    }

    private boolean gandalfAllows(String policyName, String user) {
        try {
            AuthorizationResponse response = gandalf.isAuthorized(policyName, subject(user), null);
            log.debug("gandalf response: policyName={}, user={}, allowed={}", policyName, user, response.getAllowed());
            return response.getAllowed();
        } catch (GandalfException e) {
            return Validate.error(UNAVAILABLE, "gandalf error: " + e.getMessage());
        }
    }

    private static JsonObject subject(String email) {
        JsonObject user = new JsonObject();
        user.addProperty("email", email);
        JsonObject subject = new JsonObject();
        subject.add("user", user);
        return subject;
    }

    private static boolean isStepUpEligible(Authentication authentication) {
        String eligible = StepUpSsoCaller.STEP_UP_ELIGIBLE.getAuthority();
        return StepUpSsoCaller.authoritiesOf(authentication).stream()
                              .map(GrantedAuthority::getAuthority)
                              .anyMatch(eligible::equals);
    }

    private static Optional<StepUpAuthority> stepUpAuthorityOf(Authentication authentication) {
        return StepUpSsoCaller.authoritiesOf(authentication).stream()
                             .filter(StepUpAuthority.class::isInstance)
                             .map(StepUpAuthority.class::cast)
                             .findFirst();
    }

    private void enforceStepUp(InstanceCommand ic, Authentication authentication) {
        StepUpEnforcer.StepUpEnforcement requirement = stepUpEnforcer.requireStepUp()
                                                                     .withScopes("instanceId:" + ic.instanceId())
                                                                     .withMaxLifetime(STEP_UP_MAX_LIFETIME);
        try {
            Optional<StepUpAuthority> stepUp = stepUpAuthorityOf(authentication);
            if (stepUp.isPresent()) {
                stepUp.get().enforce(requirement);
            } else {
                // Without a token, Stairmaster reads the step-up header of the current HTTP request, if any.
                requirement.withStepUpToken(null).enforce();
            }
        } catch (StepUpEnforcementException e) {
            // Every rejection is a new challenge. Stairmaster does not say why it rejects a token.
            log.warn("step-up required: user={}, tokenPresented={}, message={}",
                     authentication.getName(), stepUpAuthorityOf(authentication).isPresent(), e.getMessage());
            throw new StepUpRequiredException(e.getMessage());
        }
    }
}
