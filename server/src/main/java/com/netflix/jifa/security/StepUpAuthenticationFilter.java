package com.netflix.jifa.security;

import com.netflix.infosec.stairmaster.enforcement.client.StepUpConstants;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Adds the Netflix step-up authorities to the authenticated caller for one HTTP request.
 *
 * <p>It runs after the SBN security filter chain has authenticated the caller. It sets a fresh
 * {@link SecurityContext} that holds a {@link StepUpSsoCaller}, and restores the previous context afterwards.
 * It reads the step-up header, but does not validate the token.</p>
 */
public class StepUpAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(StepUpAuthenticationFilter.class);

    private final SecurityContextHolderStrategy contextHolder;

    private final String eligibilityGroup;

    public StepUpAuthenticationFilter(SecurityContextHolderStrategy contextHolder, String eligibilityGroup) {
        this.contextHolder = contextHolder;
        this.eligibilityGroup = eligibilityGroup;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        SecurityContext previous = contextHolder.getContext();
        Authentication current = previous.getAuthentication();
        StepUpAuthority stepUp = StepUpAuthority.ofPresentedToken(
                request.getHeader(StepUpConstants.STEP_UP_AUTHENTICATION_HEADER_NAME));
        Authentication enriched = StepUpSsoCaller.enrich(current, eligibilityGroup, stepUp);

        if (enriched == current) {
            chain.doFilter(request, response);
            return;
        }

        StepUpSsoCaller.logAttached(log, "rest", enriched);

        SecurityContext context = contextHolder.createEmptyContext();
        context.setAuthentication(enriched);
        contextHolder.setContext(context);
        try {
            chain.doFilter(request, response);
        } finally {
            contextHolder.setContext(previous);
        }
    }
}
