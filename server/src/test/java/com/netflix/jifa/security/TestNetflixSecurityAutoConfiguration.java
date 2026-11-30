package com.netflix.jifa.security;

import com.netflix.gandalf.agent.AuthorizationClient;
import com.netflix.infosec.stairmaster.enforcement.client.StepUpEnforcer;
import org.eclipse.jifa.server.service.impl.netflix.NetflixGandalfUserAccessService;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * The Netflix auto-configuration refuses to start without explicit STOMP origins, and registers the access
 * decision.
 */
public class TestNetflixSecurityAutoConfiguration {

    private static final AuthorizationClient GANDALF = mock(AuthorizationClient.class);

    // The access decision needs these beans. In the application, Stairmaster and JIFA supply them.
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(NetflixSecurityAutoConfiguration.class))
            .withBean(AuthorizationClient.class, () -> GANDALF)
            .withBean(StepUpEnforcer.class, () -> mock(StepUpEnforcer.class))
            .withBean(NetflixGandalfUserAccessService.class, () -> mock(NetflixGandalfUserAccessService.class))
            .withPropertyValues("fc.authPolicyPrefix=TEST-POLICY-");

    @Test
    public void registersTheAccessDecisionAndKeepsAnExistingGandalfClient() {
        runner.withPropertyValues("jifa.stomp-allowed-origins=https://jifa.example.com")
              .run(context -> {
                  assertThat(context).hasNotFailed();
                  assertThat(context).hasSingleBean(HeapDumpAccess.class);
                  assertThat(context).hasBean("heapDumpAccess");
                  assertThat(context).hasSingleBean(NetflixExceptionHandler.class);
                  assertThat(context.getBean(AuthorizationClient.class)).isSameAs(GANDALF);
              });
    }

    @Test
    public void startsWithOneExplicitOrigin() {
        runner.withPropertyValues("jifa.stomp-allowed-origins=https://jifa.example.com")
              .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    public void startsWithSeveralExplicitOrigins() {
        runner.withPropertyValues("jifa.stomp-allowed-origins=https://a.example.com,https://b.example.com")
              .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    public void failsWhenOriginsAreMissing() {
        runner.run(context -> assertThat(context).hasFailed()
                                                 .getFailure()
                                                 .hasStackTraceContaining("must list the JIFA origins"));
    }

    @Test
    public void failsWhenOriginsAreEmpty() {
        runner.withPropertyValues("jifa.stomp-allowed-origins=")
              .run(context -> assertThat(context).hasFailed());
    }

    @Test
    public void failsOnTheUpstreamWildcard() {
        runner.withPropertyValues("jifa.stomp-allowed-origins=*")
              .run(context -> assertThat(context).hasFailed()
                                                 .getFailure()
                                                 .hasStackTraceContaining("without wildcards"));
    }

    @Test
    public void failsOnAWildcardPattern() {
        runner.withPropertyValues("jifa.stomp-allowed-origins=https://jifa.example.com,https://*.example.com")
              .run(context -> assertThat(context).hasFailed()
                                                 .getFailure()
                                                 .hasStackTraceContaining("without wildcards"));
    }
}
