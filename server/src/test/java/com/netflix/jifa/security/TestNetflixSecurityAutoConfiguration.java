package com.netflix.jifa.security;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The Netflix auto-configuration refuses to start without explicit STOMP origins.
 */
public class TestNetflixSecurityAutoConfiguration {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(NetflixSecurityAutoConfiguration.class));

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
