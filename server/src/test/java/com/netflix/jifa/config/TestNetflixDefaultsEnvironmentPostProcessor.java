package com.netflix.jifa.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The Netflix settings sit just above the upstream {@code application.yml}, and below everything else.
 */
public class TestNetflixDefaultsEnvironmentPostProcessor {

    private static final String UPSTREAM = "Config resource 'class path resource [application.yml]' via location 'optional:classpath:/'";

    private static final String PROFILE = "Config resource 'class path resource [application-test.yml]' via location 'optional:classpath:/'";

    private final NetflixDefaultsEnvironmentPostProcessor processor = new NetflixDefaultsEnvironmentPostProcessor();

    @Test
    public void netflixSettingsOverrideUpstreamAndProfileFilesOverrideThem() {
        StandardEnvironment environment = new StandardEnvironment();
        MutablePropertySources sources = environment.getPropertySources();
        sources.addLast(new MapPropertySource(PROFILE, Map.of("logging.level.ROOT", "WARN")));
        sources.addLast(new MapPropertySource(UPSTREAM, Map.of("jifa.allow-login", "true", "logging.level.ROOT", "DEBUG")));

        processor.postProcessEnvironment(environment, new SpringApplication());

        List<String> names = sources.stream().map(PropertySource::getName).toList();
        assertEquals(names.indexOf(UPSTREAM) - 1, names.indexOf(NetflixDefaultsEnvironmentPostProcessor.PROPERTY_SOURCE_NAME),
                     "the Netflix settings must sit right above the upstream application.yml: " + names);
        // Netflix beats upstream.
        assertEquals("false", environment.getProperty("jifa.allow-login"));
        assertEquals("false", environment.getProperty("jifa.security-filters-enabled"));
        // A profile file beats Netflix.
        assertEquals("WARN", environment.getProperty("logging.level.ROOT"));
    }

    @Test
    public void systemPropertiesStillWin() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("commandLineArgs", Map.of("jifa.allow-login", "true")));
        environment.getPropertySources().addLast(new MapPropertySource(UPSTREAM, Map.of()));

        processor.postProcessEnvironment(environment, new SpringApplication());

        assertEquals("true", environment.getProperty("jifa.allow-login"));
    }

    @Test
    public void runningTwiceAddsTheSettingsOnce() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addLast(new MapPropertySource(UPSTREAM, Map.of()));

        processor.postProcessEnvironment(environment, new SpringApplication());
        processor.postProcessEnvironment(environment, new SpringApplication());

        assertEquals(1, environment.getPropertySources().stream()
                                   .filter(s -> s.getName().equals(NetflixDefaultsEnvironmentPostProcessor.PROPERTY_SOURCE_NAME))
                                   .count());
    }

    @Test
    public void withoutAnUpstreamFileTheSettingsComeLast() {
        StandardEnvironment environment = new StandardEnvironment();

        processor.postProcessEnvironment(environment, new SpringApplication());

        List<String> names = environment.getPropertySources().stream().map(PropertySource::getName).toList();
        assertEquals(NetflixDefaultsEnvironmentPostProcessor.PROPERTY_SOURCE_NAME, names.get(names.size() - 1));
        assertEquals("flamecommander", environment.getProperty("spring.application.name"));
    }

    @Test
    public void runsRightAfterSpringBootLoadsTheConfigFiles() {
        assertEquals(org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor.ORDER + 1, processor.getOrder());
    }
}
