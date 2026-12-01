package com.netflix.jifa.config;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.List;

/**
 * Adds the Netflix settings in {@value #RESOURCE} just above the upstream {@code application.yml}.
 *
 * <p>The Netflix settings then override the upstream defaults, and everything else overrides the Netflix
 * settings: command-line arguments, system properties, environment variables, {@code config/application.yml}, and
 * profile files such as the packaged {@code application-test.yml}. No upstream file changes.</p>
 *
 * <p>It runs right after Spring Boot loads the config files, and before the SBN post-processors that read the
 * settings.</p>
 */
public class NetflixDefaultsEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

    static final String RESOURCE = "netflix/jifa-defaults.yml";

    static final String PROPERTY_SOURCE_NAME = "netflixJifaDefaults";

    /** The upstream {@code application.yml} at the root of the class path. */
    static final String UPSTREAM_APPLICATION_YML = "class path resource [application.yml]";

    public static final int ORDER = ConfigDataEnvironmentPostProcessor.ORDER + 1;

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        MutablePropertySources sources = environment.getPropertySources();
        if (sources.contains(PROPERTY_SOURCE_NAME)) {
            return;
        }
        PropertySource<?> defaults = load();
        String upstream = sources.stream()
                                 .map(PropertySource::getName)
                                 .filter(name -> name.contains(UPSTREAM_APPLICATION_YML))
                                 .findFirst()
                                 .orElse(null);
        if (upstream == null) {
            sources.addLast(defaults);
        } else {
            sources.addBefore(upstream, defaults);
        }
    }

    private static PropertySource<?> load() {
        ClassPathResource resource = new ClassPathResource(RESOURCE, NetflixDefaultsEnvironmentPostProcessor.class.getClassLoader());
        if (!resource.exists()) {
            throw new IllegalStateException("Missing Netflix JIFA settings: " + RESOURCE);
        }
        try {
            List<PropertySource<?>> loaded = new YamlPropertySourceLoader().load(PROPERTY_SOURCE_NAME, resource);
            if (loaded.size() != 1) {
                throw new IllegalStateException(RESOURCE + " must hold exactly one YAML document");
            }
            return loaded.get(0);
        } catch (IOException e) {
            throw new UncheckedIOException("Can not read " + RESOURCE, e);
        }
    }

    @Override
    public int getOrder() {
        return ORDER;
    }
}
