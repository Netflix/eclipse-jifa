package com.netflix.jifa.test;

import org.eclipse.jifa.server.Launcher;
import com.netflix.gandalf.agent.AuthorizationClient;
import org.eclipse.jifa.server.Configuration;
import org.eclipse.jifa.server.configurer.SecurityFilterConfigurer;
import org.eclipse.jifa.server.service.AnalysisApiService;
import com.netflix.jifa.flamecommander.FlameCommanderEventClient;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.PropertySource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.boot.test.context.SpringBootTest.WebEnvironment.DEFINED_PORT;

/**
 * The Netflix settings from {@code netflix/jifa-defaults.yml} apply in the full application.
 */
@SpringBootTest(classes = {Launcher.class, TestIdentitySecurityConfiguration.class}, webEnvironment = DEFINED_PORT)
public class TestNetflixDefaults {

    // Same mocks as the other full-context tests, so Spring reuses the cached context.
    @MockitoBean
    private AnalysisApiService apiService;

    @MockitoBean
    private FlameCommanderEventClient gandalfUserAccessService;

    @MockitoBean
    private AuthorizationClient gandalfAuthorizationClient;

    @Autowired
    private ConfigurableEnvironment environment;

    @Autowired
    private Configuration config;

    @Autowired
    private ApplicationContext context;

    @Test
    public void netflixSettingsApply() {
        assertEquals("flamecommander", environment.getProperty("spring.application.name"));
        assertEquals("5MB", environment.getProperty("server.max-http-request-header-size"));
        assertEquals("/jifa-api/health-check", environment.getProperty("netflix.sso.config.anonymous.resource-patterns"));
        assertTrue(environment.getProperty("logging.pattern.console", "").contains("[req=%X{requestId}]"));

        assertFalse(config.isAllowLogin());
        assertEquals("false", environment.getProperty("jifa.allow-anonymous-access"));
        // Upstream Configuration.init() turns anonymous access back on whenever login is off.
        assertTrue(config.isAllowAnonymousAccess());
        assertFalse(config.isAllowRegistration());
        assertFalse(config.isOpenBrowserWhenReady());
        assertFalse(config.isSecurityFiltersEnabled());
        assertFalse(config.isStorageMaintenanceEnabled());
    }

    @Test
    public void upstreamSecurityChainStaysOff() {
        assertTrue(context.getBeansOfType(SecurityFilterConfigurer.class).isEmpty(),
                   "the upstream security chain must not run next to SBN's chain");
    }

    @Test
    public void netflixSettingsSitJustAboveTheUpstreamApplicationYml() {
        List<String> names = environment.getPropertySources().stream().map(PropertySource::getName).toList();
        int netflix = names.indexOf("netflixJifaDefaults");
        int upstream = -1;
        for (int i = 0; i < names.size(); i++) {
            if (names.get(i).contains("class path resource [application.yml]")) {
                upstream = i;
                break;
            }
        }
        assertTrue(netflix >= 0, "the Netflix settings are missing: " + names);
        assertEquals(upstream - 1, netflix, "unexpected order: " + names);
    }
}
