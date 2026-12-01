package com.netflix.jifa.tracing;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.messaging.simp.config.ChannelRegistration;
import org.springframework.web.socket.config.annotation.WebSocketMessageBrokerConfigurer;

/**
 * Netflix request tracing for JIFA.
 *
 * <p>Spring Boot loads this class from the Netflix-owned {@code AutoConfiguration.imports} file. It changes no
 * upstream file.</p>
 */
@AutoConfiguration
public class NetflixTracingAutoConfiguration {

    /**
     * Sets the request ID for each HTTP request. It runs first, so the security log lines carry the ID too.
     */
    @Bean
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    public FilterRegistrationBean<RequestIdFilter> requestIdFilter() {
        FilterRegistrationBean<RequestIdFilter> registration = new FilterRegistrationBean<>(new RequestIdFilter());
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registration;
    }

    /**
     * Sets the request ID while JIFA handles each STOMP {@code SEND}.
     */
    @Bean
    public WebSocketMessageBrokerConfigurer requestIdChannelInterceptorConfigurer() {
        RequestIdChannelInterceptor interceptor = new RequestIdChannelInterceptor();
        return new WebSocketMessageBrokerConfigurer() {
            @Override
            public void configureClientInboundChannel(ChannelRegistration registration) {
                registration.interceptors(interceptor);
            }
        };
    }
}
