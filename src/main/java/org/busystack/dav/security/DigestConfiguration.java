package org.busystack.dav.security;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;

/** Explicit opt-in for an HTTPS Tomcat connector with a single nonce cache. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(name = "busystack.dav.digest-enabled", havingValue = "true")
public class DigestConfiguration {
  @Bean
  DavDigest davDigest(@Lazy DigestCredentials credentials) {
    return new DavDigest(credentials, path -> path.equals("/dav") || path.startsWith("/dav/"));
  }

  @Bean
  WebServerFactoryCustomizer<TomcatServletWebServerFactory> digestValve(DavDigest valve,
      org.springframework.core.env.Environment environment) {
    if (!environment.getProperty("server.ssl.enabled", Boolean.class, false))
      throw new IllegalStateException("DAV Digest requires HTTPS on the Tomcat connector");
    return factory -> factory.addContextCustomizers(valve::install);
  }
}
