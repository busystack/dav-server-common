package org.busystack.dav.security.oidc;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestTemplate;

/** The deployment trusts exactly one issuer authority. Enforce it on every back-channel hop. */
final class ProviderTransport {
  private static final int MAX_BYTES = 1024 * 1024;
  private final URI issuer;
  private final JdkClientHttpRequestFactory factory;
  private final Map<String, JwtDecoder> decoders = new ConcurrentHashMap<>();

  ProviderTransport(URI issuer) {
    this.issuer = issuer;
    var client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
        .followRedirects(HttpClient.Redirect.NEVER).build();
    factory = new JdkClientHttpRequestFactory(client);
    factory.setReadTimeout(Duration.ofSeconds(10));
  }

  void requireProvider(URI endpoint) {
    if (!issuer.getScheme().equalsIgnoreCase(endpoint.getScheme())
        || !issuer.getRawAuthority().equalsIgnoreCase(endpoint.getRawAuthority())
        || endpoint.getRawUserInfo() != null || endpoint.getRawFragment() != null
        || endpoint.getHost() == null || endpoint.getPort() == 0 || endpoint.getPort() > 65535)
      throw new IllegalArgumentException("Invalid OIDC provider origin");
  }

  private ClientHttpRequestInterceptor policy() {
    return (request, body, next) -> {
      requireProvider(request.getURI());
      try (var upstream = next.execute(request, body)) {
        if (upstream.getStatusCode().is3xxRedirection())
          throw new IOException("OIDC redirect rejected");
        byte[] bytes = upstream.getBody().readNBytes(MAX_BYTES + 1);
        if (bytes.length > MAX_BYTES) throw new IOException("OIDC response exceeds limit");
        return new Buffered(upstream.getStatusCode(), upstream.getStatusText(),
            upstream.getHeaders(), new ByteArrayInputStream(bytes));
      }
    };
  }

  private record Buffered(HttpStatusCode status, String reason, HttpHeaders headers,
                          InputStream body) implements ClientHttpResponse {
    @Override public HttpStatusCode getStatusCode() { return status; }
    @Override public String getStatusText() { return reason; }
    @Override public HttpHeaders getHeaders() { return headers; }
    @Override public InputStream getBody() { return body; }
    @Override public void close() { /* Network response already closed. */ }
  }

  private RestClient.Builder client() {
    return RestClient.builder().requestFactory(factory).requestInterceptor(policy());
  }

  Map<String,Object> metadata() {
    var endpoint = URI.create(issuer.toString().replaceFirst("/$", "")
        + "/.well-known/openid-configuration");
    var result = client().build().get().uri(endpoint).retrieve()
        .body(new ParameterizedTypeReference<Map<String,Object>>() {});
    if (result == null || !issuer.toString().equals(result.get("issuer")))
      throw new IllegalArgumentException("OIDC discovery issuer mismatch");
    for (String name : new String[] {"authorization_endpoint", "token_endpoint", "jwks_uri",
        "userinfo_endpoint", "end_session_endpoint"}) {
      if (result.containsKey(name)) {
        if (!(result.get(name) instanceof String value))
          throw new IllegalArgumentException("Invalid OIDC endpoint");
        requireProvider(URI.create(value));
      }
    }
    return result;
  }

  RestClientAuthorizationCodeTokenResponseClient tokens() {
    var tokens = new RestClientAuthorizationCodeTokenResponseClient();
    tokens.setRestClient(client().configureMessageConverters(builder -> builder
            .addCustomConverter(new FormHttpMessageConverter())
            .addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
        .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler()).build());
    return tokens;
  }

  RestTemplate operations() {
    var rest = new RestTemplate(factory);
    rest.getInterceptors().add(policy());
    rest.setErrorHandler(new OAuth2ErrorResponseErrorHandler());
    return rest;
  }

  // Match Spring Security's OIDC RS256, claim conversion and validator chain, with
  // the same bounded request factory for rotating JWKS as for discovery and tokens.
  JwtDecoder decoder(ClientRegistration client) {
    return decoders.computeIfAbsent(client.getProviderDetails().getJwkSetUri(), url -> {
      requireProvider(URI.create(url));
      var decoder = NimbusJwtDecoder.withJwkSetUri(url).jwsAlgorithm(SignatureAlgorithm.RS256)
          .restOperations(operations()).build();
      decoder.setClaimSetConverter(OidcIdTokenDecoderFactory.createDefaultClaimTypeConverter());
      decoder.setJwtValidator(JwtValidators.createDefaultWithValidators(new OidcIdTokenValidator(client)));
      return decoder;
    });
  }
}
