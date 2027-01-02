package org.busystack.dav.security;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.Principal;
import java.util.Collections;
import java.util.List;
import java.util.function.Predicate;
import org.apache.catalina.Context;
import org.apache.catalina.authenticator.DigestAuthenticator;
import org.apache.catalina.connector.Request;
import org.apache.catalina.realm.RealmBase;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;

/** Install explicitly on one Tomcat context. No servlet DIGEST constraint is added. */
public final class DavDigest extends DigestAuthenticator {
  private static final String PROOF = DavDigest.class.getName() + ".request";
  private final DigestCredentials credentials;
  private final Predicate<String> route;

  public DavDigest(DigestCredentials credentials, Predicate<String> route) {
    this.credentials = credentials;
    this.route = route;
    setAlgorithms(DigestCredentials.ALGORITHM);
    setValidateUri(true);
    setCache(false);
    setAlwaysUseSession(false);
  }

  public void install(Context context) {
    context.setLoginConfig(new LoginConfig("NONE", DigestCredentials.REALM, null, null));
    context.setRealm(new RealmBase() {
      @Override
      protected String getPassword(String username) { return null; }

      @Override
      protected Principal getPrincipal(String username) { return credentials.identity(username); }

      @Override
      protected String getDigest(String user, String realm, String algorithm) {
        return credentials.verifier(user, realm, algorithm);
      }
    });
    context.setPreemptiveAuthentication(true);
    context.getPipeline().addValve(this);
  }

  @Override
  protected boolean checkForCachedAuthentication(Request request, HttpServletResponse response,
      boolean useSso) {
    return false;
  }

  @Override
  protected boolean isPreemptiveAuthPossible(Request request) {
    return route.test(request.getRequestPathMB().toString())
        && (request.getHeader("Authorization") == null || super.isPreemptiveAuthPossible(request));
  }

  @Override
  protected void setAuthenticateHeader(HttpServletRequest request, HttpServletResponse response,
      String nonce, boolean stale) {
    super.setAuthenticateHeader(request, response, nonce, stale);
    response.addHeader("WWW-Authenticate", "Basic realm=\"BusyStack DAV\", charset=\"UTF-8\"");
    response.addHeader("WWW-Authenticate", "Bearer");
  }

  @Override
  protected boolean doAuthenticate(Request request, HttpServletResponse response) throws IOException {
    if (!request.isSecure() || Collections.list(request.getHeaders("Authorization")).size() > 1) {
      response.sendError(HttpServletResponse.SC_BAD_REQUEST);
      return false;
    }
    if (!super.doAuthenticate(request, response)) return false;
    if (!(request.getUserPrincipal() instanceof DigestCredentials.Identity identity)) {
      response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
      return false;
    }
    request.setAttribute(PROOF, identity);
    return true;
  }

  /** Call before Spring wraps the servlet principal. A session principal is never sufficient. */
  public PreAuthenticatedAuthenticationToken authenticate(HttpServletRequest request) {
    if (request.getDispatcherType() != DispatcherType.REQUEST || !request.isSecure()
        || !HttpServletRequest.DIGEST_AUTH.equals(request.getAuthType())
        || !(request.getAttribute(PROOF) instanceof DigestCredentials.Identity identity)
        || request.getUserPrincipal() != identity
        || !identity.equals(credentials.identity(identity.getName()))) return null;
    var token = new PreAuthenticatedAuthenticationToken(identity.accountId().toString(), null,
        List.of(new SimpleGrantedAuthority("DAV")));
    token.setDetails(identity.credentialId());
    return token;
  }
}
