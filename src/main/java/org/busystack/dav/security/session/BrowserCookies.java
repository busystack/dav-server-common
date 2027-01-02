package org.busystack.dav.security.session;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import org.springframework.session.web.http.CookieSerializer;
import org.springframework.session.web.http.DefaultCookieSerializer;

/** Host-only session cookies. Only pre-upgrade CalDAV ever shipped a different cookie. */
final class BrowserCookies implements CookieSerializer {
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final String LEGACY = BrowserCookies.class.getName() + ".legacy";
  private final DefaultCookieSerializer current = new DefaultCookieSerializer();
  private final DefaultCookieSerializer previous = new DefaultCookieSerializer();
  private final String name;

  BrowserCookies(String name) {
    if (!name.startsWith("__Host-")) throw new IllegalArgumentException("Host session cookie required");
    this.name = name;
    current.setCookieName(name);
    current.setCookiePath("/");
    current.setUseSecureCookie(true);
    current.setUseHttpOnlyCookie(true);
    current.setSameSite("Lax");
    previous.setCookieName("JSESSIONID");
  }

  static String newId() {
    // Existing CHAR(36) schema. The non-UUID prefix disambiguates pre-upgrade sessions.
    byte[] bytes = new byte[26];
    RANDOM.nextBytes(bytes);
    return "s" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  @Override
  public List<String> readCookieValues(HttpServletRequest request) {
    if (request.getCookies() == null) return List.of();
    int count = 0;
    for (Cookie cookie : request.getCookies()) if (name.equals(cookie.getName())) count++;
    if (count != 0) return count == 1 ? current.readCookieValues(request) : List.of();
    if (!name.equals("__Host-CalDAV")) return List.of();
    var old = previous.readCookieValues(request);
    if (old.size() != 1 || !old.getFirst().matches(
        "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")) return List.of();
    request.setAttribute(LEGACY, old.getFirst());
    return old;
  }

  static void migrate(HttpServletRequest request, HttpServletResponse response) {
    var old = request.getAttribute(LEGACY);
    if (old == null) return;
    var session = request.getSession(false);
    if (session != null && old.equals(session.getId())) request.changeSessionId();
    var expired = new Cookie("JSESSIONID", "");
    expired.setSecure(true);
    expired.setHttpOnly(true);
    expired.setAttribute("SameSite", "Lax");
    expired.setMaxAge(0);
    var context = request.getContextPath();
    expired.setPath(context.isEmpty() ? "/" : context);
    response.addCookie(expired);
    if (!context.isEmpty()) {
      expired.setPath(context + "/");
      response.addCookie(expired);
    }
  }

  @Override
  public void writeCookieValue(CookieValue value) {
    current.writeCookieValue(value);
  }
}
