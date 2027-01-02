package org.busystack.dav.security.session;

import static org.assertj.core.api.Assertions.*;

import jakarta.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashSet;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.session.web.http.CookieSerializer;

class BrowserCookiesTest {
  private static Cookie cookie(String name, String id) {
    return new Cookie(name, Base64.getEncoder().encodeToString(id.getBytes(StandardCharsets.US_ASCII)));
  }

  @Test void browserHandlesFitExistingSchemaAndConsumeTwentySixRandomBytes() {
    var ids = new HashSet<String>();
    for (int i = 0; i < 1000; i++) {
      String value = BrowserCookies.newId();
      assertThat(value).startsWith("s").hasSize(36);
      assertThat(Base64.getUrlDecoder().decode(value.substring(1))).hasSize(26);
      assertThat(ids.add(value)).isTrue();
    }
  }

  @Test void hostCookieIsSecureAtTheRootEvenOnAPrefixAndUnambiguous() {
    var serializer = new BrowserCookies("__Host-CalDAV");
    var request = new MockHttpServletRequest();
    request.setContextPath("/team");
    var response = new MockHttpServletResponse();
    String id = BrowserCookies.newId();
    serializer.writeCookieValue(new CookieSerializer.CookieValue(request,response,id));
    assertThat(response.getHeader("Set-Cookie")).startsWith("__Host-CalDAV=")
        .contains("Path=/;", "Secure", "HttpOnly", "SameSite=Lax").doesNotContain("Domain=", "team");
    var legacy = cookie("JSESSIONID", UUID.randomUUID().toString());
    request.setCookies(legacy);
    assertThat(serializer.readCookieValues(request)).hasSize(1);
    assertThat(new BrowserCookies("__Host-WebDAV").readCookieValues(request)).isEmpty();
    request.setCookies(cookie("JSESSIONID", id));
    assertThat(serializer.readCookieValues(request)).isEmpty();
    var modern = cookie("__Host-CalDAV", id);
    request.setCookies(legacy, modern);
    assertThat(serializer.readCookieValues(request)).containsExactly(id);
    request.setCookies(legacy, modern, modern);
    assertThat(serializer.readCookieValues(request)).isEmpty();
  }
}
