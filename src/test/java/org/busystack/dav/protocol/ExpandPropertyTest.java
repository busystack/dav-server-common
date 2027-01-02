package org.busystack.dav.protocol;

import static org.assertj.core.api.Assertions.*;
import static org.busystack.dav.protocol.DavXml.*;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

class ExpandPropertyTest {
  private static ExpandProperty report(String body) {
    return new ExpandProperty(parse(("<expand-property xmlns='DAV:'>" + body + "</expand-property>")
        .getBytes(StandardCharsets.UTF_8)));
  }

  @Test void validatesNamesDepthAndNestingBeforeResolving() {
    for (String value : List.of("", "p:q", "1name", "a b"))
      assertThatThrownBy(() -> report("<property name='" + value + "'/>"))
          .isInstanceOf(DavException.class);
    assertThatThrownBy(() -> report("<property name='x'>".repeat(18) + "</property>".repeat(18)))
        .isInstanceOf(DavException.class);
    assertThat(ExpandProperty.depth(List.of())).isZero();
    assertThat(ExpandProperty.depth(List.of("infinity"))).isEqualTo(Integer.MAX_VALUE);
    assertThatThrownBy(() -> ExpandProperty.depth(List.of("1","1"))).isInstanceOf(DavException.class);
  }

  @Test void preservesStructureAndPerHrefFailures() {
    var request = report("<property name='people' namespace='urn:test'><property name='displayname'/></property>");
    var multi = add(document(), d("multistatus"));
    var outer = values(multi, "/");
    var contacts = add(outer, name(children(required(request.selection(), DAV, "prop")).getFirst()));
    text(add(contacts,d("principal")), d("href"), "/allowed");
    text(contacts, d("href"), "/private");
    request.expand(multi, (parent, href, selection) -> {
      assertThat(required(required(selection, DAV, "prop"), DAV, "displayname")).isNotNull();
      if (href.equals("/private")) throw new DavException(403, null);
      text(values(parent, href), d("displayname"), "Example");
    });
    assertThat(required(required(contacts, DAV, "principal"), DAV, "response").getTextContent())
        .contains("Example");
    assertThat(required(contacts, DAV, "response").getTextContent()).contains("/private","403");
  }

  @Test void repeatedSelectorsExpandAllRequestedPropertiesOnceInsideAclValues() {
    var request = report("<property name='acl'><property name='displayname'/></property>"
        + "<property name='acl'><property name='principal-URL'/></property>");
    var root = add(document(), d("multistatus"));
    var principal = add(add(add(values(root, "/"), d("acl")), d("ace")), d("principal"));
    text(principal, d("href"), "/user");
    request.expand(root, (out, href, selection) -> {
      assertThat(children(required(selection, DAV, "prop")).stream().map(DavXml::name))
          .containsExactly(d("displayname"), d("principal-URL"));
      text(values(out, href), d("displayname"), "User");
    });
    assertThat(required(principal, DAV, "response").getTextContent()).contains("User");
    assertThat(child(principal, DAV, "href")).isNull();
    assertThatThrownBy(() -> report("<property name='owner'>junk</property>"))
        .isInstanceOf(DavException.class);
  }

  private Element values(Element parent, String href) {
    var response = add(parent, d("response"));
    text(response, d("href"), href);
    var stat = add(response, d("propstat"));
    var prop = add(stat, d("prop"));
    text(stat, d("status"), "HTTP/1.1 200 OK");
    return prop;
  }
}
