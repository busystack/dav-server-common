package org.busystack.dav.protocol;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;
import static org.busystack.dav.protocol.DavXml.*;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import javax.xml.namespace.QName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

class CommandGrammarTest {
  private static final String HINT = "<x:hint><remove><prop><x:title/></prop></remove>"
      + "<set/><prop/><grant/><deny/><all/><nresults>999</nresults></x:hint>";
  private static final QName TITLE = new QName("urn:x", "title");

  private static Element command(String local, String body) {
    return parse(("<" + local + " xmlns='DAV:' xmlns:x='urn:x' xml:lang='fr'>" + body
        + "</" + local + ">").getBytes(UTF_8));
  }

  @Test void unknownCommandsDoNotExecuteAndTheSameMarkupInAPropertyIsData() {
    for (String hint : List.of("", HINT, "<other><set/></other>")) {
      String set = hint + "<set>" + hint + "<prop><x:title>before" + HINT
          + "<x:end xml:lang=''>after</x:end></x:title></prop></set>";
      var patch = PropertyUpdate.parseRequest(command("propertyupdate", set), key -> false);
      var saved = PropertyUpdate.decode(PropertyUpdate.encode(patch.apply(Map.of())));
      assertThat(saved).containsOnlyKeys(TITLE);
      var title = parse(saved.get(TITLE));
      assertThat(title.getTextContent()).isEqualTo("before999after");
      assertThat(title.getAttribute("xml:lang")).isEqualTo("fr");
      assertThat(required(title, "urn:x", "end").hasAttribute("xml:lang")).isTrue();
      assertThat(required(title, "urn:x", "hint").lookupNamespaceURI("x")).isEqualTo("urn:x");
      var mk = ExtendedMkcol.read(bytes(command("mkcol", set)), "application/xml",
          Set.of(d("collection")), key -> false);
      assertThat(mk.failure()).isNull();
      assertThat(mk.values()).containsOnlyKeys(TITLE);
      assertThat(parse(mk.values().get(TITLE)).getTextContent()).isEqualTo("before999after");
      var removed = PropertyUpdate.parseRequest(command("propertyupdate",
          hint + "<remove>" + hint + "<prop><x:title/></prop></remove>"), key -> false);
      assertThat(removed.apply(saved)).isEmpty();
    }
  }

  @Test void aHiddenOrDuplicateRequiredElementIsNotAValidCommand() {
    for (String invalid : List.of(HINT, "<set>" + HINT + "</set>",
        "text<set><prop><x:title/></prop></set>",
        "<set>text<prop><x:title/></prop></set>",
        "<set><prop><![CDATA[text]]><x:title/></prop></set>",
        "<set><prop><x:title/></prop>" + HINT + "<prop><x:value/></prop></set>")) {
      badRequest(() -> PropertyUpdate.parseRequest(command("propertyupdate", invalid), k -> false));
      badRequest(() -> ExtendedMkcol.read(bytes(command("mkcol", invalid)), "text/xml",
          Set.of(d("collection")), k -> false));
    }
    badRequest(() -> command("mkcol", "<x:hint>".repeat(33) + "</x:hint>".repeat(33)));
    badRequest(() -> parse("<!DOCTYPE mkcol><mkcol xmlns='DAV:'/>".getBytes(UTF_8)));
  }

  @Test void syncLimitIgnoresSubtreesButRequiresOneImmediateDecimalCount() {
    var report = command("sync-collection", "<limit>" + HINT
        + "<nresults>1" + HINT + "2</nresults></limit>");
    assertThat(SyncWindow.limit(report, 100)).isEqualTo(12);
    for (String content : List.of(HINT, "<nresults>1</nresults><nresults>2</nresults>"))
      badRequest(() -> SyncWindow.limit(command("sync-collection", "<limit>" + content + "</limit>"), 10));
  }

  @Test void extensionsCannotChangeTheAclSubjectOrContributePrivileges() {
    var owner = UUID.randomUUID();
    var reader = UUID.randomUUID();
    var policy = new DavAcl.Privilege("all", "All", true, new DavAcl.Privilege("read", "Read", false));
    String principal = "<principal>" + HINT + "<href>/reader" + HINT + "</href></principal>";
    String grant = "<grant>" + HINT + "<privilege><read/></privilege></grant>";
    String body = HINT + "<ace>" + HINT + principal + grant + "</ace>";
    assertThat(DavAcl.parseGrants(command("acl", body), owner, policy,
        href -> href.equals("/reader") ? reader : null)).isEqualTo(Map.of(reader, Set.of(d("read"))));
    for (String invalid : List.of(grant + principal, principal + "<grant>" + HINT + "</grant>",
        principal + grant + grant, principal + principal + grant))
      badRequest(() -> DavAcl.parseGrants(command("acl", "<ace>" + invalid + "</ace>"),
          owner, policy, href -> reader));
    assertThatThrownBy(() -> DavAcl.parseGrants(command("acl", body.replace("<read/>", "<x:other/>")),
        owner, policy, href -> reader)).isInstanceOfSatisfying(DavException.class,
            ex -> assertThat(ex.condition()).isEqualTo(d("not-supported-privilege")));
  }

  @Test void groupWithoutGroupOwnerIsEmptyAndLockErrorsIdentifyResource() {
    var props = add(document(), d("prop"));
    assertThat(DavAcl.PROPERTIES).contains(d("group"));
    DavAcl.render(props, d("group"), new DavAcl.Privilege("all", "All", false), Set.of(), List.of());
    assertThat(required(props, DAV, "group").hasChildNodes()).isFalse();
    for (String condition : List.of("lock-token-submitted", "no-conflicting-lock")) {
      var error = DavErrors.append(document(), d(condition), "/dav/locked/", null);
      var href = required(required(error, DAV, condition), DAV, "href");
      assertThat(scalarText(href)).isEqualTo("/dav/locked/");
    }
  }

  @Test void synchronizationRequiresOrderedDirectChildrenBeforeReadingTokens() {
    String token = "<sync-token/>", level = "<sync-level>1</sync-level>", prop = "<prop/>";
    String limit = "<limit><nresults>1</nresults></limit>";
    SyncWindow.validate(command("sync-collection", token + level + prop));
    SyncWindow.validate(command("sync-collection", HINT + token + level + HINT + limit + prop));
    for (String xml : List.of(token + level, token + prop + level, level + token + prop,
        token + token + level + prop, token + level + limit + limit + prop,
        token + level + "<x:hint><prop/></x:hint>", token + level + "<limit/>" + prop,
        token + level + "text" + prop, token + level + "<prop>text</prop>"))
      badRequest(() -> SyncWindow.validate(command("sync-collection", xml)));
  }

  @Test void byteOrderMarkWinsThenExternalEncodingThenDeclaration() {
    var text = "<value>café</value>";
    var latin = text.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
    assertThat(parse(latin, "text/xml; charset=ISO-8859-1").getTextContent()).isEqualTo("café");
    assertThat(parse(text.getBytes(java.nio.charset.StandardCharsets.UTF_16), "text/xml; charset=UTF-8")
        .getTextContent()).isEqualTo("café");
    String declared = "<?xml version='1.0' encoding='ISO-8859-1'?>" + text;
    assertThat(parse(declared.getBytes(UTF_8), "application/xml; charset=UTF-8").getTextContent())
        .isEqualTo("café");
    assertThat(parse(declared.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1)).getTextContent())
        .isEqualTo("café");
    badRequest(() -> parse(latin, "application/xml; charset=UTF-8"));
    assertThatThrownBy(() -> parse(latin, "text/xml; charset=bad-encoding"))
        .isInstanceOfSatisfying(DavException.class, failure -> assertThat(failure.status()).isEqualTo(415));
  }

  private static void badRequest(Runnable action) {
    assertThatThrownBy(action::run).isInstanceOfSatisfying(DavException.class,
        ex -> assertThat(ex.status()).isEqualTo(400));
  }
}
