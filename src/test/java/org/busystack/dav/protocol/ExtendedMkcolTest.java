package org.busystack.dav.protocol;

import static org.assertj.core.api.Assertions.*;
import static org.busystack.dav.protocol.DavXml.*;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ExtendedMkcolTest {
  private ExtendedMkcol request(String content) {
    var bytes=("<mkcol xmlns='DAV:'><set><prop><displayname>Old</displayname></prop></set>"
        +"<set><prop>"+content+"</prop></set></mkcol>").getBytes(StandardCharsets.UTF_8);
    return ExtendedMkcol.read(bytes,"application/xml; charset=UTF-8",Set.of(d("collection")),
        key->key.equals(d("getetag")));
  }

  @Test void duplicateSetsFollowDocumentOrder() {
    var mkcol=request("<displayname>Latest</displayname>");
    assertThat(mkcol.failure()).isNull();
    assertThat(parse(mkcol.values().get(d("displayname"))).getTextContent()).isEqualTo("Latest");
  }

  @Test void oneFailurePreventsPublicationOfEveryProperty() {
    var mkcol=request("<getetag/><resourcetype><unknown/></resourcetype>");
    assertThat(mkcol.values()).isEmpty();
    assertThat(mkcol.failure().getTextContent()).contains("424 Failed Dependency","403 Forbidden");
    assertThat(mkcol.failure().getElementsByTagNameNS(DAV,"valid-resourcetype").getLength()).isEqualTo(1);
  }
}
