package org.busystack.dav.protocol;

import static org.assertj.core.api.Assertions.*;
import static org.busystack.dav.protocol.DavXml.*;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import javax.xml.namespace.QName;
import org.junit.jupiter.api.Test;

class PropertyUpdateTest {
  private PropertyUpdate request(String edits) {
    var xml="<propertyupdate xmlns='DAV:' xmlns:p='urn:x' xml:lang='nl'>"+edits+"</propertyupdate>";
    return PropertyUpdate.parseRequest(parse(xml.getBytes(StandardCharsets.UTF_8)),
        name->DAV.equals(name.getNamespaceURI()));
  }

  @Test void replayInOrderPreservesNamespaceAndLanguage(){
    var update=request("<set><prop><p:name>old</p:name></prop></set>"+
        "<remove><prop><p:name/></prop></remove><set><prop><p:name><p:x/>new</p:name></prop></set>");
    var stored=PropertyUpdate.decode(PropertyUpdate.encode(update.apply(Map.of())));
    var root=parse(stored.get(new QName("urn:x","name")));
    assertThat(root.getTextContent()).isEqualTo("new");
    assertThat(child(root,"urn:x","x")).isNotNull();
    assertThat(root.getAttributeNS(javax.xml.XMLConstants.XML_NS_URI,"lang")).isEqualTo("nl");
  }

  @Test void aProtectedValueRejectsAllDependentEdits(){
    var update=request("<set><prop><p:name>value</p:name><getetag/></prop></set>");
    assertThat(update.accepted()).isFalse();
    assertThatThrownBy(()->update.apply(Map.of())).isInstanceOf(IllegalStateException.class);
    assertThat(new String(update.response("/dav/one"),StandardCharsets.UTF_8))
        .contains("403 Forbidden","424 Failed Dependency","cannot-modify-protected-property");
  }
}
