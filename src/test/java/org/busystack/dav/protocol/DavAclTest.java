package org.busystack.dav.protocol;

import static org.assertj.core.api.Assertions.*;
import static org.busystack.dav.protocol.DavXml.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class DavAclTest {
  private final UUID owner=UUID.randomUUID(), user=UUID.randomUUID();
  private final DavAcl.Privilege policy=new DavAcl.Privilege("all","All",true,
      new DavAcl.Privilege("read","Read",false),new DavAcl.Privilege("write","Write",false,
          leaf("bind"), leaf("unbind"), leaf("write-properties"), leaf("write-content")));

  private static DavAcl.Privilege leaf(String name) {
    return new DavAcl.Privilege(name,name,true);
  }

  @Test void everyRequiredWriteChildAndTransitiveRestrictionsAreChecked() {
    var required = java.util.List.of("write-properties", "unbind", "bind", "write-content");
    for (var omitted : required) {
      var subset = required.stream().filter(name -> !name.equals(omitted)).map(DavAclTest::leaf)
          .toArray(DavAcl.Privilege[]::new);
      assertThatIllegalArgumentException().isThrownBy(() -> new DavAcl.Privilege("write","Change",true,subset));
    }
    var indirect = new DavAcl.Privilege(new javax.xml.namespace.QName("urn:test","intermediate"),"Test",false,
        java.util.List.of(leaf("read")));
    for (String aggregate : java.util.List.of("read","read-acl","write-acl","read-current-user-privilege-set"))
      assertThatIllegalArgumentException().isThrownBy(() -> new DavAcl.Privilege(aggregate,"Bad",false,indirect));
    assertThatIllegalArgumentException().isThrownBy(() -> new DavAcl.Privilege("write","Change",false,
        leaf("bind"),leaf("unbind"),leaf("write-content"),leaf("write-properties"),indirect));
    reject(grant.replace("read","write-content"), "no-abstract");
    assertThat(parseAcl(grant.replace("read","write")).get(user)).containsExactly(d("write"));
    for(var bad : java.util.List.of(grant.replace("<grant>","<deny/><grant>"),
        grant.replace("<principal>","<invert/><principal>"),grant.replace("<read/>","<read>text</read>")))
      assertThatThrownBy(() -> parseAcl(bad)).isInstanceOfSatisfying(DavException.class,
          failure -> assertThat(failure.status()).isEqualTo(400));
  }
  private final String grant="<ace><principal><href>/person</href></principal>"
      + "<grant><privilege><read/></privilege></grant></ace>";

  private java.util.Map<UUID,java.util.Set<javax.xml.namespace.QName>> parseAcl(String grants) {
    var acl=parse(("<acl xmlns='DAV:'>"+grants+"</acl>").getBytes(StandardCharsets.UTF_8));
    return DavAcl.parseGrants(acl,owner,policy,href->switch(href) {
      case "/person" -> user;
      case "/owner" -> owner;
      default -> null;
    });
  }

  @Test void grantsAreExplicitAndReplacementCannotIncludeProtectedOrUnrecognizedEntries() {
    assertThat(parseAcl(grant)).containsOnlyKeys(user);
    assertThat(parseAcl(grant).get(user)).containsExactly(d("read"));
    assertThat(parseAcl("")).isEmpty();
    reject(grant+grant,"no-ace-conflict");
    reject(grant.replace("grant","deny"),"grant-only");
    reject(grant.replace("/person","/owner"),"no-protected-ace-conflict");
    reject(grant.replace("/person","/unknown"),"recognized-principal");
    reject(grant.replace("read","all"),"no-abstract");
    reject(grant.replace("read","superuser"),"not-supported-privilege");
  }

  private void reject(String input,String precondition) {
    assertThatThrownBy(()->parseAcl(input)).isInstanceOfSatisfying(DavException.class, failure->{
      assertThat(failure.status()).isEqualTo(403);
      assertThat(failure.condition()).isEqualTo(d(precondition));
    });
  }
}
