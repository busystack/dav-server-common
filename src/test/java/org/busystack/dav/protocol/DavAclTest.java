package org.busystack.dav.protocol;

import static org.assertj.core.api.Assertions.*;
import static org.busystack.dav.protocol.DavXml.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class DavAclTest {
  private final UUID owner=UUID.randomUUID(), user=UUID.randomUUID();
  private final DavAcl.Privilege policy=new DavAcl.Privilege("all","All",true,
      new DavAcl.Privilege("read","Read",false),new DavAcl.Privilege("write","Write",false));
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
