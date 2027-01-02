package org.busystack.dav.identity;

import static org.assertj.core.api.Assertions.*;
import static org.busystack.dav.protocol.DavXml.*;

import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.busystack.dav.testing.LoopbackContainers;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

@Testcontainers
class IdentityMigrationsIT {
  @Container static final PostgreSQLContainer POSTGRES = LoopbackContainers.postgres();
  private DriverManagerDataSource db;
  private JdbcTemplate jdbc;

  @BeforeEach
  void isolatedDatabase() {
    String name = "migration_" + UUID.randomUUID().toString().replace("-", "");
    var admin = new DriverManagerDataSource(
        POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
    new JdbcTemplate(admin).execute("CREATE DATABASE " + name);
    db = new DriverManagerDataSource(
        "jdbc:postgresql://" + POSTGRES.getHost() + ":" + POSTGRES.getFirstMappedPort() + "/" + name,
        POSTGRES.getUsername(), POSTGRES.getPassword());
    jdbc = new JdbcTemplate(db);
  }

  void migrate() {
    IdentityMigrations.migrate(db, () -> {}, () -> {});
  }

  void legacy(int version) {
    Flyway.configure().dataSource(db).locations("classpath:legacy")
        .target(Integer.toString(version)).load().migrate();
  }

  UUID provision() {
    UUID id = UUID.randomUUID();
    jdbc.update("INSERT INTO public.accounts(id,username,display_name) VALUES (?,'alice','Alice')", id);
    return id;
  }

  @Test
  void principalReportsReflectOnlyVisibleAccountsAndCurrentMemberships() {
    migrate();
    UUID actor = provision(), group = UUID.randomUUID(), member = UUID.randomUUID();
    jdbc.update("INSERT INTO public.accounts(id,username,display_name) VALUES (?,'bob','Bob'),"
        + "(gen_random_uuid(),'unknown','Unrelated')", member);
    jdbc.update("INSERT INTO public.sharing_groups(id,name,created_by) VALUES (?,'Team',?)",group,member);
    jdbc.update("INSERT INTO public.sharing_group_members(group_id,account_id) VALUES (?,?),(?,?)",
        group,actor,group,member);
    String collection = "https://localhost/team/principals/";
    java.util.function.Supplier<PrincipalDirectory> directory = () ->
        new PrincipalDirectory(jdbc,actor,collection,java.util.Set.of(),id -> java.util.Map.of());
    var report = org.busystack.dav.protocol.DavXml.parse("""
        <principal-property-search xmlns="DAV:">
          <property-search><prop><displayname/></prop><match/></property-search>
          <prop><displayname/><group-member-set/></prop>
        </principal-property-search>
        """.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    var result = directory.get().report(report,java.util.List.of(),true,null,java.util.Set.of(),null);
    assertThat(result.body().getTextContent()).contains("Alice","Bob","Team").doesNotContain("Unrelated");
    jdbc.update("DELETE FROM public.sharing_group_members WHERE account_id=?",actor);
    var next = directory.get();
    var changed = next.report(report,java.util.List.of(),true,null,java.util.Set.of(),null);
    assertThat(changed.body().getTextContent()).contains("Alice").doesNotContain("Bob","Team","Unrelated");
    assertThatThrownBy(() -> next.target("/team/principals/"+member+"/"))
        .isInstanceOf(org.busystack.dav.protocol.DavException.class);
  }

  @Test
  void visibleDirectoryAndPrincipalExposeProtectedReadOnlyAclsOnExplicitSelection() {
    migrate();
    UUID user = provision();
    String base = "https://localhost/team/principals/";
    var directory = new PrincipalDirectory(jdbc,user,base,java.util.Set.of(),id -> java.util.Map.of());
    var explicit = parse("""
        <propfind xmlns="DAV:"><prop><owner/><group/><supported-privilege-set/>
        <current-user-privilege-set/><acl/><acl-restrictions/><inherited-acl-set/>
        <principal-collection-set/></prop></propfind>
        """.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    var root = add(document(),d("multistatus"));
    directory.describe(root,null,explicit,1);
    assertThat(children(root,DAV,"response")).hasSize(2);
    for (var response : children(root,DAV,"response")) {
      var stat = required(response,DAV,"propstat");
      assertThat(required(stat,DAV,"status").getTextContent()).contains(" 200 ");
      var prop = required(stat,DAV,"prop");
      assertThat(children(prop)).hasSize(8);
      assertThat(required(prop,DAV,"group").hasChildNodes()).isFalse();
      assertThat(required(prop,DAV,"owner").getTextContent()).isEqualTo(base+user+"/");
      var ace = required(required(prop,DAV,"acl"),DAV,"ace");
      assertThat(required(ace,DAV,"protected")).isNotNull();
      assertThat(required(ace,DAV,"principal").getTextContent()).isEqualTo(base+user+"/");
      var set = required(prop,DAV,"supported-privilege-set");
      assertThat(set.getElementsByTagNameNS(DAV,"write").getLength()).isZero();
      assertThat(set.getElementsByTagNameNS(DAV,"read").getLength()).isOne();
      assertThat(required(prop,DAV,"current-user-privilege-set")
          .getElementsByTagNameNS(DAV,"read-current-user-privilege-set").getLength()).isZero();
    }
    var implicit = add(document(),d("multistatus"));
    directory.describe(implicit,null,null,1);
    assertThat(implicit.getElementsByTagNameNS(DAV,"acl").getLength()).isZero();
    var delegated = directory.report(parse("""
        <acl-principal-prop-set xmlns="DAV:"><x:hint xmlns:x="urn:test"/></acl-principal-prop-set>
        """.getBytes(java.nio.charset.StandardCharsets.UTF_8)),java.util.List.of(),true,user,
        java.util.Set.of(),null);
    assertThat(children(delegated.body(),DAV,"response")).hasSize(1);
    var unavailable = UUID.randomUUID();
    var referenced = directory.report(parse("""
        <acl-principal-prop-set xmlns="DAV:"><prop><displayname/></prop></acl-principal-prop-set>
        """.getBytes(java.nio.charset.StandardCharsets.UTF_8)),java.util.List.of("0"),false,null,
        java.util.Set.of(unavailable,user),null);
    var members=children(referenced.body(),DAV,"response");
    assertThat(members).hasSize(2);
    for(var result : members) {
      if (required(result,DAV,"href").getTextContent().equals(base+unavailable+"/")) {
        assertThat(required(result,DAV,"status").getTextContent()).contains(" 404 ");
        assertThat(child(result,DAV,"propstat")).isNull();
      } else assertThat(required(result,DAV,"propstat").getTextContent()).contains(" 200 ");
    }
  }

  @Test
  void reportGrammarIsCheckedEvenWhenThereAreNoMatches() {
    migrate();
    var directory = new PrincipalDirectory(jdbc,provision(),"https://localhost/team/principals/",
        java.util.Set.of(),id -> java.util.Map.of());
    String search = "<property-search><prop><displayname/></prop><match>absent</match></property-search>";
    String scope = "<apply-to-principal-collection-set/>";
    String hint = "<x:hint><match/><prop/><property-search/></x:hint>";
    java.util.function.Consumer<String> run = body -> directory.report(
        parse(("<principal-property-search xmlns='DAV:' xmlns:x='urn:example'>" + body
            + "</principal-property-search>").getBytes(java.nio.charset.StandardCharsets.UTF_8)),
        java.util.List.of(),true,null,java.util.Set.of(),null);
    run.accept(hint + search.replace("<match>",hint+"<match>") + search + "<prop/>" + hint + scope);
    for (var body : java.util.List.of(hint, "<prop/>"+search,scope+search,search+scope+"<prop/>",
        search+scope+scope,search+"<prop/><prop/>",
        "<property-search><match/><prop><displayname/></prop></property-search>"))
      assertThatThrownBy(() -> run.accept(body)).isInstanceOf(org.busystack.dav.protocol.DavException.class)
          .extracting("status").isEqualTo(400);
    for (String body : java.util.List.of("<acl-principal-prop-set xmlns='DAV:'/>",
        "<acl-principal-prop-set xmlns='DAV:'><prop/><prop/></acl-principal-prop-set>",
        "<principal-search-property-set xmlns='DAV:'>text</principal-search-property-set>"))
      assertThatThrownBy(() -> directory.report(parse(body.getBytes(java.nio.charset.StandardCharsets.UTF_8)),
          java.util.List.of(),false,null,java.util.Set.of(),null))
          .isInstanceOf(org.busystack.dav.protocol.DavException.class).extracting("status").isEqualTo(400);
  }

  @Test
  void memberMatchesUseLocalPrincipalPropertiesAndReturnTheGroupItself() {
    migrate();
    UUID user=provision(), group=UUID.randomUUID();
    jdbc.update("INSERT INTO public.sharing_groups(id,name,created_by) VALUES (?,'Team',?)",group,user);
    jdbc.update("INSERT INTO public.sharing_group_members(group_id,account_id) VALUES (?,?)",group,user);
    String base="https://localhost/team/principals/";
    var directory=new PrincipalDirectory(jdbc,user,base,java.util.Set.of(),id->java.util.Map.of());
    var self=parse("""
        <principal-match xmlns="DAV:"><self/><prop><displayname/></prop></principal-match>
        """.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    var direct=directory.report(self,java.util.List.of(),true,group,java.util.Set.of(),null);
    assertThat(direct.body().getTextContent()).contains("Team",base+group+"/").doesNotContain("Alice");
    var request=parse("""
        <principal-match xmlns="DAV:" xmlns:x="urn:example">
          <principal-property><x:manager/></principal-property><prop><displayname/></prop>
        </principal-match>
        """.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    assertThatThrownBy(()->directory.memberMatch(request,java.util.List.of("1")))
        .isInstanceOf(org.busystack.dav.protocol.DavException.class);
    for (var bad : java.util.List.of("text<self/>","<self/><prop>text</prop>",
        "<principal-property>text<owner/></principal-property>")) {
      var invalid=parse(("<principal-match xmlns='DAV:'>"+bad+"</principal-match>")
          .getBytes(java.nio.charset.StandardCharsets.UTF_8));
      assertThatThrownBy(()->directory.memberMatch(invalid,java.util.List.of()))
          .isInstanceOf(org.busystack.dav.protocol.DavException.class).extracting("status").isEqualTo(400);
    }
    var match=directory.memberMatch(request,java.util.List.of("0"));
    var multi=add(document(),d("multistatus"));
    for(String value:java.util.List.of(base+user+"/","/team/principals/"+group+"/",
        "https://external.invalid/team/principals/"+user+"/",base+UUID.randomUUID()+"/")) {
      match.member(multi,value,(parent,selection)->{
        var response=add(parent,d("response"));
        text(response,d("href"),value);
        var stat=add(response,d("propstat"));
        var prop=add(stat,d("prop"));
        var key=name(children(required(selection,DAV,"prop")).getFirst());
        if(key.equals(d("displayname")))text(prop,key,"Selected");
        else text(add(prop,key),d("href"),value);
        text(stat,d("status"),"HTTP/1.1 200 OK");
      });
    }
    assertThat(children(multi)).hasSize(2);
    assertThat(multi.getTextContent()).contains(user.toString(),group.toString(),"Selected")
        .doesNotContain("external.invalid");
  }

  @Test
  void concurrentFreshInstallAndRestart() throws Exception {
    try (var workers = Executors.newFixedThreadPool(2)) {
      var first = workers.submit(this::migrate);
      var second = workers.submit(this::migrate);
      first.get(60, TimeUnit.SECONDS);
      second.get(60, TimeUnit.SECONDS);
    }
    var id = provision();
    migrate();
    assertThat(jdbc.queryForObject("SELECT id FROM public.dav_principals", UUID.class)).isEqualTo(id);
    assertThat(jdbc.queryForObject("SELECT initialized FROM public.installation_state", Boolean.class)).isTrue();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM dav_common_migrations.flyway_schema_history WHERE version='1' AND success", Integer.class)).isOne();
  }

  @ParameterizedTest
  @ValueSource(ints = {9, 19})
  void adoptAndPreserveDomainHooks(int version) {
    legacy(version);
    UUID id = provision();
    UUID epoch = jdbc.queryForObject("SELECT security_epoch FROM public.accounts", UUID.class);
    jdbc.update("INSERT INTO public.dav_credentials(id,account_id,label,verifier,expires_at) VALUES(gen_random_uuid(),?,'test','fixture',now()+interval '1 day')", id);
    IdentityMigrations.migrate(db, () -> legacy(19), () -> {});
    migrate();
    assertThat(jdbc.queryForObject("SELECT security_epoch FROM public.accounts WHERE id=?", UUID.class, id)).isEqualTo(epoch);
    assertThat(jdbc.queryForObject("SELECT verifier FROM public.dav_credentials WHERE account_id=?", String.class, id)).isEqualTo("fixture");
    assertThat(jdbc.queryForObject("SELECT count(*) FROM pg_trigger WHERE tgname='dav_group_membership_changed' AND tgenabled='O'", Integer.class)).isOne();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM public.flyway_schema_history WHERE success", Integer.class)).isEqualTo(19);
  }

  @Test
  void partialFailureCanBeCorrectedBeforeRetry() {
    jdbc.execute("CREATE TABLE public.accounts(id text)");
    assertThatThrownBy(this::migrate).hasStackTraceContaining("accounts.id incompatible");
    assertThat(jdbc.queryForObject("SELECT to_regclass('public.dav_credentials')::text", String.class)).isNull();
    jdbc.execute("DROP TABLE public.accounts");
    migrate();
    provision();
  }

  @Test
  void reportMissingIndexTriggerAndConstraintTogether() {
    legacy(19);
    jdbc.execute("DROP INDEX public.dav_credentials_account");
    jdbc.execute("ALTER TABLE public.accounts DISABLE TRIGGER dav_account_principal");
    jdbc.execute("ALTER TABLE public.accounts DROP CONSTRAINT accounts_principal_fk");
    assertThatThrownBy(this::migrate)
        .hasStackTraceContaining("index dav_credentials_account missing")
        .hasStackTraceContaining("accounts.dav_account_principal incompatible")
        .hasStackTraceContaining("accounts.accounts_principal_fk missing");
  }

  @ParameterizedTest
  @ValueSource(ints = {9, 19})
  void adoptRestoredLegacyBackupWithoutChangingAccountState(int version) throws Exception {
    legacy(version);
    UUID id = provision();
    UUID epoch = jdbc.queryForObject("SELECT security_epoch FROM public.accounts", UUID.class);
    String original = jdbc.queryForObject("SELECT current_database()", String.class);
    isolatedDatabase();
    String destination = jdbc.queryForObject("SELECT current_database()", String.class);
    var restore = POSTGRES.execInContainer("bash", "-euo", "pipefail", "-c",
        "pg_dump -U \"$1\" -Fc \"$2\" | pg_restore -U \"$1\" -d \"$3\" --exit-on-error --single-transaction",
        "backup", POSTGRES.getUsername(), original, destination);
    assertThat(restore.getExitCode()).as(restore.getStderr()).isZero();
    IdentityMigrations.migrate(db, () -> legacy(19), () -> {});
    migrate();
    assertThat(jdbc.queryForObject("SELECT security_epoch FROM public.accounts WHERE id=?", UUID.class, id))
        .isEqualTo(epoch);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM public.flyway_schema_history WHERE success", Integer.class))
        .isEqualTo(19);
  }

  @Test
  void rejectLookalikeRestoredConstraintWithADifferentAllowedValue() {
    legacy(19);
    jdbc.execute("""
        ALTER TABLE public.security_audit DROP CONSTRAINT security_audit_outcome_check,
          ADD CONSTRAINT security_audit_outcome_check
          CHECK (outcome IN ('SUCCESS','FAILURE','OTHER'))
        """);
    assertThatThrownBy(this::migrate)
        .hasStackTraceContaining("security_audit.security_audit_outcome_check incompatible");
  }
}
