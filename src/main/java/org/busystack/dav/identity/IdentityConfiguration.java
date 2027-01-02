package org.busystack.dav.identity;

import org.busystack.dav.account.AccountService;
import org.busystack.dav.config.DeploymentProperties;
import org.busystack.dav.security.DigestCredentials;
import org.busystack.dav.security.oidc.OidcProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** Explicit import list. No classpath scan, listener or automatic migration. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties({DeploymentProperties.class, OidcProperties.class})
@Import({
  org.busystack.dav.security.DigestConfiguration.class,
  org.busystack.dav.account.AccountService.class,
  org.busystack.dav.account.BootstrapAdministrator.class,
  org.busystack.dav.account.InitializationController.class,
  org.busystack.dav.account.InitializationService.class,
  org.busystack.dav.account.IssueInitializationCode.class,
  org.busystack.dav.account.OfflineAccountRecovery.class,
  org.busystack.dav.account.OfflineExternalRecovery.class,
  org.busystack.dav.config.OperationalProblems.class,
  org.busystack.dav.security.AuthenticationJourney.class,
  org.busystack.dav.security.BrowserFlowStore.class,
  org.busystack.dav.security.DavSecretVerifier.class,
  org.busystack.dav.security.IssuanceIntents.class,
  org.busystack.dav.security.IssuancePages.class,
  org.busystack.dav.security.PasswordConfiguration.class,
  org.busystack.dav.security.SecurityConfiguration.class,
  org.busystack.dav.security.audit.SecurityAudit.class,
  org.busystack.dav.security.oauth.OAuthClientLock.class,
  org.busystack.dav.security.oauth.OAuthClientService.class,
  org.busystack.dav.security.oauth.OAuthConfiguration.class,
  org.busystack.dav.security.oauth.OAuthConsentController.class,
  org.busystack.dav.security.oauth.OAuthDavIntrospector.class,
  org.busystack.dav.security.oauth.OAuthGrantService.class,
  org.busystack.dav.security.oauth.OAuthManagementController.class,
  org.busystack.dav.security.oauth.RefreshFamilyStore.class,
  org.busystack.dav.security.oidc.ExternalAccessPolicy.class,
  org.busystack.dav.security.oidc.ExternalIdentityService.class,
  org.busystack.dav.security.oidc.OidcConfiguration.class,
  org.busystack.dav.security.oidc.OidcLinkController.class,
  org.busystack.dav.security.oidc.OidcPageAdvice.class,
  org.busystack.dav.security.passkey.CeremonyStore.class,
  org.busystack.dav.security.passkey.PasskeyConfiguration.class,
  org.busystack.dav.security.passkey.PasskeyPages.class,
  org.busystack.dav.security.password.AccountPasswordService.class,
  org.busystack.dav.security.password.PasswordController.class,
  org.busystack.dav.security.recovery.RecoveryController.class,
  org.busystack.dav.security.recovery.RecoveryService.class,
  org.busystack.dav.security.session.BrowserSession.class,
  org.busystack.dav.security.session.ClientAccessRevocation.class,
  org.busystack.dav.security.session.SecurityWorkflowsConfiguration.class,
  org.busystack.dav.security.session.SessionController.class,
  org.busystack.dav.security.session.SessionSecurity.class,
  org.busystack.dav.security.session.SessionService.class,
  org.busystack.dav.security.throttle.LoginThrottleService.class,
  org.busystack.dav.config.ServletDeploymentConfiguration.class
})
public class IdentityConfiguration {
  @Bean
  DigestCredentials digestCredentials(JdbcTemplate jdbc, AccountService accounts) {
    return new DigestCredentials(jdbc, accounts::isClientAccessCurrent);
  }
}
