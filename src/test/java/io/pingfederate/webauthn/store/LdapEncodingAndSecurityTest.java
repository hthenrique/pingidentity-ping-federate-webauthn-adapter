package io.pingfederate.webauthn.store;

import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserVerificationRequirement;
import io.pingfederate.webauthn.adapter.WebAuthnIdpAdapter;
import io.pingfederate.webauthn.config.WebAuthnAdapterConfig;
import io.pingfederate.webauthn.model.StoredWebAuthnCredential;
import io.pingfederate.webauthn.security.SecurityUtils;
import io.pingfederate.webauthn.service.WebAuthnCeremonyService;
import io.pingfederate.webauthn.service.WebAuthnCeremonyService.AssertionChallenge;
import io.pingfederate.webauthn.service.WebAuthnCeremonyService.RegistrationChallenge;
import org.junit.jupiter.api.Test;
import org.sourceid.saml20.domain.datasource.info.LdapInfo;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class LdapEncodingAndSecurityTest {

    @Test
    void shouldEncodeAndDecodeLdapCredentialRecordAccurately() {
        StoredWebAuthnCredential cred = new StoredWebAuthnCredential(
                "credId_abc-123",
                "userHandle_xyz-789",
                "pQECAyYgASFYIJV8",
                5L,
                true,
                true,
                "YubiKey 5C NFC",
                1700000000000L,
                1700000050000L
        );

        String raw = LdapWebAuthnCredentialStore.encodeRecord(cred);
        assertTrue(raw.startsWith("pf-webauthn:v1:userHandle_xyz-789:credId_abc-123:{"));

        Optional<StoredWebAuthnCredential> decoded = LdapWebAuthnCredentialStore.decodeRecord(raw);
        assertTrue(decoded.isPresent());
        assertEquals("credId_abc-123", decoded.get().getCredentialIdBase64Url());
        assertEquals("userHandle_xyz-789", decoded.get().getUserHandleBase64Url());
        assertEquals(5L, decoded.get().getSignatureCount());
        assertEquals("YubiKey 5C NFC", decoded.get().getNickname());
    }

    @Test
    void shouldExtractLdapHostAndPortAcrossFormats() {
        LdapWebAuthnCredentialStore.HostAndPort hp1 =
                LdapWebAuthnCredentialStore.parseEndpointStrings(true, "pingdirectory:1636", null);
        assertEquals("pingdirectory", hp1.host());
        assertEquals(1636, hp1.port());
        assertTrue(hp1.useSsl());

        LdapWebAuthnCredentialStore.HostAndPort hp2 =
                LdapWebAuthnCredentialStore.parseEndpointStrings(false, null, "ldap://localhost:1389");
        assertEquals("localhost", hp2.host());
        assertEquals(1389, hp2.port());
        assertFalse(hp2.useSsl());
    }

    @Test
    void shouldEscapeHtmlAndScriptJsonAgainstXss() {
        String malicious = "</script><script>alert('xss')</script>";
        String escapedJson = SecurityUtils.escapeJsonForScriptTag("{\"msg\":\"" + malicious + "\"}");
        assertFalse(escapedJson.contains("</script>"));
        assertTrue(escapedJson.contains("\\u003c/script\\u003e"));

        String escapedHtml = SecurityUtils.escapeHtml("<img src=x onerror=\"evil()\">");
        assertEquals("&lt;img src=x onerror=&quot;evil()&quot;&gt;", escapedHtml);
    }

    @Test
    void shouldValidateUsernamesAndConstantTimeCsrf() {
        assertTrue(SecurityUtils.isValidUsername("user.0"));
        assertTrue(SecurityUtils.isValidUsername("jdoe@example.com"));
        assertFalse(SecurityUtils.isValidUsername("*(uid=*))(|(uid=*"));
        assertFalse(SecurityUtils.isValidUsername("<script>"));

        String token = SecurityUtils.generateRandomToken(32);
        assertTrue(SecurityUtils.constantTimeEquals(token, token));
        assertFalse(SecurityUtils.constantTimeEquals(token, token + "x"));
        assertFalse(SecurityUtils.constantTimeEquals(token, null));
    }

    @Test
    void shouldGenerateValidYubicoRegistrationAndAssertionChallenges() throws Exception {
        WebAuthnAdapterConfig config = new WebAuthnAdapterConfig(
                "pf-engine.local",
                "PingFederate",
                Set.of("https://pf-engine.local"),
                null,
                "ou=people,dc=example,dc=com",
                "uid",
                "carLicense",
                UserVerificationRequirement.PREFERRED,
                ResidentKeyRequirement.PREFERRED,
                true,
                true,
                false,
                true,
                WebAuthnIdpAdapter.DEFAULT_TEMPLATE
        );

        InMemoryWebAuthnCredentialStore store = new InMemoryWebAuthnCredentialStore();
        WebAuthnCeremonyService service = new WebAuthnCeremonyService(config, store);

        RegistrationChallenge regChallenge = service.startRegistration("user.0");
        assertNotNull(regChallenge.browserCredentialsCreateJson());
        assertTrue(regChallenge.browserCredentialsCreateJson().contains("\"rp\""));
        assertTrue(regChallenge.browserCredentialsCreateJson().contains("pf-engine.local"));
        assertTrue(regChallenge.browserCredentialsCreateJson().contains("\"challenge\""));

        AssertionChallenge passwordlessAssertion = service.startAssertion(Optional.empty());
        assertNotNull(passwordlessAssertion.browserCredentialsGetJson());
        assertTrue(passwordlessAssertion.browserCredentialsGetJson().contains("\"challenge\""));

        WebAuthnIdpAdapter adapter = new WebAuthnIdpAdapter(config, service);
        assertNotNull(adapter);
        assertTrue(adapter.getAdapterInfo().isEmpty());
    }

    @Test
    void shouldDeleteCredentialsByUsername() {
        InMemoryWebAuthnCredentialStore store = new InMemoryWebAuthnCredentialStore();
        StoredWebAuthnCredential cred = new StoredWebAuthnCredential(
                "cred-1",
                "handle-1",
                "cose-key",
                0L,
                false,
                true,
                "Test Key",
                1000L,
                1000L
        );
        store.saveCredential("user.0", cred);
        assertEquals(1, store.getCredentialsByUsername("user.0").size());

        store.deleteCredentialsByUsername("user.0");
        assertTrue(store.getCredentialsByUsername("user.0").isEmpty());
    }
}
