package com.example.oidc.service;

import com.example.oidc.dto.*;
import com.example.oidc.storage.*;
import ee.sk.mid.*;
import ee.sk.mid.rest.dao.MidSessionStatus;
import ee.sk.smartid.*;
import eu.webeid.security.certificate.CertificateData;
import eu.webeid.security.challenge.ChallengeNonce;
import eu.webeid.security.challenge.ChallengeNonceGenerator;
import eu.webeid.security.validator.AuthTokenValidator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.security.cert.X509Certificate;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class AuthenticationSessionBindingTest {
    private static final String CALLBACK = "https://a.test/cb";
    private static final String OTHER_CALLBACK = "https://b.test/cb";
    private static final AuthorizationContext CONTEXT = new AuthorizationContext("a", CALLBACK, "state", "nonce", "openid");
    private static final PkceData PKCE = new PkceData("a".repeat(43), "plain");
    private IOidcSessionStore store;
    private OidcClientRegistry registry;
    private ChallengeNonceGenerator challengeGenerator;
    private AuthTokenValidator cardValidator;
    private MidClient midClient;
    private MidAuthenticationResponseValidator midValidator;
    private SmartIdClient smartClient;
    private AuthenticationResponseValidator smartValidator;
    private IdcardService card;
    private MobileIdService mobile;
    private SmartIdService smart;
    private IdCardSession cardSession;
    private MobileIdSession mobileSession;
    private SmartIdSession smartSession;
    private X509Certificate certificate;

    @BeforeEach
    void setUp() throws Exception {
        store = mock(IOidcSessionStore.class);
        registry = mock(OidcClientRegistry.class);
        OidcClient a = new OidcClient("a", "secret-a", List.of(CALLBACK), "openid profile");
        OidcClient b = new OidcClient("b", "secret-b", List.of(OTHER_CALLBACK), "openid profile");
        when(registry.isValidClient("a", CALLBACK)).thenReturn(a);
        when(registry.isValidClient("b", OTHER_CALLBACK)).thenReturn(b);
        when(registry.getClient("a")).thenReturn(a);
        when(registry.getClient("b")).thenReturn(b);
        challengeGenerator = mock(ChallengeNonceGenerator.class);
        cardValidator = mock(AuthTokenValidator.class);
        midClient = mock(MidClient.class, RETURNS_DEEP_STUBS);
        midValidator = mock(MidAuthenticationResponseValidator.class);
        smartClient = mock(SmartIdClient.class, RETURNS_DEEP_STUBS);
        smartValidator = mock(AuthenticationResponseValidator.class);
        card = new IdcardService(challengeGenerator, cardValidator, registry, store);
        mobile = new MobileIdService(midClient, store, registry, midValidator);
        smart = new SmartIdService(store, registry, smartClient, smartValidator);
        org.springframework.test.util.ReflectionTestUtils.setField(smart, "certificateLevel", "QUALIFIED");
        org.springframework.test.util.ReflectionTestUtils.setField(smart, "allowedInteractionText", "Log in");
        certificate = mock(X509Certificate.class);
        when(certificate.getEncoded()).thenReturn(new byte[] {1, 2, 3});

        cardSession = new IdCardSession(false, "challenge-a");
        cardSession.setAuthorizationContext(CONTEXT);
        cardSession.setPkceData(PKCE);
        when(store.getIdCardSession("session")).thenReturn(cardSession);
        when(store.consumeIdCardSession("session")).thenReturn(cardSession, (IdCardSession) null);
        when(cardValidator.validate(any(), eq("challenge-a"))).thenReturn(certificate);

        String hash = java.util.Base64.getEncoder().encodeToString(new byte[64]);
        mobileSession = new MobileIdSession(false, "40404040009", "+37255555555", hash);
        mobileSession.setAuthorizationContext(CONTEXT);
        mobileSession.setPkceData(PKCE);
        when(store.getMobileIdSession("session")).thenReturn(mobileSession);
        when(store.consumeMobileIdSession("session")).thenReturn(mobileSession, (MobileIdSession) null);

        smartSession = new SmartIdSession(false, "EE", "40404040009", hash);
        smartSession.setAuthorizationContext(CONTEXT);
        smartSession.setPkceData(PKCE);
        when(store.getSmartIdSession("session")).thenReturn(smartSession);
        when(store.consumeSmartIdSession("session")).thenReturn(smartSession, (SmartIdSession) null);
    }

    private IdCardLoginRequest body() {
        IdCardLoginRequest body = new IdCardLoginRequest();
        body.setAuthToken(Map.of("algorithm", "test", "signature", "signed-challenge-a", "format", "test", "unverifiedCertificate", "test"));
        return body;
    }

    @Test
    void allMethodsRejectClientSubstitutionBeforeIdentityValidation() {
        assertNull(card.login(body(), "b", OTHER_CALLBACK, "state", "nonce", "session", "openid").redirectUrl);
        assertNull(mobile.checkMobileId("session", "b", OTHER_CALLBACK, "code", "openid", "state", "nonce").redirectUrl);
        assertNull(smart.checkSmartId("session", "b", OTHER_CALLBACK, "code", "openid", "state", "nonce").redirectUrl);
        verifyNoInteractions(cardValidator, midValidator, smartValidator, midClient, smartClient);
        verify(store, never()).storeAuthorizationGrant(anyString(), any());
        assertNoConsumption();
    }

    @Test
    void allMethodsRejectChangedStateNonceOrScope() {
        for (String[] values : List.of(new String[] {"different", "nonce", "openid"},
                new String[] {"state", "different", "openid"}, new String[] {"state", "nonce", "openid profile"})) {
            assertNull(card.login(body(), "a", CALLBACK, values[0], values[1], "session", values[2]).redirectUrl);
            assertNull(mobile.checkMobileId("session", "a", CALLBACK, "code", values[2], values[0], values[1]).redirectUrl);
            assertNull(smart.checkSmartId("session", "a", CALLBACK, "code", values[2], values[0], values[1]).redirectUrl);
        }
        verifyNoInteractions(cardValidator, midValidator, smartValidator, midClient, smartClient);
        verify(store, never()).storeAuthorizationGrant(anyString(), any());
        assertNoConsumption();
    }

    @Test
    void legacySessionsWithoutContextFailClosed() {
        cardSession.setAuthorizationContext(null);
        mobileSession.setAuthorizationContext(null);
        smartSession.setAuthorizationContext(null);
        assertNull(card.login(body(), "a", CALLBACK, "state", "nonce", "session", "openid").redirectUrl);
        assertNull(mobile.checkMobileId("session", "a", CALLBACK, "code", "openid", "state", "nonce").redirectUrl);
        assertNull(smart.checkSmartId("session", "a", CALLBACK, "code", "openid", "state", "nonce").redirectUrl);
        verifyNoInteractions(cardValidator, midValidator, smartValidator, midClient, smartClient);
        assertNoConsumption();
    }

    private void assertNoConsumption() {
        verify(store, never()).consumeIdCardSession(anyString());
        verify(store, never()).consumeMobileIdSession(anyString());
        verify(store, never()).consumeSmartIdSession(anyString());
        verify(store, never()).consumeAuthorizationGrant(anyString());
    }

    @Test
    void missingSessionsDoNotConsumeAnything() {
        assertNull(card.login(body(), "a", CALLBACK, "state", "nonce", "missing", "openid").redirectUrl);
        assertNull(mobile.checkMobileId("missing", "a", CALLBACK, "code", "openid", "state", "nonce").redirectUrl);
        assertNull(smart.checkSmartId("missing", "a", CALLBACK, "code", "openid", "state", "nonce").redirectUrl);
        verifyNoInteractions(cardValidator, midValidator, smartValidator, midClient, smartClient);
        assertNoConsumption();
    }

    @Test
    void invalidStartScopeReturnsBadRequestBeforeSideEffects() {
        var cardError = assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> card.createChallenge("a", CALLBACK, "state", "nonce", null, null, "openid admin"));
        var mobileError = assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> mobile.startMobileId("40404040009", "55555555", "+372", "a", CALLBACK,
                        null, null, "state", "nonce", "openid admin"));
        var smartError = assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> smart.startSmartId("EE", "40404040009", null, null, "a", CALLBACK, "state", "nonce", "openid admin"));
        assertEquals(400, cardError.getStatusCode().value());
        assertEquals(400, mobileError.getStatusCode().value());
        assertEquals(400, smartError.getStatusCode().value());
        verifyNoInteractions(store, challengeGenerator, midClient, smartClient);
    }

    @Test
    void malformedStartUriReturnsBadRequestBeforeSideEffects() {
        when(registry.isValidClient("a", "not a URI")).thenReturn(
                new OidcClient("a", "secret", List.of("not a URI"), "openid"));
        var error = assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> card.createChallenge("a", "not a URI", "state", "nonce", null, null, "openid"));
        assertEquals(400, error.getStatusCode().value());
        verifyNoInteractions(store, challengeGenerator);
    }

    @Test
    void cardChallengeFreezesRequestedScopeAndPkce() {
        ChallengeNonce nonce = mock(ChallengeNonce.class);
        when(nonce.getBase64EncodedNonce()).thenReturn("challenge");
        when(challengeGenerator.generateAndStoreNonce()).thenReturn(nonce);
        card.createChallenge("a", CALLBACK, "state", "nonce", PKCE.getCodeChallenge(), "plain", "openid");
        var saved = ArgumentCaptor.forClass(IdCardSession.class);
        verify(store).storeIdCardSession(anyString(), saved.capture());
        assertEquals(CONTEXT, saved.getValue().getAuthorizationContext());
        assertEquals(PKCE.getCodeChallenge(), saved.getValue().getPkceData().getCodeChallenge());
    }

    @Test
    void smartStartFreezesRequestedScopeAndPkce() {
        smart.startSmartId("EE", "40404040009", PKCE.getCodeChallenge(), "plain", "a", CALLBACK, "state", "nonce", "openid");
        var saved = ArgumentCaptor.forClass(SmartIdSession.class);
        verify(store).storeSmartIdSession(anyString(), saved.capture());
        assertEquals(CONTEXT, saved.getValue().getAuthorizationContext());
        assertEquals(PKCE.getCodeChallenge(), saved.getValue().getPkceData().getCodeChallenge());
    }

    @Test
    void mobileStartFreezesRequestedScopeAndPkce() {
        when(midClient.getMobileIdConnector().authenticate(any()).getSessionID()).thenReturn("started");
        mobile.startMobileId("40404040009", "55555555", "+372", "a", CALLBACK,
                PKCE.getCodeChallenge(), "plain", "state", "nonce", "openid");
        var saved = ArgumentCaptor.forClass(MobileIdSession.class);
        verify(store).storeMobileIdSession(eq("started"), saved.capture());
        assertEquals(CONTEXT, saved.getValue().getAuthorizationContext());
        assertEquals(PKCE.getCodeChallenge(), saved.getValue().getPkceData().getCodeChallenge());
    }

    private void assertSingleBoundGrant() {
        var saved = ArgumentCaptor.forClass(AuthorizationGrant.class);
        verify(store).storeAuthorizationGrant(anyString(), saved.capture());
        AuthorizationGrant grant = saved.getValue();
        assertEquals("a", grant.clientId());
        assertEquals(CALLBACK, grant.redirectUri());
        assertEquals("nonce", grant.user().getNonce());
        assertEquals("openid", grant.scope());
        assertEquals(PKCE.getCodeChallenge(), grant.pkceData().getCodeChallenge());
    }

    @Test
    void cardSessionCannotMintASecondGrantEvenWithStaleRead() {
        try (var data = mockStatic(CertificateData.class)) {
            data.when(() -> CertificateData.getSubjectCountryCode(certificate)).thenReturn(Optional.of("EE"));
            data.when(() -> CertificateData.getSubjectIdCode(certificate)).thenReturn(Optional.of("PNOEE-40404040009"));
            data.when(() -> CertificateData.getSubjectGivenName(certificate)).thenReturn(Optional.of("Given"));
            data.when(() -> CertificateData.getSubjectSurname(certificate)).thenReturn(Optional.of("Surname"));
            assertNotNull(card.login(body(), "a", CALLBACK, "state", "nonce", "session", "openid").redirectUrl);
            assertNull(card.login(body(), "a", CALLBACK, "state", "nonce", "session", "openid").redirectUrl);
            assertSingleBoundGrant();
        }
    }

    @Test
    void cardSignatureCannotMoveToAnotherSessionWithoutPkce() throws Exception {
        IdCardSession other = new IdCardSession(false, "challenge-b");
        other.setAuthorizationContext(CONTEXT);
        when(store.getIdCardSession("other-session")).thenReturn(other);
        when(cardValidator.validate(any(), eq("challenge-b"))).thenThrow(new IllegalArgumentException("Signature challenge mismatch"));
        assertNull(card.login(body(), "a", CALLBACK, "state", "nonce", "other-session", "openid").redirectUrl);
        verify(cardValidator).validate(any(), eq("challenge-b"));
        verify(store, never()).consumeIdCardSession(anyString());
        verify(store, never()).storeAuthorizationGrant(anyString(), any());
    }

    @Test
    void mobileSessionCannotMintASecondGrantEvenWithStaleRead() {
        MidAuthentication auth = mock(MidAuthentication.class);
        when(midClient.createMobileIdAuthentication(any(MidSessionStatus.class), any())).thenReturn(auth);
        MidAuthenticationResult result = mock(MidAuthenticationResult.class);
        when(midValidator.validate(auth)).thenReturn(result);
        when(result.isValid()).thenReturn(true);
        MidAuthenticationIdentity identity = mock(MidAuthenticationIdentity.class);
        when(result.getAuthenticationIdentity()).thenReturn(identity);
        when(identity.getIdentityCode()).thenReturn("40404040009");
        when(identity.getCountry()).thenReturn("EE");
        assertNotNull(mobile.checkMobileId("session", "a", CALLBACK, "code", "openid", "state", "nonce").redirectUrl);
        assertNull(mobile.checkMobileId("session", "a", CALLBACK, "code", "openid", "state", "nonce").redirectUrl);
        assertSingleBoundGrant();
    }

    @Test
    void smartSessionCannotMintASecondGrantEvenWithStaleRead() {
        AuthenticationIdentity identity = mock(AuthenticationIdentity.class);
        when(smartValidator.validate(any())).thenReturn(identity);
        when(identity.getAuthCertificate()).thenReturn(certificate);
        when(identity.getDateOfBirth()).thenReturn(Optional.of(LocalDate.of(2004, 4, 4)));
        assertNotNull(smart.checkSmartId("session", "a", CALLBACK, "code", "openid", "state", "nonce").redirectUrl);
        assertNull(smart.checkSmartId("session", "a", CALLBACK, "code", "openid", "state", "nonce").redirectUrl);
        assertSingleBoundGrant();
    }
}
