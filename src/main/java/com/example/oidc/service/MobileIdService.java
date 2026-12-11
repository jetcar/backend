package com.example.oidc.service;

import com.example.oidc.dto.MobileIdCheckResponse;
import com.example.oidc.dto.MobileIdSession;
import com.example.oidc.dto.MobileIdStartResponse;
import com.example.oidc.dto.PkceData;
import com.example.oidc.storage.OidcClient;
import com.example.oidc.storage.OidcClientRegistry;
import com.example.oidc.storage.IOidcSessionStore;
import com.example.oidc.storage.UserInfo;
import com.example.oidc.storage.AuthorizationGrant;
import com.example.oidc.storage.AuthorizationContext;
import com.example.oidc.util.OidcRedirects;
import com.example.oidc.util.PersonalCodeHelper;
import com.example.oidc.util.RandomCodeGenerator;
import ee.sk.mid.MidAuthenticationHashToSign;
import ee.sk.mid.MidAuthenticationIdentity;
import ee.sk.mid.MidAuthenticationResponseValidator;
import ee.sk.mid.MidAuthenticationResult;
import ee.sk.mid.MidClient;
import ee.sk.mid.MidHashType;
import ee.sk.mid.rest.dao.MidSessionStatus;
import ee.sk.mid.MidAuthentication;
import ee.sk.mid.rest.dao.request.MidAuthenticationRequest;
import ee.sk.mid.rest.dao.response.MidAuthenticationResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;

@Service
public class MobileIdService implements IMobileIdService {

    private static final Logger log = LoggerFactory.getLogger(MobileIdService.class);

    private final MidClient midClient;
    private final IOidcSessionStore oidcSessionStore;
    private final OidcClientRegistry clientRegistry;
    private final MidAuthenticationResponseValidator authenticationResponseValidator;

    @Autowired
    public MobileIdService(
            MidClient midClient,
            IOidcSessionStore oidcSessionStore,
            OidcClientRegistry clientRegistry,
            @Qualifier("midAuthenticationResponseValidator") MidAuthenticationResponseValidator authenticationResponseValidator) {
        this.midClient = midClient;
        this.oidcSessionStore = oidcSessionStore;
        this.clientRegistry = clientRegistry;
        this.authenticationResponseValidator = authenticationResponseValidator;
    }

    @Override
    public MobileIdStartResponse startMobileId(String personalCode, String phoneNumber, String countryCode,
            String clientId,
            String redirectUri,
            String codeChallenge,
            String codeChallengeMethod,
            String state, String nonce, String scope) {
        AuthorizationContext context = AuthorizationContext.create(clientRegistry, clientId, redirectUri, state, nonce, scope);
        OidcClient client = clientRegistry.isValidClient(clientId, redirectUri);
        if (client == null) {
            MobileIdStartResponse errorResponse = new MobileIdStartResponse();
            errorResponse.sessionId = null;
            errorResponse.code = null;
            return errorResponse;
        }
        // Add country code to phone number if not present
        String fullPhoneNumber = phoneNumber;
        if (countryCode != null && !phoneNumber.startsWith(countryCode)) {
            // Remove any leading country code
            for (String code : new String[] { "+372", "+371", "+370" }) {
                if (fullPhoneNumber.startsWith(code)) {
                    fullPhoneNumber = fullPhoneNumber.substring(code.length());
                    break;
                }
            }
            fullPhoneNumber = countryCode + fullPhoneNumber.replaceFirst("^\\+", "");
        }

        MidAuthenticationHashToSign authenticationHash = MidAuthenticationHashToSign.generateRandomHashOfDefaultType();
        String verificationCode = authenticationHash.calculateVerificationCode();

        MidAuthenticationRequest request = MidAuthenticationRequest.newBuilder()
                .withPhoneNumber(fullPhoneNumber)
                .withNationalIdentityNumber(personalCode)
                .withHashToSign(authenticationHash)
                .withLanguage(ee.sk.mid.MidLanguage.ENG)
                .build();

        MidAuthenticationResponse response = midClient.getMobileIdConnector().authenticate(request);

        String sessionId = response.getSessionID();
        log.info("Authentication session ID: " + sessionId);

        MobileIdSession session = new MobileIdSession(false, personalCode, fullPhoneNumber,
                authenticationHash.getHashInBase64());
        session.setAuthorizationContext(context);

        // Store PKCE data in session if provided
        if (codeChallenge != null && !codeChallenge.isEmpty()) {
            PkceData pkceData = new PkceData(codeChallenge,
                    codeChallengeMethod != null ? codeChallengeMethod : "plain");
            session.setPkceData(pkceData);
        }

        oidcSessionStore.storeMobileIdSession(sessionId, session);

        MobileIdStartResponse responseBody = new MobileIdStartResponse();
        responseBody.sessionId = sessionId;
        responseBody.code = verificationCode;
        return responseBody;
    }

    @Override
    public MobileIdCheckResponse checkMobileId(String sessionId, String clientId, String redirectUri,
            String responseType,
            String scope, String state, String nonce) {
        MobileIdSession session = oidcSessionStore.getMobileIdSession(sessionId);
        MobileIdCheckResponse response = new MobileIdCheckResponse();
        response.sessionId = sessionId;

        AuthorizationContext context = session == null ? null : session.getAuthorizationContext();
        if (context == null || !context.matches(clientId, redirectUri, state, nonce, scope)
                || !"code".equals(responseType)) {
            response.error = "Invalid or expired authorization context";
            return response;
        }

        boolean complete = false;
        OidcClient client = clientRegistry.isValidClient(clientId, redirectUri);
        boolean validClient = client != null;
        boolean authorized = false;
        String error = null;
        MidAuthenticationResult authenticationResult = null;
        MidAuthentication authentication = null;

        if (!validClient) {
            response.complete = complete;
            response.validClient = false;
            response.authorized = authorized;
            response.error = "Invalid client";
            return response;
        }

        if (session != null) {
            try {
                MidSessionStatus sessionStatus = midClient.getSessionStatusPoller()
                        .fetchFinalSessionStatus(sessionId, "/authentication/session/{sessionId}");

                MidAuthenticationHashToSign authenticationHashToSign = MidAuthenticationHashToSign.newBuilder()
                        .withHashType(MidHashType.SHA256)
                        .withHashInBase64(session.getAuthenticationHash())
                        .build();

                authentication = midClient.createMobileIdAuthentication(sessionStatus,
                        authenticationHashToSign);

                // Use injected singleton validator
                authenticationResult = authenticationResponseValidator.validate(authentication);

                if (authenticationResult.isValid()) {
                    complete = true;
                    authorized = true;
                } else {
                    error = String.valueOf(authenticationResult.getErrors());
                    log.error("MobileId authentication errors for sessionId {}: {}", sessionId,
                            authenticationResult.getErrors());
                }
            } catch (Exception e) {
                error = e.getMessage();
                log.error("Error polling MobileId status for sessionId {}: {}", sessionId, e.getMessage());
            }
        } else {
            error = "Session not found";
        }

        response.complete = complete;
        response.validClient = validClient;
        response.authorized = authorized;
        if (error != null) {
            response.error = error;
        }

        if (authorized && validClient && session != null && client != null && authenticationResult != null) {
            MobileIdSession claimedSession = oidcSessionStore.consumeMobileIdSession(sessionId);
            if (claimedSession == null || !context.equals(claimedSession.getAuthorizationContext())
                    || !session.getAuthenticationHash().equals(claimedSession.getAuthenticationHash())) {
                response.authorized = false;
                response.error = "Session not found or already completed";
                return response;
            }
            MidAuthenticationIdentity identityUser = authenticationResult.getAuthenticationIdentity();
            String code = RandomCodeGenerator.generateRandomCode();
            UserInfo user = new UserInfo(
                    identityUser.getIdentityCode(),
                    identityUser.getGivenName(),
                    identityUser.getSurName(),
                    identityUser.getCountry(),
                    PersonalCodeHelper.getDateOfBirth(identityUser.getIdentityCode()),
                    session.getPhoneNumber(),
                    context.nonce());

            // Add base64-encoded certificate to userinfo
            if (authentication.getCertificate() != null) {
                try {
                    String certBase64 = java.util.Base64.getEncoder()
                            .encodeToString(authentication.getCertificate().getEncoded());
                    user.setCert(certBase64);
                } catch (Exception e) {
                    log.error("Failed to encode certificate for sessionId {}: {}", sessionId, e.getMessage());
                }
            }

            oidcSessionStore.storeAuthorizationGrant(code,
                    new AuthorizationGrant(user, context.clientId(), context.redirectUri(), context.scope(), claimedSession.getPkceData()));
            response.redirectUrl = OidcRedirects.authorizationResponse(context.redirectUri(), code, context.state());
        }
        return response;
    }
}
