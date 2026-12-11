package com.example.oidc.storage;

import com.example.oidc.dto.PkceData;

/** All authorization-code security context is stored and consumed together. */
public record AuthorizationGrant(UserInfo user, String clientId, String redirectUri,
        String scope, PkceData pkceData) {
}
