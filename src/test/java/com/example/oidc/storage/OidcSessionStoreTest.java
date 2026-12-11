package com.example.oidc.storage;

import com.example.oidc.dto.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.function.Supplier;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

class OidcSessionStoreTest {
    @Test
    void eachSessionTypeCanBeClaimedOnceAcrossConcurrentCompletions() throws Exception {
        IRedisClient redis = mock(IRedisClient.class);
        var values = new ConcurrentHashMap<String, String>();
        when(redis.getAndDelete(anyString())).thenAnswer(call -> values.remove(call.getArgument(0)));
        OidcSessionStore store = new OidcSessionStore(redis);
        ObjectMapper mapper = new ObjectMapper();
        AuthorizationContext context = new AuthorizationContext("a", "https://a.test/cb", "state", "nonce", "openid");
        IdCardSession card = new IdCardSession(false, "challenge");
        card.setAuthorizationContext(context);
        MobileIdSession mobile = new MobileIdSession(false, "identity", "phone", "hash");
        mobile.setAuthorizationContext(context);
        SmartIdSession smart = new SmartIdSession(false, "EE", "identity", "hash");
        smart.setAuthorizationContext(context);
        values.put("idcard-session:session", mapper.writeValueAsString(card));
        values.put("mobileid:session:session", mapper.writeValueAsString(mobile));
        values.put("smartid:session:session", mapper.writeValueAsString(smart));

        assertSingleWinner(() -> store.consumeIdCardSession("session"));
        assertSingleWinner(() -> store.consumeMobileIdSession("session"));
        assertSingleWinner(() -> store.consumeSmartIdSession("session"));
        assertTrue(values.isEmpty());
        verify(redis, never()).getValue(anyString());
    }

    private void assertSingleWinner(Supplier<Object> consume) throws Exception {
        try (var executor = Executors.newFixedThreadPool(8)) {
            var requests = IntStream.range(0, 16).<java.util.concurrent.Callable<Object>>mapToObj(index -> consume::get).toList();
            int successes = 0;
            for (var result : executor.invokeAll(requests)) {
                if (result.get() != null) successes++;
            }
            assertEquals(1, successes);
        }
    }
}
