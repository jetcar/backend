package com.example.oidc.storage;

import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class RedisClientTest {
    @Test
    @SuppressWarnings("unchecked")
    void consumesUsingOneAtomicRedisOperation() {
        StringRedisTemplate template = mock(StringRedisTemplate.class);
        ValueOperations<String, String> values = mock(ValueOperations.class);
        when(template.opsForValue()).thenReturn(values);
        when(values.getAndDelete("grant")).thenReturn("data", (String) null);
        RedisClient client = new RedisClient(template);
        assertEquals("data", client.getAndDelete("grant"));
        assertNull(client.getAndDelete("grant"));
        verify(values, times(2)).getAndDelete("grant");
        verify(values, never()).get(anyString());
        verify(template, never()).delete(anyString());
    }
}
