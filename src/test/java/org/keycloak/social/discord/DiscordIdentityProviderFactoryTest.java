package org.keycloak.social.discord;

import org.junit.jupiter.api.Test;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class DiscordIdentityProviderFactoryTest {

    private final DiscordIdentityProviderFactory factory = new DiscordIdentityProviderFactory();

    @Test
    void testFactoryMetadata() {
        assertEquals("discord", factory.getId());
        assertEquals("Discord", factory.getName());
        assertNotNull(factory.createConfig());
    }

    @Test
    void testConfigProperties() {
        List<ProviderConfigProperty> properties = factory.getConfigProperties();
        Map<String, ProviderConfigProperty> byName = properties.stream()
                .collect(Collectors.toMap(ProviderConfigProperty::getName, Function.identity(), (a, b) -> a));

        assertFalse(byName.containsKey("acceptsPromptNoneForwardFromClient"));

        assertTrue(byName.containsKey("allowedGuilds"));
        assertEquals(ProviderConfigProperty.STRING_TYPE, byName.get("allowedGuilds").getType());

        assertTrue(byName.containsKey("mappedRoles"));
        assertEquals(ProviderConfigProperty.STRING_TYPE, byName.get("mappedRoles").getType());

        assertTrue(byName.containsKey("promptNone"));
        assertEquals(ProviderConfigProperty.BOOLEAN_TYPE, byName.get("promptNone").getType());
        assertEquals(Boolean.FALSE, byName.get("promptNone").getDefaultValue());

        assertTrue(byName.containsKey("botToken"));
        assertEquals(ProviderConfigProperty.PASSWORD, byName.get("botToken").getType());
        assertTrue(byName.get("botToken").isSecret());
    }
}
