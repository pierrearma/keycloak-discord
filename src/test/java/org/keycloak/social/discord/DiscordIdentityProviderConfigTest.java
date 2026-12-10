package org.keycloak.social.discord;

import org.junit.jupiter.api.Test;
import org.keycloak.models.IdentityProviderModel;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class DiscordIdentityProviderConfigTest {

    @Test
    void given_noAllowedGuilds_expect_emptySet() {
        DiscordIdentityProviderConfig config = new DiscordIdentityProviderConfig(new IdentityProviderModel());

        assertFalse(config.hasAllowedGuilds());
        assertTrue(config.getAllowedGuildsAsSet().isEmpty());

        config.setAllowedGuilds("   ");
        assertFalse(config.hasAllowedGuilds());
        assertTrue(config.getAllowedGuildsAsSet().isEmpty());
    }

    @Test
    void given_allowedGuildsWithSpacesAndEmptyEntries_expect_trimmedSet() {
        DiscordIdentityProviderConfig config = new DiscordIdentityProviderConfig(new IdentityProviderModel());
        config.setAllowedGuilds(" 111111111111111111 , , 222222222222222222 , ");

        assertTrue(config.hasAllowedGuilds());
        assertEquals(Set.of("111111111111111111", "222222222222222222"), config.getAllowedGuildsAsSet());
    }

    @Test
    void given_promptNoneConfig_expect_booleanParsing() {
        DiscordIdentityProviderConfig config = new DiscordIdentityProviderConfig(new IdentityProviderModel());
        assertFalse(config.isPromptNone());

        config.getConfig().put("promptNone", "false");
        assertFalse(config.isPromptNone());

        config.getConfig().put("promptNone", "true");
        assertTrue(config.isPromptNone());
    }

    @Test
    void given_botToken_expect_hasBotToken() {
        DiscordIdentityProviderConfig config = new DiscordIdentityProviderConfig(new IdentityProviderModel());
        assertFalse(config.hasBotToken());

        config.setBotToken("   ");
        assertFalse(config.hasBotToken());

        config.setBotToken("my-secret-bot-token");
        assertTrue(config.hasBotToken());
        assertEquals("my-secret-bot-token", config.getBotToken());
    }

    @Test
    void given_legacyCommaSeparatedMappedRoles_expect_parsedCorrectly() {
        DiscordIdentityProviderConfig config = new DiscordIdentityProviderConfig(new IdentityProviderModel());
        config.setMappedRoles("111:222:Admin, 111:333:Mod, 444:555:VIP");

        assertTrue(config.hasMappedRoles());
        Map<String, HashMap<String, String>> result = config.getMappedRolesAsMap();

        assertEquals(2, result.size());
        assertEquals("Admin", result.get("111").get("222"));
        assertEquals("Mod", result.get("111").get("333"));
        assertEquals("VIP", result.get("444").get("555"));
    }

    @Test
    void given_multilineMappedRolesWithComments_expect_parsedCorrectly() {
        DiscordIdentityProviderConfig config = new DiscordIdentityProviderConfig(new IdentityProviderModel());
        config.setMappedRoles("""
                # Staff roles
                111:222:Admin
                111:333:Mod

                # Mixed line with commas and spaces
                444:555:VIP, 444:666:Member
                # Malformed entries ignored
                invalid-entry
                111::EmptyRole
                :222:EmptyGuild
                111:222:
                """);

        Map<String, HashMap<String, String>> result = config.getMappedRolesAsMap();

        assertEquals(2, result.size());
        assertEquals(Map.of("222", "Admin", "333", "Mod"), result.get("111"));
        assertEquals(Map.of("555", "VIP", "666", "Member"), result.get("444"));
    }
}
