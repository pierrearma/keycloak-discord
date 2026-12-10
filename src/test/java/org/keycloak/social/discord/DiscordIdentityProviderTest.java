package org.keycloak.social.discord;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.http.simple.SimpleHttpRequest;
import org.keycloak.http.simple.SimpleHttpResponse;
import org.keycloak.models.KeycloakSession;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class DiscordIdentityProviderTest {

    private DiscordIdentityProvider provider;
    private ObjectMapper mapper;

    @Mock
    private KeycloakSession session;

    @Mock
    private DiscordIdentityProviderConfig config;

    @BeforeEach
    void setUp() {
        when(config.getAlias()).thenReturn("discord");
        when(config.isEnabled()).thenReturn(true);
        provider = new DiscordIdentityProvider(session, config);
        mapper = new ObjectMapper();
    }

    @Test
    void testExtractIdentity_UsernameAndVerifiedEmail() throws Exception {
        String json = """
                {
                  "id": "80351110224678912",
                  "username": "nelly",
                  "discriminator": "0",
                  "email": "nelly@discord.com",
                  "verified": true
                }
                """;
        BrokeredIdentityContext user = provider.extractIdentityFromProfile(null, mapper.readTree(json));
        assertEquals("80351110224678912", user.getId());
        assertEquals("nelly (80351110224678912)", user.getUsername());
        assertEquals("nelly@discord.com", user.getEmail());
        assertNull(user.getUserAttribute("picture"));
    }

    @Test
    void testExtractIdentity_EmailNotVerified_ShouldThrow() throws Exception {
        String json = """
                {
                  "id": "80351110224678912",
                  "username": "nelly",
                  "email": "nelly@discord.com",
                  "verified": false
                }
                """;
        JsonNode profile = mapper.readTree(json);
        assertThrows(IdentityBrokerException.class,
                () -> provider.extractIdentityFromProfile(null, profile));
    }

    @Test
    void testExtractIdentity_EmailWithoutVerifiedField_ShouldThrow() throws Exception {
        String json = """
                {
                  "id": "80351110224678912",
                  "username": "nelly",
                  "email": "nelly@discord.com"
                }
                """;
        JsonNode profile = mapper.readTree(json);
        assertThrows(IdentityBrokerException.class,
                () -> provider.extractIdentityFromProfile(null, profile));
    }

    @Test
    void testExtractIdentity_NoEmail_ShouldSucceed() throws Exception {
        String json = """
                {
                  "id": "80351110224678912",
                  "username": "nelly"
                }
                """;
        BrokeredIdentityContext user = provider.extractIdentityFromProfile(null, mapper.readTree(json));
        assertEquals("nelly (80351110224678912)", user.getUsername());
        assertNull(user.getEmail());
    }

    @Test
    void testExtractIdentity_StaticAvatar() throws Exception {
        String json = """
                {
                  "id": "80351110224678912",
                  "username": "nelly",
                  "avatar": "8342729096ea3675442027381ff50dfe",
                  "email": "nelly@discord.com",
                  "verified": true
                }
                """;
        BrokeredIdentityContext user = provider.extractIdentityFromProfile(null, mapper.readTree(json));
        assertEquals(
                "https://cdn.discordapp.com/avatars/80351110224678912/8342729096ea3675442027381ff50dfe.png?size=256",
                user.getUserAttribute("picture")
        );
    }

    @Test
    void testExtractIdentity_AnimatedAvatar() throws Exception {
        String json = """
                {
                  "id": "80351110224678912",
                  "username": "nelly",
                  "avatar": "a_8342729096ea3675442027381ff50dfe",
                  "email": "nelly@discord.com",
                  "verified": true
                }
                """;
        BrokeredIdentityContext user = provider.extractIdentityFromProfile(null, mapper.readTree(json));
        assertEquals(
                "https://cdn.discordapp.com/avatars/80351110224678912/a_8342729096ea3675442027381ff50dfe.gif?size=256",
                user.getUserAttribute("picture")
        );
    }

    @Test
    void testExtractIdentity_InvalidAvatarHash_Ignored() throws Exception {
        String json = """
                {
                  "id": "80351110224678912",
                  "username": "nelly",
                  "avatar": "../bad-hash",
                  "email": "nelly@discord.com",
                  "verified": true
                }
                """;
        BrokeredIdentityContext user = provider.extractIdentityFromProfile(null, mapper.readTree(json));
        assertNull(user.getUserAttribute("picture"));
    }

    @Test
    void testDefaultScopes() {
        assertEquals("identify email", provider.getDefaultScopes());

        when(config.hasAllowedGuilds()).thenReturn(true);
        assertEquals("identify email guilds", provider.getDefaultScopes());

        when(config.hasMappedRoles()).thenReturn(true);
        assertEquals("identify email guilds", provider.getDefaultScopes());
    }

    @Test
    void testFetchGuilds_FollowsPagination() throws Exception {
        ArrayNode fullPage = mapper.createArrayNode();
        for (int i = 1; i <= 200; i++) {
            fullPage.addObject().put("id", String.valueOf(i));
        }
        ArrayNode lastPage = mapper.createArrayNode();
        lastPage.addObject().put("id", "201");

        SimpleHttp simpleHttpInstance = mock(SimpleHttp.class);
        SimpleHttpRequest request = mock(SimpleHttpRequest.class);
        when(simpleHttpInstance.doGet(DiscordIdentityProvider.GROUP_URL)).thenReturn(request);
        when(request.header(anyString(), anyString())).thenReturn(request);
        when(request.param(anyString(), anyString())).thenReturn(request);
        when(request.asJson()).thenReturn(fullPage, lastPage);

        try (MockedStatic<SimpleHttp> simpleHttp = mockStatic(SimpleHttp.class)) {
            simpleHttp.when(() -> SimpleHttp.create(session)).thenReturn(simpleHttpInstance);

            List<JsonNode> guilds = DiscordIdentityProvider.fetchGuilds(session, "Bearer user-token");

            assertEquals(201, guilds.size());
            verify(request, times(2)).header("Authorization", "Bearer user-token");
            verify(request).param("after", "0");
            verify(request).param("after", "200");
        }
    }

    @Test
    void testDoGetFederatedIdentity_MapsRolesViaBotToken() throws Exception {
        JsonNode profile = mapper.readTree("""
                {
                  "id": "80351110224678912",
                  "username": "nelly",
                  "email": "nelly@discord.com",
                  "verified": true
                }
                """);
        JsonNode memberInGuild1 = mapper.readTree("""
                {
                  "joined_at": "2024-01-01T00:00:00.000000+00:00",
                  "roles": ["222", "999"]
                }
                """);

        HashMap<String, String> guild1Roles = new HashMap<>();
        guild1Roles.put("222", "Admin");
        HashMap<String, String> guild2Roles = new HashMap<>();
        guild2Roles.put("555", "VIP");

        when(config.hasAllowedGuilds()).thenReturn(false);
        when(config.hasMappedRoles()).thenReturn(true);
        when(config.hasBotToken()).thenReturn(true);
        when(config.getBotToken()).thenReturn("secret-bot-token");
        when(config.getMappedRolesAsMap()).thenReturn(Map.of("111", guild1Roles, "444", guild2Roles));

        SimpleHttp simpleHttpInstance = mock(SimpleHttp.class);
        SimpleHttpRequest profileReq = mock(SimpleHttpRequest.class);
        SimpleHttpRequest guild1Req = mock(SimpleHttpRequest.class);
        SimpleHttpRequest guild2Req = mock(SimpleHttpRequest.class);
        SimpleHttpResponse guild1Resp = mock(SimpleHttpResponse.class);
        SimpleHttpResponse guild2Resp = mock(SimpleHttpResponse.class);

        when(simpleHttpInstance.doGet(DiscordIdentityProvider.PROFILE_URL)).thenReturn(profileReq);
        when(profileReq.header("Authorization", "Bearer access-token")).thenReturn(profileReq);
        when(profileReq.asJson()).thenReturn(profile);

        when(simpleHttpInstance.doGet("https://discord.com/api/v10/guilds/111/members/80351110224678912"))
                .thenReturn(guild1Req);
        when(guild1Req.header("Authorization", "Bot secret-bot-token")).thenReturn(guild1Req);
        when(guild1Req.acceptJson()).thenReturn(guild1Req);
        when(guild1Req.asResponse()).thenReturn(guild1Resp);
        when(guild1Resp.getStatus()).thenReturn(200);
        when(guild1Resp.asJson()).thenReturn(memberInGuild1);

        when(simpleHttpInstance.doGet("https://discord.com/api/v10/guilds/444/members/80351110224678912"))
                .thenReturn(guild2Req);
        when(guild2Req.header("Authorization", "Bot secret-bot-token")).thenReturn(guild2Req);
        when(guild2Req.acceptJson()).thenReturn(guild2Req);
        when(guild2Req.asResponse()).thenReturn(guild2Resp);
        when(guild2Resp.getStatus()).thenReturn(404);

        try (MockedStatic<SimpleHttp> simpleHttp = mockStatic(SimpleHttp.class)) {
            simpleHttp.when(() -> SimpleHttp.create(session)).thenReturn(simpleHttpInstance);

            BrokeredIdentityContext user = provider.doGetFederatedIdentity("access-token");
            JsonNode storedProfile = (JsonNode) user.getContextData().get(OIDCIdentityProvider.USER_INFO);
            JsonNode groups = storedProfile.get("discord-groups");

            assertNotNull(groups);
            assertEquals(1, groups.size());
            assertEquals("Admin", groups.get(0).asText());
        }
    }

    @Test
    void testDoGetFederatedIdentity_FiltersBotCallsUsingAllowedGuilds() throws Exception {
        JsonNode profile = mapper.readTree("""
                {
                  "id": "80351110224678912",
                  "username": "nelly",
                  "email": "nelly@discord.com",
                  "verified": true
                }
                """);
        JsonNode userGuilds = mapper.readTree("""
                [
                  { "id": "111", "name": "Guild 1" }
                ]
                """);
        JsonNode memberInGuild1 = mapper.readTree("""
                {
                  "joined_at": "2024-01-01T00:00:00.000000+00:00",
                  "roles": ["222"]
                }
                """);

        HashMap<String, String> guild1Roles = new HashMap<>();
        guild1Roles.put("222", "Admin");
        HashMap<String, String> guild2Roles = new HashMap<>();
        guild2Roles.put("555", "VIP");

        when(config.hasAllowedGuilds()).thenReturn(true);
        when(config.getAllowedGuildsAsSet()).thenReturn(Set.of("111", "444"));
        when(config.hasMappedRoles()).thenReturn(true);
        when(config.hasBotToken()).thenReturn(true);
        when(config.getBotToken()).thenReturn("secret-bot-token");
        when(config.getMappedRolesAsMap()).thenReturn(Map.of("111", guild1Roles, "444", guild2Roles));

        SimpleHttp simpleHttpInstance = mock(SimpleHttp.class);
        SimpleHttpRequest profileReq = mock(SimpleHttpRequest.class);
        SimpleHttpRequest guildsReq = mock(SimpleHttpRequest.class);
        SimpleHttpRequest guild1Req = mock(SimpleHttpRequest.class);
        SimpleHttpResponse guild1Resp = mock(SimpleHttpResponse.class);

        when(simpleHttpInstance.doGet(DiscordIdentityProvider.PROFILE_URL)).thenReturn(profileReq);
        when(profileReq.header("Authorization", "Bearer access-token")).thenReturn(profileReq);
        when(profileReq.asJson()).thenReturn(profile);

        when(simpleHttpInstance.doGet(DiscordIdentityProvider.GROUP_URL)).thenReturn(guildsReq);
        when(guildsReq.header("Authorization", "Bearer access-token")).thenReturn(guildsReq);
        when(guildsReq.param(anyString(), anyString())).thenReturn(guildsReq);
        when(guildsReq.asJson()).thenReturn(userGuilds);

        when(simpleHttpInstance.doGet("https://discord.com/api/v10/guilds/111/members/80351110224678912"))
                .thenReturn(guild1Req);
        when(guild1Req.header("Authorization", "Bot secret-bot-token")).thenReturn(guild1Req);
        when(guild1Req.acceptJson()).thenReturn(guild1Req);
        when(guild1Req.asResponse()).thenReturn(guild1Resp);
        when(guild1Resp.getStatus()).thenReturn(200);
        when(guild1Resp.asJson()).thenReturn(memberInGuild1);

        try (MockedStatic<SimpleHttp> simpleHttp = mockStatic(SimpleHttp.class)) {
            simpleHttp.when(() -> SimpleHttp.create(session)).thenReturn(simpleHttpInstance);

            BrokeredIdentityContext user = provider.doGetFederatedIdentity("access-token");
            JsonNode storedProfile = (JsonNode) user.getContextData().get(OIDCIdentityProvider.USER_INFO);
            JsonNode groups = storedProfile.get("discord-groups");

            assertNotNull(groups);
            assertEquals(1, groups.size());
            assertEquals("Admin", groups.get(0).asText());
            verify(simpleHttpInstance, never())
                    .doGet("https://discord.com/api/v10/guilds/444/members/80351110224678912");
        }
    }

    @Test
    void testDoGetFederatedIdentity_RetriesOnceOnRateLimit429() throws Exception {
        JsonNode profile = mapper.readTree("""
                {
                  "id": "80351110224678912",
                  "username": "nelly",
                  "email": "nelly@discord.com",
                  "verified": true
                }
                """);
        JsonNode memberInGuild1 = mapper.readTree("""
                {
                  "joined_at": "2024-01-01T00:00:00.000000+00:00",
                  "roles": ["222"]
                }
                """);

        HashMap<String, String> guild1Roles = new HashMap<>();
        guild1Roles.put("222", "Admin");

        when(config.hasAllowedGuilds()).thenReturn(false);
        when(config.hasMappedRoles()).thenReturn(true);
        when(config.hasBotToken()).thenReturn(true);
        when(config.getBotToken()).thenReturn("secret-bot-token");
        when(config.getMappedRolesAsMap()).thenReturn(Map.of("111", guild1Roles));

        SimpleHttp simpleHttpInstance = mock(SimpleHttp.class);
        SimpleHttpRequest profileReq = mock(SimpleHttpRequest.class);
        SimpleHttpRequest guild1Req = mock(SimpleHttpRequest.class);
        SimpleHttpResponse rateLimitedResp = mock(SimpleHttpResponse.class);
        SimpleHttpResponse okResp = mock(SimpleHttpResponse.class);

        when(simpleHttpInstance.doGet(DiscordIdentityProvider.PROFILE_URL)).thenReturn(profileReq);
        when(profileReq.header("Authorization", "Bearer access-token")).thenReturn(profileReq);
        when(profileReq.asJson()).thenReturn(profile);

        when(simpleHttpInstance.doGet("https://discord.com/api/v10/guilds/111/members/80351110224678912"))
                .thenReturn(guild1Req);
        when(guild1Req.header("Authorization", "Bot secret-bot-token")).thenReturn(guild1Req);
        when(guild1Req.acceptJson()).thenReturn(guild1Req);
        when(guild1Req.asResponse()).thenReturn(rateLimitedResp, okResp);

        when(rateLimitedResp.getStatus()).thenReturn(429);
        when(rateLimitedResp.getFirstHeader("Retry-After")).thenReturn("0");

        when(okResp.getStatus()).thenReturn(200);
        when(okResp.asJson()).thenReturn(memberInGuild1);

        try (MockedStatic<SimpleHttp> simpleHttp = mockStatic(SimpleHttp.class)) {
            simpleHttp.when(() -> SimpleHttp.create(session)).thenReturn(simpleHttpInstance);

            BrokeredIdentityContext user = provider.doGetFederatedIdentity("access-token");
            JsonNode storedProfile = (JsonNode) user.getContextData().get(OIDCIdentityProvider.USER_INFO);
            JsonNode groups = storedProfile.get("discord-groups");

            assertNotNull(groups);
            assertEquals(1, groups.size());
            assertEquals("Admin", groups.get(0).asText());
            verify(guild1Req, times(2)).asResponse();
        }
    }
}
