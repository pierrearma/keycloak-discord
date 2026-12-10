package org.keycloak.social.discord.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.RuntimeDelegate;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.http.simple.SimpleHttpRequest;
import org.keycloak.http.simple.SimpleHttpResponse;
import org.keycloak.models.GroupModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.IdentityProviderStorageProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.GroupPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.RealmPermissionEvaluator;
import org.keycloak.social.discord.DiscordIdentityProvider;
import org.keycloak.social.discord.DiscordIdentityProviderFactory;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class DiscordAdminResourceTest {

    @Mock
    private KeycloakSession session;

    @Mock
    private RealmModel realm;

    @Mock
    private AdminPermissionEvaluator auth;

    @Mock
    private RealmPermissionEvaluator realmAuth;

    @Mock
    private GroupPermissionEvaluator groupAuth;

    @Mock
    private IdentityProviderStorageProvider idpStorage;

    private DiscordAdminResource resource;
    private IdentityProviderModel discordModel;
    private final ObjectMapper mapper = new ObjectMapper();

    @BeforeAll
    static void initJaxRsRuntimeDelegate() {
        RuntimeDelegate delegate = mock(RuntimeDelegate.class);
        when(delegate.createResponseBuilder()).thenAnswer(invocation -> {
            Response.ResponseBuilder builder = mock(Response.ResponseBuilder.class);
            Response response = mock(Response.class);
            int[] statusHolder = { 200 };
            when(builder.status(anyInt())).thenAnswer(inv -> {
                statusHolder[0] = inv.getArgument(0);
                return builder;
            });
            when(builder.status(anyInt(), any())).thenAnswer(inv -> {
                statusHolder[0] = inv.getArgument(0);
                return builder;
            });
            when(builder.status(any(Response.StatusType.class))).thenAnswer(inv -> {
                Response.StatusType st = inv.getArgument(0);
                statusHolder[0] = st.getStatusCode();
                return builder;
            });
            when(builder.status(any(Response.Status.class))).thenAnswer(inv -> {
                Response.Status st = inv.getArgument(0);
                statusHolder[0] = st.getStatusCode();
                return builder;
            });
            when(builder.entity(any())).thenReturn(builder);
            when(builder.type(anyString())).thenReturn(builder);
            when(builder.build()).thenReturn(response);
            when(response.getStatus()).thenAnswer(inv -> statusHolder[0]);
            when(response.getStatusInfo()).thenAnswer(inv -> Response.Status.fromStatusCode(statusHolder[0]));
            return builder;
        });
        RuntimeDelegate.setInstance(delegate);
    }

    @BeforeEach
    void setUp() {
        when(auth.realm()).thenReturn(realmAuth);
        when(auth.groups()).thenReturn(groupAuth);
        when(realmAuth.canManageIdentityProviders()).thenReturn(true);
        when(session.identityProviders()).thenReturn(idpStorage);
        when(realm.getGroupsStream()).thenReturn(Stream.empty());

        discordModel = new IdentityProviderModel();
        discordModel.setAlias("discord");
        discordModel.setProviderId(DiscordIdentityProviderFactory.PROVIDER_ID);
        discordModel.setEnabled(true);
        discordModel.getConfig().put("botToken", "secret-bot-token");
        discordModel.getConfig().put("allowedGuilds", "111,222");
        discordModel.getConfig().put("mappedRoles", "111:333:Admin,222:444:VIP");

        when(idpStorage.getByAlias("discord")).thenReturn(discordModel);

        resource = new DiscordAdminResource(session, realm, auth, null);
    }

    @Test
    void testGetConfig_ReturnsParsedGuildsMappingsAndRealmGroups() {
        GroupModel adminGroup = mock(GroupModel.class);
        when(adminGroup.getName()).thenReturn("Admin");
        when(realm.getGroupsStream()).thenReturn(Stream.of(adminGroup));

        Map<String, Object> result = resource.getConfig("discord");

        verify(realmAuth).requireViewIdentityProviders();
        assertEquals("discord", result.get("alias"));
        assertEquals(true, result.get("hasBotToken"));
        assertEquals(List.of("111", "222"), result.get("allowedGuilds"));
        assertEquals(List.of("Admin"), result.get("realmGroups"));

        @SuppressWarnings("unchecked")
        List<DiscordAdminResource.RoleMappingDto> mappings =
                (List<DiscordAdminResource.RoleMappingDto>) result.get("mappings");
        assertEquals(2, mappings.size());
    }

    @Test
    void testGetConfig_UnknownAliasThrowsNotFound() {
        when(idpStorage.getByAlias("unknown")).thenReturn(null);
        assertThrows(NotFoundException.class, () -> resource.getConfig("unknown"));
    }

    @Test
    void testUpdateConfig_SavesCommaSeparatedFormatAndUpdatesProvider() {
        DiscordAdminResource.ConfigUpdateRequest req = new DiscordAdminResource.ConfigUpdateRequest();
        req.allowedGuilds = List.of(" 111 ", "333", "111");
        req.mappings = List.of(
                new DiscordAdminResource.RoleMappingDto("111", "999", "Staff"),
                new DiscordAdminResource.RoleMappingDto("333", "888", "Membre")
        );

        Map<String, Object> updated = resource.updateConfig("discord", req);

        verify(realmAuth).requireManageIdentityProviders();
        verify(idpStorage).update(discordModel);
        assertEquals("111,333", discordModel.getConfig().get("allowedGuilds"));
        assertEquals("111:999:Staff,333:888:Membre", discordModel.getConfig().get("mappedRoles"));
        assertEquals("111,333", updated.get("allowedGuildsRaw"));
        assertEquals("111:999:Staff,333:888:Membre", updated.get("mappedRolesRaw"));
    }

    @Test
    void testUpdateConfig_RejectsInvalidGroupNameCharacters() {
        DiscordAdminResource.ConfigUpdateRequest req = new DiscordAdminResource.ConfigUpdateRequest();
        req.mappings = List.of(new DiscordAdminResource.RoleMappingDto("111", "999", "Bad:Name"));

        assertThrows(BadRequestException.class, () -> resource.updateConfig("discord", req));
        verify(idpStorage, never()).update(any());
    }

    @Test
    void testGetGuildRoles_FiltersEveryoneAndSortsByPositionDesc() throws Exception {
        JsonNode rolesJson = mapper.readTree("""
                [
                  { "id": "111", "name": "@everyone", "color": 0, "position": 0, "managed": false },
                  { "id": "222", "name": "Membre", "color": 3447003, "position": 1, "managed": false },
                  { "id": "333", "name": "Admin", "color": 15158332, "position": 10, "managed": false }
                ]
                """);

        SimpleHttp http = mock(SimpleHttp.class);
        SimpleHttpRequest request = mock(SimpleHttpRequest.class);
        SimpleHttpResponse response = mock(SimpleHttpResponse.class);

        when(http.doGet(String.format(DiscordIdentityProvider.GUILD_ROLES_URL, "111"))).thenReturn(request);
        when(request.header("Authorization", "Bot secret-bot-token")).thenReturn(request);
        when(request.acceptJson()).thenReturn(request);
        when(request.asResponse()).thenReturn(response);
        when(response.getStatus()).thenReturn(200);
        when(response.asJson()).thenReturn(rolesJson);

        try (MockedStatic<SimpleHttp> simpleHttp = mockStatic(SimpleHttp.class)) {
            simpleHttp.when(() -> SimpleHttp.create(session)).thenReturn(http);

            List<Map<String, Object>> roles = resource.getGuildRoles("111", "discord");

            assertEquals(2, roles.size());
            assertEquals("Admin", roles.get(0).get("name"));
            assertEquals("#e74c3c", roles.get(0).get("color"));
            assertEquals("Membre", roles.get(1).get("name"));
            assertEquals("#3498db", roles.get(1).get("color"));
        }
    }

    @Test
    void testGetGuildRoles_RejectsNonNumericGuildId() {
        assertThrows(BadRequestException.class, () -> resource.getGuildRoles("../bad", "discord"));
    }

    @Test
    void testCreateGroup_CreatesWhenMissing() {
        GroupModel createdGroup = mock(GroupModel.class);
        when(createdGroup.getId()).thenReturn("g-1");
        when(createdGroup.getName()).thenReturn("Nouveau Groupe");
        when(realm.createGroup("Nouveau Groupe")).thenReturn(createdGroup);

        DiscordAdminResource.CreateGroupRequest req = new DiscordAdminResource.CreateGroupRequest();
        req.name = "  Nouveau Groupe  ";

        Map<String, Object> result = resource.createGroup(req);

        verify(groupAuth).requireManage();
        assertEquals(true, result.get("created"));
        assertEquals("Nouveau Groupe", result.get("name"));
    }
}
