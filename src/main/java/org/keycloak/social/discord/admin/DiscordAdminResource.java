package org.keycloak.social.discord.admin;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DefaultValue;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.http.simple.SimpleHttpResponse;
import org.keycloak.models.GroupModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.social.discord.DiscordIdentityProvider;
import org.keycloak.social.discord.DiscordIdentityProviderConfig;
import org.keycloak.social.discord.DiscordIdentityProviderFactory;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

public class DiscordAdminResource {

    private static final Logger log = Logger.getLogger(DiscordAdminResource.class);
    private static final Pattern SNOWFLAKE_PATTERN = Pattern.compile("^\\d+$");

    private final KeycloakSession session;
    private final RealmModel realm;
    private final AdminPermissionEvaluator auth;
    private final AdminEventBuilder adminEvent;

    public DiscordAdminResource(KeycloakSession session, RealmModel realm, AdminPermissionEvaluator auth,
                                AdminEventBuilder adminEvent) {
        this.session = session;
        this.realm = realm;
        this.auth = auth;
        this.adminEvent = adminEvent;
    }

    @GET
    @Path("config")
    @Produces(MediaType.APPLICATION_JSON)
    public Map<String, Object> getConfig(@QueryParam("alias") @DefaultValue("discord") String alias) {
        auth.realm().requireViewIdentityProviders();

        IdentityProviderModel model = findDiscordProvider(alias);
        return buildConfigResponse(model);
    }

    @PUT
    @Path("config")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Map<String, Object> updateConfig(@QueryParam("alias") @DefaultValue("discord") String alias,
                                            ConfigUpdateRequest request) {
        auth.realm().requireManageIdentityProviders();

        if (request == null) {
            throw new BadRequestException("Request body is required");
        }

        IdentityProviderModel model = findDiscordProvider(alias);
        DiscordIdentityProviderConfig config = new DiscordIdentityProviderConfig(model);

        if (request.allowedGuilds != null) {
            Set<String> cleanedGuilds = new LinkedHashSet<>();
            for (String guildId : request.allowedGuilds) {
                if (guildId != null) {
                    String trimmed = guildId.trim();
                    if (!trimmed.isEmpty()) {
                        cleanedGuilds.add(trimmed);
                    }
                }
            }
            if (cleanedGuilds.isEmpty()) {
                model.getConfig().remove("allowedGuilds");
            } else {
                config.setAllowedGuilds(String.join(",", cleanedGuilds));
            }
        }

        if (request.mappings != null) {
            Map<String, RoleMappingDto> deduplicated = new LinkedHashMap<>();
            for (RoleMappingDto mapping : request.mappings) {
                if (mapping == null) {
                    continue;
                }
                String guildId = mapping.guildId == null ? "" : mapping.guildId.trim();
                String roleId = mapping.roleId == null ? "" : mapping.roleId.trim();
                String groupName = mapping.groupName == null ? "" : mapping.groupName.trim();
                if (guildId.isEmpty() || roleId.isEmpty() || groupName.isEmpty()) {
                    continue;
                }
                if (groupName.contains(",") || groupName.contains(":")) {
                    throw new BadRequestException("Group name cannot contain ',' or ':'");
                }
                deduplicated.put(guildId + ":" + roleId, new RoleMappingDto(guildId, roleId, groupName));
            }
            if (deduplicated.isEmpty()) {
                model.getConfig().remove("mappedRoles");
            } else {
                List<String> serialized = deduplicated.values().stream()
                        .map(m -> m.guildId + ":" + m.roleId + ":" + m.groupName)
                        .toList();
                config.setMappedRoles(String.join(",", serialized));
            }
        }

        session.identityProviders().update(model);

        if (adminEvent != null) {
            adminEvent.resource(ResourceType.IDENTITY_PROVIDER)
                    .operation(OperationType.UPDATE)
                    .resourcePath(session.getContext().getUri())
                    .success();
        }

        return buildConfigResponse(model);
    }

    @POST
    @Path("groups")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Map<String, Object> createGroup(CreateGroupRequest request) {
        auth.realm().requireManageIdentityProviders();
        auth.groups().requireManage();

        if (request == null || request.name == null || request.name.trim().isEmpty()) {
            throw new BadRequestException("Group name is required");
        }
        String name = request.name.trim();
        if (name.contains(",") || name.contains(":")) {
            throw new BadRequestException("Group name cannot contain ',' or ':'");
        }

        GroupModel existing = realm.getGroupsStream()
                .filter(g -> name.equals(g.getName()))
                .findFirst()
                .orElse(null);

        boolean created = false;
        GroupModel group = existing;
        if (group == null) {
            group = realm.createGroup(name);
            created = true;
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("id", group.getId());
        result.put("name", group.getName());
        result.put("created", created);
        return result;
    }

    @GET
    @Path("guilds")
    @Produces(MediaType.APPLICATION_JSON)
    public List<Map<String, Object>> getBotGuilds(@QueryParam("alias") @DefaultValue("discord") String alias) {
        auth.realm().requireViewIdentityProviders();

        String botToken = requireBotToken(alias);
        List<JsonNode> guilds = DiscordIdentityProvider.fetchGuilds(session, "Bot " + botToken);

        List<Map<String, Object>> result = new ArrayList<>();
        for (JsonNode guild : guilds) {
            String id = guild.path("id").asText("");
            String name = guild.path("name").asText("");
            String iconHash = guild.hasNonNull("icon") ? guild.get("icon").asText() : null;
            String iconUrl = DiscordIdentityProvider.cdnImageUrl(DiscordIdentityProvider.GUILD_ICON_URL, id, iconHash);

            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", id);
            item.put("name", name);
            item.put("icon", iconUrl);
            result.add(item);
        }
        result.sort(Comparator.comparing(g -> ((String) g.get("name")).toLowerCase()));
        return result;
    }

    @GET
    @Path("guilds/{guildId}/roles")
    @Produces(MediaType.APPLICATION_JSON)
    public List<Map<String, Object>> getGuildRoles(@PathParam("guildId") String guildId,
                                                   @QueryParam("alias") @DefaultValue("discord") String alias) {
        auth.realm().requireViewIdentityProviders();

        if (guildId == null || !SNOWFLAKE_PATTERN.matcher(guildId).matches()) {
            throw new BadRequestException("Invalid guild ID");
        }

        String botToken = requireBotToken(alias);
        String url = String.format(DiscordIdentityProvider.GUILD_ROLES_URL, guildId);

        try (SimpleHttpResponse response = SimpleHttp.create(session)
                .doGet(url)
                .header("Authorization", "Bot " + botToken)
                .acceptJson()
                .asResponse()) {
            int status = response.getStatus();
            if (status != 200) {
                log.warnf("Discord returned HTTP %d when listing roles for guild %s", status, guildId);
                throw new WebApplicationException(
                        Response.status(status == 429 ? 429 : Response.Status.BAD_GATEWAY.getStatusCode())
                                .entity(Map.of("error", "Discord API returned status " + status))
                                .type(MediaType.APPLICATION_JSON)
                                .build()
                );
            }
            JsonNode rolesNode = response.asJson();
            if (rolesNode == null || !rolesNode.isArray()) {
                throw new WebApplicationException(Response.Status.BAD_GATEWAY);
            }

            List<Map<String, Object>> roles = new ArrayList<>();
            for (JsonNode role : rolesNode) {
                String id = role.path("id").asText("");
                if (guildId.equals(id)) {
                    // Skip @everyone default role
                    continue;
                }
                int colorInt = role.path("color").asInt(0);
                String colorHex = colorInt == 0 ? null : String.format("#%06x", colorInt & 0xFFFFFF);

                Map<String, Object> item = new LinkedHashMap<>();
                item.put("id", id);
                item.put("name", role.path("name").asText(""));
                item.put("color", colorHex);
                item.put("position", role.path("position").asInt(0));
                item.put("managed", role.path("managed").asBoolean(false));
                roles.add(item);
            }
            roles.sort(Comparator.comparingInt((Map<String, Object> r) -> (Integer) r.get("position")).reversed());
            return roles;
        } catch (WebApplicationException e) {
            throw e;
        } catch (Exception e) {
            log.warn("Failed to fetch Discord roles for guild " + guildId, e);
            throw new WebApplicationException(
                    Response.status(Response.Status.BAD_GATEWAY)
                            .entity(Map.of("error", "Could not fetch roles from Discord"))
                            .type(MediaType.APPLICATION_JSON)
                            .build()
            );
        }
    }

    private IdentityProviderModel findDiscordProvider(String alias) {
        IdentityProviderModel model = session.identityProviders().getByAlias(alias);
        if (model == null || !DiscordIdentityProviderFactory.PROVIDER_ID.equals(model.getProviderId())) {
            throw new NotFoundException("Discord identity provider not found for alias: " + alias);
        }
        return model;
    }

    private String requireBotToken(String alias) {
        IdentityProviderModel model = findDiscordProvider(alias);
        DiscordIdentityProviderConfig config = new DiscordIdentityProviderConfig(model);
        if (!config.hasBotToken()) {
            throw new BadRequestException("Bot token is not configured on Discord identity provider");
        }
        return config.getBotToken();
    }

    private Map<String, Object> buildConfigResponse(IdentityProviderModel model) {
        DiscordIdentityProviderConfig config = new DiscordIdentityProviderConfig(model);

        List<String> allowedGuilds = new ArrayList<>();
        if (config.hasAllowedGuilds()) {
            for (String part : config.getAllowedGuilds().split(",")) {
                String trimmed = part.trim();
                if (!trimmed.isEmpty() && !allowedGuilds.contains(trimmed)) {
                    allowedGuilds.add(trimmed);
                }
            }
        }

        List<RoleMappingDto> mappings = new ArrayList<>();
        for (Map.Entry<String, java.util.HashMap<String, String>> guildEntry : config.getMappedRolesAsMap().entrySet()) {
            String guildId = guildEntry.getKey();
            for (Map.Entry<String, String> roleEntry : guildEntry.getValue().entrySet()) {
                mappings.add(new RoleMappingDto(guildId, roleEntry.getKey(), roleEntry.getValue()));
            }
        }

        List<String> realmGroups = realm.getGroupsStream()
                .map(GroupModel::getName)
                .filter(name -> name != null && !name.isEmpty())
                .sorted(String.CASE_INSENSITIVE_ORDER)
                .toList();

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("alias", model.getAlias());
        response.put("hasBotToken", config.hasBotToken());
        response.put("canManage", auth.realm().canManageIdentityProviders());
        response.put("allowedGuilds", allowedGuilds);
        response.put("mappings", mappings);
        response.put("realmGroups", realmGroups);
        response.put("allowedGuildsRaw", config.getAllowedGuilds() == null ? "" : config.getAllowedGuilds());
        response.put("mappedRolesRaw", config.getMappedRoles() == null ? "" : config.getMappedRoles());
        return response;
    }

    public static class ConfigUpdateRequest {
        public List<String> allowedGuilds;
        public List<RoleMappingDto> mappings;
    }

    public static class CreateGroupRequest {
        public String name;
    }

    public static class RoleMappingDto {
        public String guildId;
        public String roleId;
        public String groupName;

        public RoleMappingDto() {
        }

        public RoleMappingDto(String guildId, String roleId, String groupName) {
            this.guildId = guildId;
            this.roleId = roleId;
            this.groupName = groupName;
        }
    }
}
