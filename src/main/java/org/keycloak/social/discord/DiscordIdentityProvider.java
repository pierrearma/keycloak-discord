/*
 * Copyright 2018 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.keycloak.social.discord;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import org.jboss.logging.Logger;
import org.keycloak.broker.oidc.AbstractOAuth2IdentityProvider;
import org.keycloak.broker.oidc.mappers.AbstractJsonUserAttributeMapper;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.http.simple.SimpleHttpResponse;
import org.keycloak.broker.social.SocialIdentityProvider;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.ErrorPageException;
import org.keycloak.services.messages.Messages;

import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * @author <a href="mailto:wadahiro@gmail.com">Hiroyuki Wada</a>
 */
public class DiscordIdentityProvider extends AbstractOAuth2IdentityProvider<DiscordIdentityProviderConfig>
        implements SocialIdentityProvider<DiscordIdentityProviderConfig> {

    private static final Logger log = Logger.getLogger(DiscordIdentityProvider.class);

    public static final String AUTH_URL = "https://discord.com/oauth2/authorize";
    public static final String TOKEN_URL = "https://discord.com/api/oauth2/token";
    public static final String PROFILE_URL = "https://discord.com/api/users/@me";
    public static final String GROUP_URL = "https://discord.com/api/users/@me/guilds";
    public static final String GUILD_MEMBER_URL = "https://discord.com/api/v10/guilds/%s/members/%s";
    public static final String GUILD_ROLES_URL = "https://discord.com/api/v10/guilds/%s/roles";
    private static final int GUILDS_PAGE_SIZE = 200;
    private static final int MAX_CONCURRENT_BOT_REQUESTS = 4;
    private static final long MAX_RATE_LIMIT_RETRY_MS = 2000L;
    public static final String DEFAULT_SCOPE = "identify email";
    public static final String GUILDS_SCOPE = "guilds";
    public static final String USER_PICTURE_URL = "https://cdn.discordapp.com/avatars/%s/%s.%s?size=256";
    public static final String GUILD_ICON_URL = "https://cdn.discordapp.com/icons/%s/%s.%s?size=128";
    private static final Pattern IMAGE_HASH_PATTERN = Pattern.compile("^(a_)?[0-9a-f]{32}$");
    private static final Pattern DISCORD_ID_PATTERN = Pattern.compile("^\\d+$");

    public DiscordIdentityProvider(KeycloakSession session, DiscordIdentityProviderConfig config) {
        super(session, config);
        config.setAuthorizationUrl(AUTH_URL);
        config.setTokenUrl(TOKEN_URL);
        config.setUserInfoUrl(PROFILE_URL);
        if (config.isPromptNone()) {
            config.setPrompt("none");
        }
    }

    @Override
    protected boolean supportsExternalExchange() {
        return true;
    }

    @Override
    protected String getProfileEndpointForValidation(EventBuilder event) {
        return PROFILE_URL;
    }

    @Override
    protected BrokeredIdentityContext extractIdentityFromProfile(EventBuilder event, JsonNode profile) {
        String id = getJsonProperty(profile, "id");
        BrokeredIdentityContext user = new BrokeredIdentityContext(id, getConfig());

        String username = getJsonProperty(profile, "username");
        // String discriminator = getJsonProperty(profile, "discriminator");

        // if (!"0".equals(discriminator)) {
        //     username += "#" + discriminator;
        // }
        username = username + " (" + id + ")";

        user.setUsername(username);

        JsonNode emailNode = profile.get("email");
        JsonNode verifiedNode = profile.get("verified");
        if (emailNode != null && !emailNode.isNull()) {
            if (verifiedNode == null || !verifiedNode.asBoolean()) {
                throw new IdentityBrokerException("Discord account email is not verified");
            }
            user.setEmail(emailNode.asText());
        }

        setUserPicture(user, profile);
        user.setIdp(this);

        AbstractJsonUserAttributeMapper.storeUserProfileForMapper(user, profile, getConfig().getAlias());

        return user;
    }

    private void setUserPicture(BrokeredIdentityContext user, JsonNode profile) {
        String pictureUrl = cdnImageUrl(USER_PICTURE_URL, user.getId(), getJsonProperty(profile, "avatar"));
        if (pictureUrl == null) {
            return;
        }

        user.setUserAttribute("picture", pictureUrl);

        if (profile instanceof ObjectNode objectNode) {
            objectNode.put("picture", pictureUrl);
        }
    }

    public static String cdnImageUrl(String urlFormat, String id, String hash) {
        if (id == null || !DISCORD_ID_PATTERN.matcher(id).matches()
                || hash == null || !IMAGE_HASH_PATTERN.matcher(hash).matches()) {
            return null;
        }
        String extension = hash.startsWith("a_") ? "gif" : "png";
        return String.format(urlFormat, id, hash, extension);
    }

    @Override
    protected BrokeredIdentityContext doGetFederatedIdentity(String accessToken) {
        log.debug("doGetFederatedIdentity()");
        SimpleHttp http = SimpleHttp.create(session);
        JsonNode profile;
        Set<String> userGuildIds = null;

        if (getConfig().hasAllowedGuilds()) {
            try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
                Future<JsonNode> profileFuture = executor.submit(() -> fetchProfile(http, accessToken));
                Future<List<JsonNode>> guildsFuture = executor.submit(() -> fetchGuilds(http, "Bearer " + accessToken));

                profile = getUnwrapped(profileFuture);
                List<JsonNode> userGuilds = getUnwrapped(guildsFuture);
                userGuildIds = userGuilds.stream()
                        .map(guild -> getJsonProperty(guild, "id"))
                        .filter(id -> id != null && !id.isEmpty())
                        .collect(Collectors.toSet());
            }

            Set<String> allowedGuilds = getConfig().getAllowedGuildsAsSet();
            if (userGuildIds.stream().noneMatch(allowedGuilds::contains)) {
                throw new ErrorPageException(session, Response.Status.FORBIDDEN, Messages.INVALID_REQUESTER);
            }
        } else {
            profile = fetchProfile(http, accessToken);
        }

        ArrayNode groups = JsonNodeFactory.instance.arrayNode();
        if (getConfig().hasMappedRoles()) {
            if (!getConfig().hasBotToken()) {
                log.warn("Discord roles mapping is configured, but no botToken is set.");
            } else {
                Map<String, HashMap<String, String>> mappedRoles = getConfig().getMappedRolesAsMap();
                String botToken = getConfig().getBotToken();
                String userId = profile.get("id").asText();

                Set<String> effectiveUserGuildIds = userGuildIds;
                List<String> guildsToQuery = mappedRoles.keySet().stream()
                        .filter(guild -> effectiveUserGuildIds == null || effectiveUserGuildIds.contains(guild))
                        .toList();

                if (guildsToQuery.size() == 1) {
                    String guild = guildsToQuery.get(0);
                    collectMappedRoles(fetchGuildMember(http, guild, userId, botToken), mappedRoles.get(guild), groups);
                } else if (guildsToQuery.size() > 1) {
                    Semaphore concurrencyLimit = new Semaphore(MAX_CONCURRENT_BOT_REQUESTS);
                    Map<String, Future<JsonNode>> memberFutures = new HashMap<>();
                    try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
                        for (String guild : guildsToQuery) {
                            memberFutures.put(guild, executor.submit(() -> {
                                concurrencyLimit.acquire();
                                try {
                                    return fetchGuildMember(http, guild, userId, botToken);
                                } finally {
                                    concurrencyLimit.release();
                                }
                            }));
                        }
                        for (String guild : guildsToQuery) {
                            try {
                                collectMappedRoles(memberFutures.get(guild).get(), mappedRoles.get(guild), groups);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                                log.debug("Interrupted while fetching guild member data for guild: " + guild, e);
                            } catch (ExecutionException e) {
                                log.debug("Could not obtain guild member data from discord for guild: " + guild, e.getCause());
                            }
                        }
                    }
                }
            }
        }
        if (profile instanceof ObjectNode) {
            ((ObjectNode) profile).set("discord-groups", groups);
        }

        return extractIdentityFromProfile(null, profile);
    }

    private static JsonNode fetchProfile(SimpleHttp http, String accessToken) {
        try {
            return http.doGet(PROFILE_URL)
                    .header("Authorization", "Bearer " + accessToken)
                    .asJson();
        } catch (Exception e) {
            throw new IdentityBrokerException("Could not obtain user profile from discord.", e);
        }
    }

    private static JsonNode fetchGuildMember(SimpleHttp http, String guildId, String userId, String botToken) {
        String url = String.format(GUILD_MEMBER_URL, guildId, userId);
        for (int attempt = 0; attempt < 2; attempt++) {
            try (SimpleHttpResponse response = http.doGet(url)
                    .header("Authorization", "Bot " + botToken)
                    .acceptJson()
                    .asResponse()) {
                int status = response.getStatus();
                if (status == 200) {
                    return response.asJson();
                }
                if (status == 404) {
                    return null;
                }
                if (status == 429) {
                    long retryAfterMs = parseRetryAfterMs(response);
                    log.warnf("Discord rate limited (429) on guild %s (attempt %d, retryAfter=%dms)",
                            guildId, attempt + 1, retryAfterMs);
                    if (attempt == 0 && retryAfterMs >= 0 && retryAfterMs <= MAX_RATE_LIMIT_RETRY_MS) {
                        if (retryAfterMs > 0) {
                            Thread.sleep(retryAfterMs);
                        }
                        continue;
                    }
                    return null;
                }
                log.warnf("Unexpected status %d from Discord while fetching member for guild %s", status, guildId);
                return null;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            } catch (Exception e) {
                log.debug("Could not obtain guild member data from discord for guild: " + guildId, e);
                return null;
            }
        }
        return null;
    }

    private static long parseRetryAfterMs(SimpleHttpResponse response) {
        try {
            String header = response.getFirstHeader("Retry-After");
            if (header != null && !header.isBlank()) {
                return (long) Math.ceil(Double.parseDouble(header.trim()) * 1000.0);
            }
            JsonNode body = response.asJson();
            if (body != null && body.has("retry_after")) {
                return (long) Math.ceil(body.get("retry_after").asDouble() * 1000.0);
            }
        } catch (Exception ignored) {
            // Fall through to default
        }
        return -1L;
    }

    private static void collectMappedRoles(JsonNode guildMember, Map<String, String> guildRoleMap, ArrayNode groups) {
        if (guildMember == null || !guildMember.has("joined_at") || guildRoleMap == null) {
            return;
        }
        JsonNode rolesNode = guildMember.get("roles");
        if (rolesNode != null && rolesNode.isArray()) {
            for (JsonNode role : rolesNode) {
                String roleString = role.asText();
                String groupName = guildRoleMap.get(roleString);
                if (groupName != null) {
                    groups.add(groupName);
                }
            }
        }
    }

    private static <T> T getUnwrapped(Future<T> future) {
        try {
            return future.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IdentityBrokerException("Interrupted while communicating with discord.", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException runtimeException) {
                throw runtimeException;
            }
            throw new IdentityBrokerException("Failed to communicate with discord.", cause);
        }
    }

    protected boolean isAllowedGuild(String accessToken) {
        Set<String> allowedGuilds = getConfig().getAllowedGuildsAsSet();
        return fetchGuilds(session, "Bearer " + accessToken).stream()
                .map(guild -> getJsonProperty(guild, "id"))
                .anyMatch(allowedGuilds::contains);
    }

    protected static List<JsonNode> fetchGuilds(KeycloakSession session, String authorization) {
        return fetchGuilds(SimpleHttp.create(session), authorization);
    }

    private static List<JsonNode> fetchGuilds(SimpleHttp http, String authorization) {
        List<JsonNode> guilds = new ArrayList<>();
        String after = "0";
        try {
            while (true) {
                JsonNode page = http.doGet(GROUP_URL)
                        .header("Authorization", authorization)
                        .param("limit", String.valueOf(GUILDS_PAGE_SIZE))
                        .param("after", after)
                        .asJson();
                if (page == null || !page.isArray()) {
                    throw new IdentityBrokerException("Unexpected guild list response from discord: " + page);
                }
                page.forEach(guilds::add);
                if (page.size() < GUILDS_PAGE_SIZE) {
                    return guilds;
                }
                after = page.get(page.size() - 1).path("id").asText();
            }
        } catch (IOException e) {
            throw new IdentityBrokerException("Could not obtain guilds the current user is a member of from discord.", e);
        }
    }

    @Override
    protected String getDefaultScopes() {
        String scopes = DEFAULT_SCOPE;
        if (getConfig().hasAllowedGuilds()) {
            scopes += " " + GUILDS_SCOPE;
        }
        return scopes;
    }
}
