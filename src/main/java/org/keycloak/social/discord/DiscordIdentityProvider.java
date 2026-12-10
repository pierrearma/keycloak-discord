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
import java.util.regex.Pattern;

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
    private static final int GUILDS_PAGE_SIZE = 200;
    public static final String DEFAULT_SCOPE = "identify email";
    public static final String GUILDS_SCOPE = "guilds";
    public static final String USER_PICTURE_URL = "https://cdn.discordapp.com/avatars/%s/%s.%s?size=256";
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
        JsonNode profile = null;
        try {
            profile = SimpleHttp.create(session).doGet(PROFILE_URL).header("Authorization", "Bearer " + accessToken).asJson();
        } catch (Exception e) {
            throw new IdentityBrokerException("Could not obtain user profile from discord.", e);
        }

        if (getConfig().hasAllowedGuilds()) {
            if (!isAllowedGuild(accessToken)) {
                throw new ErrorPageException(session, Response.Status.FORBIDDEN, Messages.INVALID_REQUESTER);
            }
        }

        ArrayNode groups = JsonNodeFactory.instance.arrayNode();
        if (getConfig().hasMappedRoles()) {
            if (!getConfig().hasBotToken()) {
                log.warn("Discord roles mapping is configured, but no botToken is set.");
            } else {
                Map<String, HashMap<String, String>> mappedRoles = getConfig().getMappedRolesAsMap();
                String botToken = getConfig().getBotToken();
                for (String guild : mappedRoles.keySet()) {
                    try {
                        JsonNode guildMember = SimpleHttp.create(session)
                                .doGet(String.format(GUILD_MEMBER_URL, guild, profile.get("id").asText()))
                                .header("Authorization", "Bot " + botToken)
                                .asJson();
                        if (guildMember == null || !guildMember.has("joined_at")) {
                            continue;
                        }
                        JsonNode rolesNode = guildMember.get("roles");
                        if (rolesNode != null && rolesNode.isArray()) {
                            for (JsonNode role : rolesNode) {
                                String roleString = role.asText();
                                if (mappedRoles.get(guild).containsKey(roleString)) {
                                    groups.add(mappedRoles.get(guild).get(roleString));
                                }
                            }
                        }
                    } catch (Exception e) {
                        log.debug("Could not obtain guild member data from discord for guild: " + guild, e);
                    }
                }
            }
        }
        if (profile instanceof ObjectNode) {
            ((ObjectNode) profile).set("discord-groups", groups);
        }

        return extractIdentityFromProfile(null, profile);
    }

    protected boolean isAllowedGuild(String accessToken) {
        Set<String> allowedGuilds = getConfig().getAllowedGuildsAsSet();
        return fetchGuilds(session, "Bearer " + accessToken).stream()
                .map(guild -> getJsonProperty(guild, "id"))
                .anyMatch(allowedGuilds::contains);
    }

    protected static List<JsonNode> fetchGuilds(KeycloakSession session, String authorization) {
        List<JsonNode> guilds = new ArrayList<>();
        String after = "0";
        try {
            while (true) {
                JsonNode page = SimpleHttp.create(session).doGet(GROUP_URL)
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
