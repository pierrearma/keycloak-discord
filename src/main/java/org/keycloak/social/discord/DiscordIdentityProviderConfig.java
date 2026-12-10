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

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.models.IdentityProviderModel;

/**
 * @author <a href="mailto:wadahiro@gmail.com">Hiroyuki Wada</a>
 */
public class DiscordIdentityProviderConfig extends OAuth2IdentityProviderConfig {

    public DiscordIdentityProviderConfig(IdentityProviderModel model) {
        super(model);
    }

    public DiscordIdentityProviderConfig() {
    }

    public String getAllowedGuilds() {
        return getConfig().get("allowedGuilds");
    }

    public boolean isPromptNone() {
        String value = getConfig().get("promptNone");
        return Boolean.parseBoolean(value);
    }

    public void setAllowedGuilds(String allowedGuilds) {
        getConfig().put("allowedGuilds", allowedGuilds);
    }

    public boolean hasAllowedGuilds() {
        String guilds = getConfig().get("allowedGuilds");
        return guilds != null && !guilds.trim().isEmpty();
    }

    public Set<String> getAllowedGuildsAsSet() {
        if (hasAllowedGuilds()) {
            String guilds = getConfig().get("allowedGuilds");
            return Arrays.stream(guilds.split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .collect(Collectors.toSet());
        }
        return Collections.emptySet();
    }

    public String getMappedRoles() {
        return getConfig().get("mappedRoles");
    }

    public void setMappedRoles(String mappedRoles) {
        getConfig().put("mappedRoles", mappedRoles);
    }

    public boolean hasMappedRoles() {
        String mappedRoles = getConfig().get("mappedRoles");
        return mappedRoles != null && !mappedRoles.trim().isEmpty();
    }

    public Map<String, HashMap<String, String>> getMappedRolesAsMap() {
        if (hasMappedRoles()) {
            String mappedRoles = getMappedRoles();
            Map<String, HashMap<String, String>> parsedRoles = new HashMap<>();
            for (String line : mappedRoles.split("\\r?\\n")) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                for (String rawRole : line.split(",")) {
                    rawRole = rawRole.trim();
                    if (rawRole.isEmpty()) {
                        continue;
                    }
                    String[] fragments = rawRole.split(":", -1);
                    if (fragments.length != 3) {
                        continue;
                    }
                    String guildId = fragments[0].trim();
                    String roleId = fragments[1].trim();
                    String groupName = fragments[2].trim();
                    if (guildId.isEmpty() || roleId.isEmpty() || groupName.isEmpty()) {
                        continue;
                    }
                    parsedRoles.computeIfAbsent(guildId, k -> new HashMap<>())
                            .put(roleId, groupName);
                }
            }
            return parsedRoles;
        }
        return Collections.emptyMap();
    }

    public String getBotToken() {
        return getConfig().get("botToken");
    }

    public boolean hasBotToken() {
        String token = getBotToken();
        return token != null && !token.isBlank();
    }

    public void setBotToken(String botToken) {
        getConfig().put("botToken", botToken);
    }

    public void setPrompt(String prompt) {
        getConfig().put("prompt", prompt);
    }
}
